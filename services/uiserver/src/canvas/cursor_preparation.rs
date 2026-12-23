//! One scratch buffer is the sole admission credit: it is either idle, in a
//! request, being painted, or in a reply. Neither saturation nor a delayed
//! worker can hold up presentation. The UI owner alone touches its raster cache.

use std::sync::mpsc::{self, Receiver, SyncSender};

use super::{
    cursor_raster_key, rasterize_packed_cursor, CursorMotion, CursorRasterCache, CursorRasterKey,
    CURSOR_RASTER_CACHE,
};
use crate::sys::{diag_line, spawn_ui_thread, UiThreadRole};

struct RasterRequest {
    // Immutable bundled sprites + this key determine every texel. Position,
    // display generation and atlas placement are deliberately not worker inputs.
    key: CursorRasterKey,
    scratch: Vec<u32>,
}

struct PreparedRaster {
    key: CursorRasterKey,
    pixels: Vec<u32>,
}

impl RasterRequest {
    fn paint(mut self) -> PreparedRaster {
        rasterize_packed_cursor(&mut self.scratch, self.key);
        PreparedRaster {
            key: self.key,
            pixels: self.scratch,
        }
    }
}

enum Credit {
    Idle(Vec<u32>),
    Busy,
    Stopped,
}

pub(crate) struct CursorPreparation {
    requests: SyncSender<RasterRequest>,
    replies: Receiver<PreparedRaster>,
    credit: Credit,
}

impl CursorPreparation {
    pub(crate) fn start() -> Self {
        let (requests, work) = mpsc::sync_channel::<RasterRequest>(1);
        let (done, replies) = mpsc::sync_channel(1);
        let worker = spawn_ui_thread(UiThreadRole::Background, "uiserver-cursor", move || {
            while let Ok(request) = work.recv() {
                if done.send(request.paint()).is_err() {
                    break;
                }
            }
        });
        let credit = match worker {
            Ok(_) => Credit::Idle(Vec::new()),
            Err(error) => {
                diag_line(format!(
                    "uiserver: cursor preparation unavailable; rendering inline: {error}"
                ));
                Credit::Stopped
            }
        };
        Self {
            requests,
            replies,
            credit,
        }
    }

    pub(crate) fn request(&mut self, motion: CursorMotion) {
        // Reclaim a late reply before deciding whether this turn can overlap.
        self.collect(motion);
        if !matches!(self.credit, Credit::Idle(_)) {
            return;
        }
        let key = cursor_raster_key(motion);
        // A GPU frame must already have initialized the cache. Never contend
        // with rendering, nor schedule duplicate work for a cached direction.
        let Ok(cache) = CURSOR_RASTER_CACHE.try_lock() else {
            return;
        };
        if cache
            .as_ref()
            .is_none_or(|cache| cache.keys.contains(&Some(key)))
        {
            return;
        }
        drop(cache);
        self.submit(key);
    }

    fn submit(&mut self, key: CursorRasterKey) {
        let Credit::Idle(pixels) = &mut self.credit else {
            return;
        };
        let request = RasterRequest {
            key,
            scratch: std::mem::take(pixels),
        };
        // One credit and a one-entry channel: failure means the worker exited.
        if self.requests.try_send(request).is_ok() {
            self.credit = Credit::Busy;
        } else {
            self.stop();
        }
    }

    pub(crate) fn collect(&mut self, motion: CursorMotion) {
        if !matches!(self.credit, Credit::Busy) {
            return;
        }
        let mut raster = match self.replies.try_recv() {
            Ok(raster) => raster,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => return self.stop(),
        };
        if let Ok(mut cache) = CURSOR_RASTER_CACHE.try_lock() {
            if let Some(cache) = cache.as_mut() {
                raster.install_if_current(cache, motion);
            }
        }
        self.credit = Credit::Idle(raster.pixels);
    }

    fn stop(&mut self) {
        self.credit = Credit::Stopped;
        diag_line("uiserver: cursor preparation stopped; rendering inline");
    }
}

impl PreparedRaster {
    fn install_if_current(&mut self, cache: &mut CursorRasterCache, motion: CursorMotion) {
        if self.key == cursor_raster_key(motion) {
            cache.get_or_paint(self.key, |slot| std::mem::swap(slot, &mut self.pixels));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{
        rasterize_cursor_bgra, render_cursor_bgra, CURSOR_RASTER_PIXELS, CURSOR_TEXTURE_SIZE,
    };

    const MOTION: CursorMotion = CursorMotion {
        dx: 7,
        dy: -3,
        sprite_index: 20,
    };

    #[test]
    fn prepared_raster_matches_inline_and_only_enters_the_exact_cache_slot() {
        let mut preparation = CursorPreparation::start();
        let key = cursor_raster_key(MOTION);
        preparation.submit(key);
        let mut expected = vec![0; CURSOR_RASTER_PIXELS];
        rasterize_cursor_bgra(&mut expected, CURSOR_TEXTURE_SIZE, key);
        let mut raster = preparation
            .replies
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(raster.pixels, expected);
        let mut cache = CursorRasterCache::default();
        raster.install_if_current(&mut cache, CursorMotion { dy: 3, ..MOTION });
        assert_eq!(
            cache.next, 0,
            "a later input drain superseded this direction"
        );
        let prepared = raster.pixels.as_ptr();
        raster.install_if_current(&mut cache, MOTION);
        let hit = cache.get_or_paint(key, |_| panic!("prepared raster must not be repainted"));
        assert_eq!(
            hit.as_ptr(),
            prepared,
            "promotion swaps ownership without copying"
        );
        assert_eq!(hit, expected);
    }

    #[test]
    fn stalled_worker_never_queues_a_second_frame_or_blocks_inline_rendering() {
        let (requests, work) = mpsc::sync_channel(1);
        let (done, replies) = mpsc::sync_channel(1);
        let mut preparation = CursorPreparation {
            requests,
            replies,
            credit: Credit::Idle(Vec::new()),
        };
        let key = cursor_raster_key(MOTION);
        preparation.submit(key);
        let request = work.try_recv().unwrap();
        preparation.collect(MOTION);
        preparation.submit(cursor_raster_key(CursorMotion::stationary()));
        assert!(matches!(work.try_recv(), Err(mpsc::TryRecvError::Empty)));
        let mut pixels = vec![0; CURSOR_RASTER_PIXELS];
        assert!(render_cursor_bgra(&mut pixels, MOTION));
        assert!(pixels.iter().any(|&p| p != 0));
        let raster = request.paint();
        assert_eq!(raster.pixels, pixels);
        done.try_send(raster).unwrap();
        preparation.collect(CursorMotion::stationary());
        preparation.submit(key);
        assert_eq!(work.try_recv().unwrap().scratch.len(), CURSOR_RASTER_PIXELS);
        drop(done);
        preparation.collect(MOTION);
        assert!(matches!(preparation.credit, Credit::Stopped));
    }
}

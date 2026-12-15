//! Loom and Shuttle witnesses for the real `vfsd::snapshot_pipeline::run`.
//!
//! The pipeline file, its ring and its transfer vocabulary are production
//! source (`svc_pipeline.tsv`). The environment is a model: helper stages are
//! loom/shuttle threads and the host's park is a compare-then-park futex built
//! from a mutex and a condvar *without a timeout*. The production host bounds
//! every park by one second, so a lost wake costs latency there; in the model it
//! is a deadlock, which both tools report. This is the point of the witness:
//! the protocol itself, not the backstop, has to deliver every wake.
//! Not modelled: real futex/clone syscalls, I/O errors and cancellation (the
//! pipeline's native tests cover those), and the one-second backstop.

macro_rules! svc_pipeline_tests {
    ($name:ident, $variant:ident, $tool:ident, $run:path, $run_heavy:path) => {
        mod $name {
            use crate::lane_r3::$variant::r3_snapshot_geometry::RingGeometry;
            use crate::lane_r3::$variant::svc_snapshot_pipeline::{
                run, NoDigest, PipelineControl, StageHost, StageStart, StageToken, WindowDigest,
            };
            use crate::lane_r3::$variant::svc_storage_file_io::{
                FileIdentity, ReadAt, TransferControl, WriteAt,
            };
            use $tool::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
            use $tool::sync::{Condvar, Mutex};
            use $tool::thread;

            struct Erased(*const (dyn Fn(StageStart) + Sync));
            unsafe impl Send for Erased {}

            /// Futex model: the word is compared and the waiter registered under
            /// the same lock the waker takes, like the kernel's hash bucket.
            struct ModelHost {
                helpers: usize,
                /// Every helper hands its stage back instead of running it.
                refuse: bool,
                started: AtomicUsize,
                handles: Mutex<Vec<Option<thread::JoinHandle<()>>>>,
                gate: Mutex<()>,
                parked: Condvar,
                clock: AtomicU64,
            }

            impl ModelHost {
                fn new(helpers: usize, refuse: bool) -> Self {
                    Self {
                        helpers,
                        refuse,
                        started: AtomicUsize::new(0),
                        handles: Mutex::new(Vec::new()),
                        gate: Mutex::new(()),
                        parked: Condvar::new(),
                        clock: AtomicU64::new(0),
                    }
                }
            }

            // SAFETY: `start` erases the task lifetime exactly as the production
            // host does; `join` returns only after the thread returned, and `run`
            // joins every started token before the borrowed task is dropped.
            unsafe impl StageHost for ModelHost {
                unsafe fn start(&self, task: &(dyn Fn(StageStart) + Sync)) -> Option<StageToken> {
                    if self.started.fetch_add(1, Ordering::AcqRel) >= self.helpers {
                        return None;
                    }
                    let erased = Erased(unsafe {
                        core::mem::transmute::<
                            &(dyn Fn(StageStart) + Sync),
                            *const (dyn Fn(StageStart) + Sync + 'static),
                        >(task)
                    });
                    let start = if self.refuse { StageStart::Refused } else { StageStart::Run };
                    let handle = thread::spawn(move || {
                        let erased = erased;
                        unsafe { (*erased.0)(start) };
                    });
                    let mut handles = self.handles.lock().unwrap();
                    handles.push(Some(handle));
                    Some(StageToken(handles.len() - 1))
                }

                fn join(&self, token: StageToken) {
                    let handle = self.handles.lock().unwrap()[token.0].take().unwrap();
                    handle.join().unwrap();
                }

                fn wait(&self, word: &AtomicU32, expected: u32) {
                    let guard = self.gate.lock().unwrap();
                    if word.load(Ordering::Acquire) != expected {
                        return;
                    }
                    let _guard = self.parked.wait(guard).unwrap();
                }

                fn wake(&self, _word: &AtomicU32) {
                    let _guard = self.gate.lock().unwrap();
                    self.parked.notify_all();
                }

                fn now_ns(&self) -> u64 {
                    self.clock.fetch_add(1, Ordering::Relaxed)
                }
            }

            struct Source {
                len: u64,
            }
            impl ReadAt for Source {
                type Error = ();
                fn identity(&self) -> FileIdentity {
                    FileIdentity { volume: 1, object: 1, generation: 1 }
                }
                fn len(&self) -> u64 {
                    self.len
                }
                fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ()> {
                    for (index, byte) in output.iter_mut().enumerate() {
                        *byte = (offset as u8).wrapping_add(index as u8).wrapping_add(1);
                    }
                    Ok(output.len())
                }
            }

            struct Sink {
                bytes: Vec<u8>,
            }
            impl WriteAt for Sink {
                type Error = ();
                fn write_at(&mut self, offset: u64, input: &[u8]) -> Result<usize, ()> {
                    assert_eq!(offset as usize, self.bytes.len(), "sink written out of order");
                    self.bytes.extend_from_slice(input);
                    Ok(input.len())
                }
            }

            struct Digest {
                bytes: Vec<u8>,
            }
            impl WindowDigest for Digest {
                fn update(&mut self, bytes: &[u8]) {
                    self.bytes.extend_from_slice(bytes);
                }
            }

            struct Control;
            impl PipelineControl for Control {
                fn check(&self) -> Result<(), TransferControl> {
                    Ok(())
                }
                fn progress(&self, _: u64) {}
            }

            fn expected(len: u64) -> Vec<u8> {
                (0..len).map(|offset| (offset as u8).wrapping_add(1)).collect()
            }

            fn one_run(helpers: usize, len: u64, window: usize, slots: usize, hash: bool, refuse: bool) {
                let geometry = RingGeometry::new(len, window, slots).unwrap();
                let mut source = Source { len };
                let mut sink = Sink { bytes: Vec::new() };
                let mut digest = Digest { bytes: Vec::new() };
                let mut buffer = vec![0u8; geometry.buffer_bytes().unwrap()];
                let host = ModelHost::new(helpers, refuse);
                let stats = if hash {
                    run(&mut source, &mut sink, Some(&mut digest), &mut buffer, geometry, &Control, &host)
                } else {
                    run::<_, _, NoDigest, _, _>(&mut source, &mut sink, None, &mut buffer, geometry, &Control, &host)
                }
                .unwrap_or_else(|_| panic!("pipeline failed"));
                assert_eq!(stats.windows, geometry.windows());
                assert_eq!(sink.bytes, expected(len), "sink saw every byte once, in order");
                if hash {
                    assert_eq!(digest.bytes, expected(len), "digest saw every byte once, in order");
                }
                // `run` joined every helper it started before returning.
                let started = host.started.load(Ordering::Acquire).min(helpers);
                assert_eq!(host.handles.lock().unwrap().iter().filter(|h| h.is_some()).count(), 0);
                assert_eq!(if refuse { 0 } else { started as u32 }, stats.helper_stages);
            }

            #[test]
            fn svc_pipeline_run_never_sleeps_through_a_stage_completion() {
                $run_heavy(|| one_run(2, 2, 1, 1, true, false));
            }

            #[test]
            fn svc_pipeline_run_with_one_helper_drives_the_other_stage_inline() {
                $run(|| one_run(1, 2, 1, 1, true, false));
            }

            /// A helper that could not take its stage (demotion failed) hands it
            /// back; the caller must drive the stage and be woken by the hand-back
            /// instead of parking on a sample taken before the flag was set.
            #[test]
            fn svc_pipeline_refused_helper_hands_its_stage_back() {
                $run(|| one_run(1, 2, 1, 1, true, true));
            }
        }
    };
}

/// Two helpers plus the caller and a condvar park make the default bound of
/// three preemptions impractical (it did not finish in 20 minutes). The
/// one-helper run keeps two; the two-helper run keeps one, which is enough to
/// order a helper's whole completion between the caller's flag check and its
/// park (the lost-wake window) and was verified to expose it on the old code.
pub(crate) fn loom_bounded(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(f);
}

pub(crate) fn loom_bounded_heavy(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.check(f);
}

svc_pipeline_tests!(loom_svc_pipeline, lv, loom, crate::svc_pipeline_concurrency::loom_bounded, crate::svc_pipeline_concurrency::loom_bounded_heavy);
svc_pipeline_tests!(shuttle_svc_pipeline, sv, shuttle, crate::ring3_concurrency::shuttle_run, crate::ring3_concurrency::shuttle_run);

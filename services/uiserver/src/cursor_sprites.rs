pub(crate) const CURSOR_SPRITE_SIZE: usize = 100;
pub(crate) const CURSOR_SPRITE_CHANNELS: usize = 2;
pub(crate) const CURSOR_SPRITE_MAX_DISTANCE: u8 = 60;
pub(crate) const CURSOR_SPRITE_COUNT: usize = CURSOR_SPRITE_MAX_DISTANCE as usize + 1;
pub(crate) const CURSOR_SPRITE_BYTES: usize =
    CURSOR_SPRITE_SIZE * CURSOR_SPRITE_SIZE * CURSOR_SPRITE_CHANNELS;
pub(crate) const CURSOR_SPRITE_ALPHA: &[u8; CURSOR_SPRITE_COUNT * CURSOR_SPRITE_BYTES] =
    include_bytes!("../assets/cursor/cursor_motion_alpha.bin");

/// Inclusive bounds of nontransparent source texels.
/// GENERATED: only the build script calls this; a malformed atlas fails the
/// build instead of the first visible frame.
#[allow(dead_code)]
pub(crate) fn build_texel_bounds() -> Option<[[u8; 4]; CURSOR_SPRITE_COUNT]> {
    const _: () = assert!(CURSOR_SPRITE_SIZE <= u8::MAX as usize + 1);
    let mut bounds = [[0; 4]; CURSOR_SPRITE_COUNT];
    for (sprite, result) in CURSOR_SPRITE_ALPHA.chunks_exact(CURSOR_SPRITE_BYTES).zip(&mut bounds) {
        let (mut left, mut top, mut right, mut bottom) = (CURSOR_SPRITE_SIZE, CURSOR_SPRITE_SIZE, 0, 0);
        for (index, alpha) in sprite.chunks_exact(CURSOR_SPRITE_CHANNELS).enumerate() {
            if alpha[0] != 0 || alpha[1] != 0 {
                let x = index % CURSOR_SPRITE_SIZE;
                let y = index / CURSOR_SPRITE_SIZE;
                left = left.min(x);
                top = top.min(y);
                right = right.max(x);
                bottom = bottom.max(y);
            }
        }
        if left > right || top > bottom {
            return None;
        }
        *result = [left as u8, top as u8, right as u8, bottom as u8];
    }
    Some(bounds)
}

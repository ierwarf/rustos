//! Dubeolsik (KS X 5002 "2-set") Hangul syllable composer.
//!
//! Pure state machine plus the [`HangulEngine`] adapter behind the
//! compositor's `zwp_text_input_v3` input method (`text_input.rs`). The
//! composer owns no I/O: callers feed ASCII keys and receive the syllable that
//! just became final plus the current preedit.

use keyboard_core::Modifiers;

use super::text_input::{Engine, Process};

/// Initial consonants in Unicode syllable order, keyed by their dubeolsik key.
const LEADS: &[u8; 19] = b"rRseEfaqQtTdwWczxvg";
/// Vowels in syllable order; `0` marks vowels that are only reachable as a
/// combination (ㅘ ㅙ ㅚ ㅝ ㅞ ㅟ ㅢ).
const VOWELS: [u8; 21] = [
    b'k', b'o', b'i', b'O', b'j', b'p', b'u', b'P', b'h', 0, 0, 0, b'y', b'n', 0, 0, 0, b'b', b'm',
    0, b'l',
];
/// Offset of each initial consonant from U+3131 (compatibility jamo).
const LEAD_JAMO: [u8; 19] = [
    0, 1, 3, 6, 7, 8, 16, 17, 18, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
];
/// Final-consonant index an initial consonant can also act as (`0`: cannot).
const LEAD_TO_TAIL: [u8; 19] = [
    1, 2, 4, 7, 0, 8, 16, 17, 0, 19, 20, 21, 22, 0, 23, 24, 25, 26, 27,
];
/// Initial consonant a simple final becomes when a vowel follows it.
const TAIL_TO_LEAD: [u8; 28] = [
    0, 0, 1, 0, 2, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0, 0, 6, 7, 0, 9, 10, 11, 12, 14, 15, 16, 17, 18,
];
/// `(first, last, combined)` compound finals. Also the split table used by
/// vowel resyllabification and backspace.
const TAIL_PAIRS: [(u8, u8, u8); 11] = [
    (1, 19, 3),
    (4, 22, 5),
    (4, 27, 6),
    (8, 1, 9),
    (8, 16, 10),
    (8, 17, 11),
    (8, 19, 12),
    (8, 25, 13),
    (8, 26, 14),
    (8, 27, 15),
    (17, 19, 18),
];
const VOWEL_PAIRS: [(u8, u8, u8); 7] = [
    (8, 0, 9),
    (8, 1, 10),
    (8, 20, 11),
    (13, 4, 14),
    (13, 5, 15),
    (13, 20, 16),
    (18, 20, 19),
];

/// The syllable being composed: initial, vowel and final (`0` = no final).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Hangul {
    lead: Option<u8>,
    vowel: Option<u8>,
    tail: u8,
}

impl Hangul {
    pub(super) fn is_empty(&self) -> bool {
        self.lead.is_none() && self.vowel.is_none()
    }

    /// The preedit character for what has been typed so far.
    pub(super) fn preview(&self) -> Option<char> {
        let code = match (self.lead, self.vowel) {
            (Some(lead), Some(vowel)) => {
                0xac00 + u32::from(lead) * 588 + u32::from(vowel) * 28 + u32::from(self.tail)
            }
            (Some(lead), None) => 0x3131 + u32::from(LEAD_JAMO[usize::from(lead)]),
            (None, Some(vowel)) => 0x314f + u32::from(vowel),
            (None, None) => return None,
        };
        char::from_u32(code)
    }

    /// Finalize the preedit and start over.
    pub(super) fn commit(&mut self) -> Option<char> {
        let text = self.preview();
        *self = Self::default();
        text
    }

    /// Feed one ASCII key (`q`..`m`, plus upper case for the shifted jamo).
    /// `None`: not a jamo key and nothing changed. `Some(done)`: the key was
    /// consumed; `done` is the syllable that just became final, if any.
    pub(super) fn key(&mut self, key: u8) -> Option<Option<char>> {
        let lead = LEADS.iter().position(|&candidate| candidate == key);
        let vowel = VOWELS
            .iter()
            .position(|&candidate| candidate != 0 && candidate == key);
        if let Some(lead) = lead {
            let lead = lead as u8;
            let tail = LEAD_TO_TAIL[usize::from(lead)];
            if self.lead.is_some() && self.vowel.is_some() && tail != 0 {
                if self.tail == 0 {
                    self.tail = tail;
                    return Some(None);
                }
                if let Some(&(_, _, combined)) = TAIL_PAIRS
                    .iter()
                    .find(|&&(first, last, _)| first == self.tail && last == tail)
                {
                    self.tail = combined;
                    return Some(None);
                }
            }
            let done = self.commit();
            self.lead = Some(lead);
            return Some(done);
        }
        let vowel = vowel? as u8;
        if self.vowel.is_none() {
            self.vowel = Some(vowel);
            return Some(None);
        }
        if self.tail != 0 {
            // The final moves to the next syllable; a compound final leaves
            // its first half behind.
            let mut moved = self.tail;
            self.tail = 0;
            if let Some(&(first, last, _)) = TAIL_PAIRS
                .iter()
                .find(|&&(_, _, combined)| combined == moved)
            {
                self.tail = first;
                moved = last;
            }
            let done = self.commit();
            self.lead = Some(TAIL_TO_LEAD[usize::from(moved)]);
            self.vowel = Some(vowel);
            return Some(done);
        }
        if let Some(&(_, _, combined)) = VOWEL_PAIRS
            .iter()
            .find(|&&(first, last, _)| Some(first) == self.vowel && last == vowel)
        {
            self.vowel = Some(combined);
            return Some(None);
        }
        let done = self.commit();
        self.vowel = Some(vowel);
        Some(done)
    }

    /// Undo the last jamo. `false`: nothing was being composed.
    pub(super) fn backspace(&mut self) -> bool {
        if self.tail != 0 {
            self.tail = TAIL_PAIRS
                .iter()
                .find(|&&(_, _, combined)| combined == self.tail)
                .map_or(0, |&(first, _, _)| first);
        } else if let Some(vowel) = self.vowel {
            self.vowel = VOWEL_PAIRS
                .iter()
                .find(|&&(_, _, combined)| combined == vowel)
                .map(|&(first, _, _)| first);
        } else if self.lead.is_some() {
            self.lead = None;
        } else {
            return false;
        }
        true
    }
}

/// Dedicated Hangul key (evdev), forwarded by the host viewer.
const KEY_HANGEUL: u32 = 122;
const KEY_BACKSPACE: u32 = 14;
/// Modifier and lock keys neither end a composition nor start one.
const MODIFIER_KEYS: [u32; 10] = [29, 42, 54, 56, 58, 69, 70, 97, 100, 125];

/// Dubeolsik engine for the text-input input method.
#[derive(Default)]
pub(super) struct HangulEngine {
    active: bool,
    composer: Hangul,
}

impl Engine for HangulEngine {
    fn is_toggle_key(&self, code: u32) -> bool {
        code == KEY_HANGEUL
    }

    fn toggle(&mut self) {
        self.active = !self.active;
    }

    fn is_active(&self) -> bool {
        self.active
    }

    fn process(&mut self, code: u32, modifiers: Modifiers) -> Process {
        if MODIFIER_KEYS.contains(&code) {
            return Process::Pass;
        }
        if modifiers.intersects(Modifiers::CTRL | Modifiers::ALT | Modifiers::META) {
            return Process::Flush;
        }
        if code == KEY_BACKSPACE {
            return if self.composer.backspace() {
                Process::Consume { commit: None }
            } else {
                Process::Pass
            };
        }
        let Some(key) = jamo_key(code, modifiers.contains(Modifiers::SHIFT)) else {
            return Process::Flush;
        };
        match self.composer.key(key) {
            Some(done) => Process::Consume {
                commit: done.map(String::from),
            },
            None => Process::Flush,
        }
    }

    fn preedit(&self) -> Option<String> {
        self.composer.preview().map(String::from)
    }

    fn commit(&mut self) -> Option<String> {
        self.composer.commit().map(String::from)
    }

    fn reset(&mut self) {
        self.composer = Hangul::default();
    }
}

/// ASCII key for an evdev letter code in Hangul mode. Shift only changes the
/// doubled consonants and ㅒ/ㅖ; every other letter keeps its lower-case jamo.
pub(super) fn jamo_key(evdev: u32, shift: bool) -> Option<u8> {
    let letter = match evdev {
        16 => b'q',
        17 => b'w',
        18 => b'e',
        19 => b'r',
        20 => b't',
        21 => b'y',
        22 => b'u',
        23 => b'i',
        24 => b'o',
        25 => b'p',
        30 => b'a',
        31 => b's',
        32 => b'd',
        33 => b'f',
        34 => b'g',
        35 => b'h',
        36 => b'j',
        37 => b'k',
        38 => b'l',
        44 => b'z',
        45 => b'x',
        46 => b'c',
        47 => b'v',
        48 => b'b',
        49 => b'n',
        50 => b'm',
        _ => return None,
    };
    Some(if shift && b"qwertop".contains(&letter) {
        letter.to_ascii_uppercase()
    } else {
        letter
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Type `keys`, returning everything committed followed by the preedit.
    fn type_keys(keys: &str) -> String {
        let mut composer = Hangul::default();
        let mut out = String::new();
        for key in keys.bytes() {
            let done = composer.key(key).expect("jamo key");
            out.extend(done);
        }
        out.extend(composer.preview());
        out
    }

    #[test]
    fn syllables_follow_dubeolsik() {
        assert_eq!(type_keys("gks"), "한");
        assert_eq!(type_keys("gksrmf"), "한글");
        assert_eq!(type_keys("dkssud"), "안녕");
        assert_eq!(type_keys("rkqt"), "값");
    }

    #[test]
    fn a_final_consonant_moves_forward_when_a_vowel_follows() {
        assert_eq!(type_keys("gksk"), "하나");
        assert_eq!(type_keys("rkqtk"), "갑사");
        assert_eq!(type_keys("ekfrk"), "달가");
    }

    #[test]
    fn compound_vowels_and_doubled_consonants() {
        assert_eq!(type_keys("hk"), "ㅘ");
        assert_eq!(type_keys("rhk"), "과");
        assert_eq!(type_keys("Rk"), "까");
        assert_eq!(type_keys("dlTek"), "있다");
        assert_eq!(type_keys("rml"), "긔");
    }

    #[test]
    fn lone_jamo_stay_preedit_until_the_next_key() {
        assert_eq!(type_keys("r"), "ㄱ");
        assert_eq!(type_keys("k"), "ㅏ");
        assert_eq!(type_keys("rr"), "ㄱㄱ");
        // ㅃ/ㄸ/ㅉ cannot be a final, so they start the next syllable.
        assert_eq!(type_keys("gkQ"), "하ㅃ");
    }

    #[test]
    fn backspace_peels_one_jamo_at_a_time() {
        let mut composer = Hangul::default();
        for key in b"rkqt" {
            composer.key(*key);
        }
        assert_eq!(composer.preview(), Some('값'));
        assert!(composer.backspace());
        assert_eq!(composer.preview(), Some('갑'));
        assert!(composer.backspace());
        assert_eq!(composer.preview(), Some('가'));
        assert!(composer.backspace());
        assert_eq!(composer.preview(), Some('ㄱ'));
        assert!(composer.backspace());
        assert!(composer.is_empty());
        assert!(!composer.backspace());
    }

    #[test]
    fn non_jamo_keys_are_not_consumed() {
        let mut composer = Hangul::default();
        assert_eq!(composer.key(b'1'), None);
        assert_eq!(composer.key(b' '), None);
        assert!(composer.is_empty());
    }

    #[test]
    fn evdev_letters_map_to_the_physical_dubeolsik_layout() {
        assert_eq!(jamo_key(34, false), Some(b'g'));
        assert_eq!(jamo_key(37, false), Some(b'k'));
        assert_eq!(jamo_key(49, false), Some(b'n'));
        assert_eq!(jamo_key(19, true), Some(b'R'));
        assert_eq!(jamo_key(31, true), Some(b's'));
        assert_eq!(jamo_key(57, false), None);
    }
}

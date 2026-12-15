//! Which DOS drive letters exist, as a Windows process sees them.
//!
//! vfsd owns the volumes (`/partitions/<X>`); the kernel keeps no copy of the
//! table. A letter exists when its mount root answers, so a volume vfsd drops
//! or never mounted disappears from `GetLogicalDrives`, `\??` and `\Device`
//! together. `C:` is always reported: it is the profile's drive root even
//! before vfsd publishes it, and its absence would make every `C:\` path fail
//! before the real error is visible.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustos_user_abi::platform::layout;

use super::super::linux::service_ops::vfs_meta;

/// `A:` and `B:` are floppy letters; volumes start at `C:` and end at `Y:`
/// (`Z:` is the host root).
const FIRST_LETTER: u8 = b'c';
const LAST_LETTER: u8 = b'y';
const DRIVE_FIXED: u8 = 3;

/// Bit `n` is set for the letter `A + n`.
pub(super) type DriveMap = u32;

pub(super) fn letter_bit(letter: char) -> DriveMap {
    1 << (letter.to_ascii_lowercase() as u8 - b'a')
}

/// The mounted letters, probing each mount root through `probe`.
pub(super) fn drive_map_with(mut probe: impl FnMut(char) -> bool) -> DriveMap {
    let mut map = letter_bit('c');
    for letter in (FIRST_LETTER + 1)..=LAST_LETTER {
        let letter = char::from(letter);
        if probe(letter) {
            map |= letter_bit(letter);
        }
    }
    map
}

pub(super) fn mounted_drive_map() -> DriveMap {
    drive_map_with(|letter| {
        vfs_meta::kernel_vfs_statx_path(&format!(
            "{}/{}",
            layout::DRIVES_ROOT,
            letter.to_ascii_uppercase()
        ))
        .is_ok()
    })
}

/// The letters set in `map`, lower case, in alphabetical order.
pub(super) fn letters(map: DriveMap) -> impl Iterator<Item = char> {
    (b'a'..=b'z')
        .filter(move |letter| map & letter_bit(char::from(*letter)) != 0)
        .map(char::from)
}

/// `\Device\HarddiskVolumeN` for a letter: `C:` is volume 1 and each later
/// letter is the next number, so the name is stable for as long as the letter.
pub(super) fn device_for_letter(letter: char) -> String {
    format!("\\Device\\HarddiskVolume{}", letter.to_ascii_lowercase() as u8 - b'c' + 1)
}

/// `X` of `\??\X:` or `\DosDevices\X:` (any case); `None` for any other name.
pub(super) fn dos_device_letter(name: &str) -> Option<char> {
    let lower = name.to_ascii_lowercase();
    let tail = lower
        .strip_prefix("\\??\\")
        .or_else(|| lower.strip_prefix("\\dosdevices\\"))?;
    let bytes = tail.as_bytes();
    if bytes.len() == 2 && bytes[1] == b':' && (FIRST_LETTER..=LAST_LETTER).contains(&bytes[0]) {
        Some(char::from(bytes[0]))
    } else {
        None
    }
}

/// `PROCESS_DEVICEMAP_INFORMATION.Query`: the letter bitmap, then one drive
/// type per letter (`DRIVE_FIXED` for a volume, `DRIVE_UNKNOWN` otherwise).
pub(super) const DEVICE_MAP_QUERY_BYTES: usize = 36;

pub(super) fn encode_device_map(map: DriveMap) -> [u8; DEVICE_MAP_QUERY_BYTES] {
    let mut out = [0_u8; DEVICE_MAP_QUERY_BYTES];
    out[0..4].copy_from_slice(&map.to_le_bytes());
    for (index, slot) in out[4..].iter_mut().enumerate().take(26) {
        if map & (1 << index) != 0 {
            *slot = DRIVE_FIXED;
        }
    }
    out
}

/// Entries of the `\??` object directory: one symbolic link per drive.
pub(super) fn dos_device_entries(map: DriveMap) -> Vec<String> {
    letters(map).map(|letter| format!("{}:", letter.to_ascii_uppercase())).collect()
}

/// Entries of the `\Device` object directory for the drives in `map`.
pub(super) fn volume_device_entries(map: DriveMap) -> Vec<String> {
    letters(map)
        .map(|letter| {
            let device = device_for_letter(letter);
            String::from(&device["\\Device\\".len()..])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_is_always_present_and_only_answering_roots_add_letters() {
        assert_eq!(drive_map_with(|_| false), letter_bit('c'));
        let map = drive_map_with(|letter| matches!(letter, 'd' | 'f'));
        assert_eq!(letters(map).collect::<Vec<_>>(), ['c', 'd', 'f']);
        // Probing never reaches A:, B: or Z:.
        let mut probed = Vec::new();
        drive_map_with(|letter| {
            probed.push(letter);
            false
        });
        assert_eq!(probed.first(), Some(&'d'));
        assert_eq!(probed.last(), Some(&'y'));
    }

    #[test]
    fn device_map_reports_fixed_disks_for_set_letters_only() {
        let map = drive_map_with(|letter| letter == 'e');
        let bytes = encode_device_map(map);
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 0b1_0100);
        assert_eq!(bytes[4 + 2], DRIVE_FIXED);
        assert_eq!(bytes[4 + 4], DRIVE_FIXED);
        assert_eq!(bytes[4 + 3], 0);
        assert_eq!(bytes[4 + 25], 0);
    }

    #[test]
    fn dos_device_names_parse_to_volume_letters() {
        assert_eq!(dos_device_letter("\\??\\D:"), Some('d'));
        assert_eq!(dos_device_letter("\\DosDevices\\e:"), Some('e'));
        assert_eq!(dos_device_letter("\\??\\C:"), Some('c'));
        for rejected in ["\\??\\A:", "\\??\\Z:", "\\??\\D:\\x", "\\??\\DD:", "\\Device\\D:", "D:"] {
            assert_eq!(dos_device_letter(rejected), None, "{rejected}");
        }
        assert_eq!(device_for_letter('C'), "\\Device\\HarddiskVolume1");
        assert_eq!(device_for_letter('d'), "\\Device\\HarddiskVolume2");
        assert_eq!(device_for_letter('y'), "\\Device\\HarddiskVolume23");
    }

    #[test]
    fn object_directories_list_the_mounted_letters() {
        let map = drive_map_with(|letter| letter == 'd');
        assert_eq!(dos_device_entries(map), ["C:", "D:"]);
        assert_eq!(volume_device_entries(map), ["HarddiskVolume1", "HarddiskVolume2"]);
    }
}

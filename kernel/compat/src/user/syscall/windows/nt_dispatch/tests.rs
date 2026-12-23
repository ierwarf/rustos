    use super::*;
    use rustos_user_abi::syscall::{encode_two_path_payload, decode_two_path_payload, VfsStatFsWire};

    #[test]
    fn section_window_joins_short_reads_and_excludes_the_stale_tail() {
        let mut buf = [0xff; 8];
        let got = super::fill_section_window(9, &mut buf, |at, out| {
            let n = (14 - at).min(2) as usize;
            out[..n].fill(at as u8);
            Ok(n)
        }).unwrap();
        assert_eq!(&buf[..got], &[9, 9, 11, 11, 13]);
        assert!(super::fill_section_window(0, &mut buf, |_, _| Ok(9)).is_err());
        assert!(super::fill_section_window(0, &mut buf, |_, _| Err(5)).is_err());
    }

    #[test]
    fn win32_va_search_starts_at_the_admitted_edge_in_both_directions() {
        for (top_down, expected) in [
            (false, paging::USER_SPACE_BASE),
            (true, paging::USER_SPACE_END_EXCLUSIVE - WIN32_ALLOCATION_GRANULARITY),
        ] {
            let mut probes = 0;
            let selected = search_win32_va(PAGE_SIZE, top_down, |start, end| {
                probes += 1;
                assert_eq!(start, expected);
                assert_eq!(end, expected + PAGE_SIZE);
                Ok(None)
            });
            assert_eq!(selected, Some(expected));
            assert_eq!(probes, 1);
        }
        let aperture = paging::USER_SPACE_END_EXCLUSIVE - paging::USER_SPACE_BASE;
        assert_eq!(
            search_win32_va(aperture, true, |_, end| {
                assert_eq!(end, paging::USER_SPACE_END_EXCLUSIVE);
                Ok(None)
            }),
            Some(paging::USER_SPACE_BASE)
        );
        for len in [0, PAGE_SIZE - 1, aperture + PAGE_SIZE] {
            assert_eq!(
                search_win32_va(len, false, |_, _| panic!("invalid span must not probe")),
                None
            );
        }
    }

    #[test]
    fn win32_va_search_skips_reserved_spans_and_independent_mapped_leaves() {
        let granule = WIN32_ALLOCATION_GRANULARITY;
        let offset = 8192 * granule;
        let low = paging::USER_SPACE_BASE;
        let high = paging::USER_SPACE_END_EXCLUSIVE;
        let lower_leaf = low + offset + PAGE_SIZE;
        let upper_leaf = high - offset - 2 * PAGE_SIZE;
        for (top_down, reservation, leaf, expected) in [
            (false, low..low + offset, lower_leaf, low + offset + granule),
            (true, high - offset..high, upper_leaf, high - offset - 2 * granule),
        ] {
            let mut probes = 0;
            let selected = search_win32_va(granule, top_down, |start, end| {
                probes += 1;
                if start < reservation.end && end > reservation.start {
                    Ok(Some(reservation.clone()))
                } else if (start..end).contains(&leaf) {
                    Ok(Some(leaf..leaf + PAGE_SIZE))
                } else {
                    Ok(None)
                }
            });
            assert_eq!(selected, Some(expected));
            assert_eq!(probes, 3);
        }
    }

    #[test]
    fn win32_va_search_stops_on_a_page_table_error() {
        let mut probes = 0;
        let selected = search_win32_va(PAGE_SIZE, false, |_, _| {
            probes += 1;
            Err(paging::AddressSpaceError::NotMapped)
        });
        assert_eq!(selected, None);
        assert_eq!(probes, 1);
    }

    #[test]
    fn exiting_process_drops_only_its_own_delete_on_close_marks() {
        const EXITING: u64 = 0x7e57_0001;
        const OTHER: u64 = 0x7e57_0002;
        {
            let mut marks = DELETE_ON_CLOSE_FDS.lock();
            marks.extend([(EXITING, 3), (EXITING, 4), (OTHER, 3)]);
        }
        forget_delete_on_close_process(EXITING);
        let marks = DELETE_ON_CLOSE_FDS.lock();
        assert!(marks.iter().all(|&(pid, _)| pid != EXITING));
        assert!(marks.contains(&(OTHER, 3)));
        drop(marks);
        forget_delete_on_close_process(OTHER);
    }

    #[test]
    fn encode_two_path_payload_roundtrip_and_bounds() {
        let mut buf = [0u8; 512];
        let len = encode_two_path_payload(b"/tmp/old.txt", b"/tmp/new.txt", &mut buf)
            .expect("should encode two short paths");
        assert_eq!(len, 4 + 12 + 12);
        let (first, second) = decode_two_path_payload(&buf[..len]).expect("should decode");
        assert_eq!(first, b"/tmp/old.txt");
        assert_eq!(second, b"/tmp/new.txt");

        let mut small = [0u8; 10];
        assert!(encode_two_path_payload(b"/tmp/a", b"/tmp/b", &mut small).is_none());
    }

    #[test]
    fn parse_file_rename_info_and_resolve_target() {
        let name: Vec<u16> = "renamed.txt".encode_utf16().collect();
        let name_bytes_len = name.len() * 2;
        let mut buf = vec![0u8; 20 + name_bytes_len];
        buf[0] = 1; // ReplaceIfExists = TRUE
        buf[8..16].copy_from_slice(&0u64.to_le_bytes());
        buf[16..20].copy_from_slice(&(name_bytes_len as u32).to_le_bytes());
        for (i, ch) in name.iter().enumerate() {
            buf[20 + i * 2..22 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        let (replace, root_dir, parsed) = parse_file_rename_info(&buf).expect("valid rename info");
        assert!(replace);
        assert_eq!(root_dir, 0);
        assert_eq!(parsed, "renamed.txt");
        assert_eq!(
            resolve_rename_target_posix("/partitions/C/dir/old.txt", root_dir, &parsed),
            "/partitions/C/dir/renamed.txt"
        );
    }

    #[test]
    fn encode_volume_size_and_attribute_info() {
        let statfs = VfsStatFsWire {
            f_type: 0x4d44, // MSDOS_SUPER_MAGIC
            f_bsize: 4096,
            f_blocks: 1024,
            f_bfree: 512,
            f_bavail: 500,
            f_namelen: 255,
            f_frsize: 4096,
            ..Default::default()
        };
        let size_bytes = encode_file_fs_size_info(&statfs);
        assert_eq!(u64::from_le_bytes(size_bytes[0..8].try_into().unwrap()), 1024);
        assert_eq!(u64::from_le_bytes(size_bytes[8..16].try_into().unwrap()), 500);
        assert_eq!(u32::from_le_bytes(size_bytes[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(size_bytes[20..24].try_into().unwrap()), 512);

        let (attr_bytes, overflow) =
            encode_file_fs_attribute_info(&statfs, 64).expect("attribute info");
        assert!(!overflow);
        assert_eq!(u32::from_le_bytes(attr_bytes[0..4].try_into().unwrap()), 6);
        assert_eq!(i32::from_le_bytes(attr_bytes[4..8].try_into().unwrap()), 255);
        assert_eq!(u32::from_le_bytes(attr_bytes[8..12].try_into().unwrap()), 10);
        assert_eq!(attr_bytes.len(), 22);
    }

    #[test]
    fn desired_access_wants_write_includes_generic_all() {
        assert!(nt_desired_access_wants_write(0x1000_0000)); // GENERIC_ALL
        assert!(nt_desired_access_wants_write(0x4000_0000)); // GENERIC_WRITE
        assert!(nt_desired_access_wants_write(0x0000_0002)); // FILE_WRITE_DATA
        assert!(nt_desired_access_wants_write(0x0000_0004)); // FILE_APPEND_DATA
        assert!(nt_desired_access_wants_write(0x0001_0000)); // DELETE
        assert!(!nt_desired_access_wants_write(0x8000_0000)); // GENERIC_READ
        assert!(!nt_desired_access_wants_write(0x0000_0001)); // FILE_READ_DATA
    }

    #[test]
    fn translate_dos_path_routes_writable_c_paths_to_the_published_root_and_keeps_system32_ro() {
        let shipped = platform_profile::parse_text(include_str!(
            "../../../../../../../assets/ui/bundle/ui.conf"
        ))
        .expect("shipped ui.conf parses")
        .to_windows()
        .expect("shipped platform is representable");
        // Identical republication is accepted, so tests may share the slot.
        platform::publish(shipped).expect("shipped platform publishes");
        let root = shipped.drive_c();
        let user = shipped.user().to_ascii_lowercase();
        assert_eq!(
            translate_dos_path("c:/windows/system32/kernel32.dll"),
            (format!("{SYSTEM_IMAGE_ROOT}/System32/kernel32.dll"), None)
        );
        assert_eq!(
            translate_dos_path(&format!("c:/users/{user}/AppData/Local/Kakao/KakaoTalk/pref.ini")),
            (format!("{root}/users/{user}/appdata/local/kakao/kakaotalk/pref.ini"), None)
        );
        assert_eq!(
            translate_dos_path("C:/ProgramData/Kakao"),
            (format!("{root}/programdata/kakao"), None)
        );
        assert_eq!(
            translate_dos_path("C:/windows/temp/test.tmp"),
            (format!("{root}/windows/temp/test.tmp"), None)
        );
        assert_eq!(
            translate_dos_path("C:/windows/win.ini"),
            (format!("{root}/windows/win.ini"), Some(format!("{SYSTEM_IMAGE_ROOT}/win.ini")))
        );
        assert_eq!(translate_dos_path("C:"), (String::from(root), None));
        assert_eq!(
            resolve_rename_target_posix(
                &format!("{root}/users/{user}/appdata/local/pref.tmp"),
                0,
                "Pref.ini"
            ),
            format!("{root}/users/{user}/appdata/local/pref.ini")
        );
        assert!(platform::is_drive_c_path(root));
        assert!(platform::is_drive_c_path(&format!("{root}/x")));
        assert!(!platform::is_drive_c_path(&format!("{root}x")));
    }

    #[test]
    fn later_drive_letters_map_to_the_vfsd_drive_namespace() {
        assert_eq!(translate_dos_path("d:/Games/save.dat"), (String::from("/partitions/D/Games/save.dat"), None));
        assert_eq!(translate_dos_path("E:"), (String::from("/partitions/E"), None));
        assert_eq!(translate_dos_path("e:/"), (String::from("/partitions/E"), None));
        // `Z:` stays the POSIX root; a relative name that merely starts like a
        // drive ("d:file") is not a drive-rooted path.
        assert_eq!(translate_dos_path("z:/etc/passwd"), (String::from("/etc/passwd"), None));
        assert_eq!(translate_dos_path("d:file"), (String::from("/d:file"), None));
        assert_eq!(drive_letter_split("9:/x"), None);
        assert_eq!(drive_letter_split("dd:/x"), None);
    }

    #[test]
    fn file_all_information_places_each_part_at_its_offset() {
        let bytes = encode_file_all_information(&FileAllInfo {
            times: [1, 2, 3, 4],
            attributes: 0x10,
            allocation_size: 8192,
            end_of_file: 5000,
            links: 3,
            directory: true,
            index_number: 77,
            position: 9,
        });
        let at = |offset: usize| i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        assert_eq!((at(0), at(8), at(16), at(24)), (1, 2, 3, 4));
        assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 0x10);
        assert_eq!((at(40), at(48)), (8192, 5000));
        assert_eq!(u32::from_le_bytes(bytes[56..60].try_into().unwrap()), 3);
        assert_eq!(bytes[61], 1, "Directory");
        assert_eq!((at(64), at(80)), (77, 9));
        assert_eq!(u32::from_le_bytes(bytes[96..100].try_into().unwrap()), 0, "empty name");
    }

    #[test]
    fn volume_information_encoders_follow_the_windows_layouts() {
        let statfs = rustos_user_abi::syscall::VfsStatFsWire {
            f_bsize: 4096,
            f_blocks: 1000,
            f_bfree: 400,
            f_bavail: 300,
            f_fsid: [0x1234, 0x10000],
            ..Default::default()
        };
        let full = encode_file_fs_full_size_info(&statfs);
        assert_eq!(u64::from_le_bytes(full[0..8].try_into().unwrap()), 1000);
        assert_eq!(u64::from_le_bytes(full[8..16].try_into().unwrap()), 300, "caller-available");
        assert_eq!(u64::from_le_bytes(full[16..24].try_into().unwrap()), 400, "actually available");
        assert_eq!(u32::from_le_bytes(full[24..28].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(full[28..32].try_into().unwrap()), 512);
        let volume = encode_file_fs_volume_info(&statfs);
        assert_eq!(u32::from_le_bytes(volume[8..12].try_into().unwrap()), 0x11234);
        assert_eq!(u32::from_le_bytes(volume[12..16].try_into().unwrap()), 0, "no label");
    }

    #[test]
    fn image_name_results_point_into_their_own_buffer() {
        let text: Vec<u16> = "C:\\a.exe".encode_utf16().collect();
        let bytes = unicode_string_result(0x5000, &text);
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]) as usize, text.len() * 2);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]) as usize, text.len() * 2 + 2);
        assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 0x5010);
        assert_eq!(bytes.len(), 16 + text.len() * 2 + 2);
    }

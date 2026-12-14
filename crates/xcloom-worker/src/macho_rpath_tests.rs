use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const LC_UUID: u32 = 0x1b;
const UUID_COMMAND: [u8; 24] = [
    0x1b, 0, 0, 0, 24, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const SECTION_FILL: u8 = 0xab;
const LINKEDIT_FILL: u8 = 0xcd;

fn map_of(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(from, to)| (from.to_string(), to.to_string()))
        .collect()
}

fn name16(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

fn rpath_command(path: &str) -> Vec<u8> {
    let size = (12 + path.len() + 1).div_ceil(8) * 8;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&LC_RPATH.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&12u32.to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.resize(size, 0);
    out
}

fn segment_command(
    name: &str,
    fileoff: u64,
    filesize: u64,
    section: Option<(u32, u64)>,
) -> Vec<u8> {
    let size = SEGMENT_COMMAND_64_LEN + if section.is_some() { SECTION_64_LEN } else { 0 };
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&name16(name));
    out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    out.extend_from_slice(&0x4000u64.to_le_bytes()); // vmsize
    out.extend_from_slice(&fileoff.to_le_bytes());
    out.extend_from_slice(&filesize.to_le_bytes());
    out.extend_from_slice(&5u32.to_le_bytes()); // maxprot
    out.extend_from_slice(&5u32.to_le_bytes()); // initprot
    out.extend_from_slice(&u32::from(section.is_some()).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    if let Some((offset, section_size)) = section {
        out.extend_from_slice(&name16("__text"));
        out.extend_from_slice(&name16(name));
        out.extend_from_slice(&(0x1_0000_0000u64 + u64::from(offset)).to_le_bytes()); // addr
        out.extend_from_slice(&section_size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&[0u8; 28]); // align, reloff, nreloc, flags, reserved1-3
    }
    assert_eq!(out.len(), size);
    out
}

/// A small arm64 executable image: `__TEXT` with one 16-byte section at `section_offset`,
/// the run paths, an `LC_UUID`, and a 16-byte `__LINKEDIT`. The section offset sets how much
/// padding follows the load commands.
fn synthetic_macho(cputype: u32, rpaths: &[&str], section_offset: usize) -> Vec<u8> {
    let text_end = section_offset + 16;
    let mut commands = vec![segment_command(
        "__TEXT",
        0,
        text_end as u64,
        Some((section_offset as u32, 16)),
    )];
    commands.extend(rpaths.iter().map(|path| rpath_command(path)));
    commands.push(UUID_COMMAND.to_vec());
    commands.push(segment_command("__LINKEDIT", text_end as u64, 16, None));
    let sizeofcmds: usize = commands.iter().map(Vec::len).sum();
    assert!(
        MACH_HEADER_64_LEN + sizeofcmds <= section_offset,
        "section offset {section_offset} is inside the {sizeofcmds}-byte load commands"
    );
    let mut out = Vec::with_capacity(text_end + 16);
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out.extend_from_slice(&(commands.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    for command in &commands {
        out.extend_from_slice(command);
    }
    out.resize(section_offset, 0);
    out.resize(text_end, SECTION_FILL);
    out.resize(text_end + 16, LINKEDIT_FILL);
    out
}

/// Load commands end of the image built by [`synthetic_macho`] with these run paths.
fn commands_end(rpaths: &[&str]) -> usize {
    let image = synthetic_macho(CPU_TYPE_ARM64, rpaths, 4096);
    MACH_HEADER_64_LEN + le32(&image, 20).unwrap() as usize
}

fn fat_file(fat64: bool, slices: &[Vec<u8>]) -> Vec<u8> {
    let entry_len = if fat64 { 32 } else { 20 };
    let mut out = Vec::new();
    out.extend_from_slice(&(if fat64 { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    out.resize(8 + slices.len() * entry_len, 0);
    for (index, slice) in slices.iter().enumerate() {
        let offset = out.len().div_ceil(16) * 16;
        out.resize(offset, 0);
        out.extend_from_slice(slice);
        let at = 8 + index * entry_len;
        let cputype = le32(slice, 4).unwrap();
        out[at..at + 4].copy_from_slice(&cputype.to_be_bytes());
        if fat64 {
            out[at + 8..at + 16].copy_from_slice(&(offset as u64).to_be_bytes());
            out[at + 16..at + 24].copy_from_slice(&(slice.len() as u64).to_be_bytes());
            out[at + 24..at + 28].copy_from_slice(&4u32.to_be_bytes());
        } else {
            out[at + 8..at + 12].copy_from_slice(&(offset as u32).to_be_bytes());
            out[at + 12..at + 16].copy_from_slice(&(slice.len() as u32).to_be_bytes());
            out[at + 16..at + 20].copy_from_slice(&4u32.to_be_bytes());
        }
    }
    out
}

/// Run paths of every 64-bit slice, in file order.
fn rpaths_of(bytes: &[u8]) -> Vec<Vec<String>> {
    macho64_slice_ranges(bytes)
        .unwrap()
        .into_iter()
        .map(|range| {
            let image = &bytes[range];
            parse_load_commands(image)
                .unwrap()
                .commands
                .iter()
                .filter(|command| command.cmd == LC_RPATH)
                .map(|command| {
                    let (_, path) = rpath_path(command_bytes(image, command)).unwrap();
                    String::from_utf8(path.to_vec()).unwrap()
                })
                .collect()
        })
        .collect()
}

/// `(cmd, size)` of every load command of a thin image.
fn command_list(image: &[u8]) -> Vec<(u32, usize)> {
    let commands = parse_load_commands(image).unwrap();
    assert_eq!(
        commands.walked_end, commands.end,
        "load commands must fill sizeofcmds"
    );
    commands.commands.iter().map(|c| (c.cmd, c.size)).collect()
}

const OLD: &str = "/old/dd/Build/Products/Debug";
const OLD_RPATH: &str = "/old/dd/Build/Products/Debug/PackageFrameworks";
const SECOND_RPATH: &str = "@executable_path/Frameworks";

#[test]
fn same_length_rewrite_changes_only_the_path() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
    let before = bytes.clone();
    let n = rewrite_rpath_prefixes(
        &mut bytes,
        &map_of(&[(OLD, "/new/dd/Build/Products/Debug")]),
    )
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![
            "/new/dd/Build/Products/Debug/PackageFrameworks".to_string(),
            SECOND_RPATH.to_string()
        ]]
    );
    assert_eq!(bytes.len(), before.len());
    assert_eq!(command_list(&bytes), command_list(&before));
    let changed: Vec<usize> = (0..bytes.len())
        .filter(|&i| bytes[i] != before[i])
        .collect();
    assert_eq!(changed.len(), 3, "only 'old' -> 'new' differs: {changed:?}");
}

#[test]
fn shorter_rewrite_keeps_the_command_size_and_zeroes_the_tail() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
    let before = bytes.clone();
    let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, "/n")])).unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![
            "/n/PackageFrameworks".to_string(),
            SECOND_RPATH.to_string()
        ]]
    );
    assert_eq!(command_list(&bytes), command_list(&before));
    assert_eq!(
        le32(&bytes, 20),
        le32(&before, 20),
        "sizeofcmds is unchanged"
    );
    let commands = parse_load_commands(&bytes).unwrap();
    let rpath = commands
        .commands
        .iter()
        .find(|c| c.cmd == LC_RPATH)
        .unwrap();
    let body = command_bytes(&bytes, rpath);
    let path_end = 12 + "/n/PackageFrameworks".len();
    assert!(
        body[path_end..].iter().all(|&b| b == 0),
        "the rest of the command is zero"
    );
    assert_eq!(bytes[commands.end..], before[commands.end..]);
}

#[test]
fn longer_rewrite_grows_the_command_into_the_padding() {
    let section_offset = 1024;
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], section_offset);
    let before = bytes.clone();
    let new_root = format!("/new/{}", "d".repeat(100));
    let new_rpath = format!("{new_root}/PackageFrameworks");
    let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![new_rpath.clone(), SECOND_RPATH.to_string()]]
    );
    assert_eq!(bytes.len(), before.len());

    let old_size = (12 + OLD_RPATH.len() + 1).div_ceil(8) * 8;
    let new_size = (12 + new_rpath.len() + 1).div_ceil(8) * 8;
    let growth = new_size - old_size;
    assert!(growth > 0);
    assert_eq!(le32(&bytes, 16), le32(&before, 16), "ncmds is unchanged");
    assert_eq!(
        le32(&bytes, 20).unwrap(),
        le32(&before, 20).unwrap() + growth as u32
    );

    // Every other command is the same bytes, moved by the growth.
    let old_commands = parse_load_commands(&before).unwrap();
    let new_commands = parse_load_commands(&bytes).unwrap();
    assert_eq!(new_commands.walked_end, new_commands.end);
    assert_eq!(old_commands.commands.len(), new_commands.commands.len());
    for (index, (old, new)) in old_commands
        .commands
        .iter()
        .zip(&new_commands.commands)
        .enumerate()
    {
        assert_eq!(old.cmd, new.cmd);
        if index == 1 {
            assert_eq!(new.size, new_size);
            assert_eq!(new.size % 8, 0);
            continue;
        }
        assert_eq!(new.offset, old.offset + if index > 1 { growth } else { 0 });
        assert_eq!(
            command_bytes(&bytes, new),
            command_bytes(&before, old),
            "command {index}"
        );
    }
    assert_eq!(new_commands.commands[3].cmd, LC_UUID);
    assert_eq!(
        command_bytes(&bytes, &new_commands.commands[3]),
        UUID_COMMAND
    );
    // The rest of the padding is still zero and the content did not move.
    assert!(bytes[new_commands.end..section_offset]
        .iter()
        .all(|&b| b == 0));
    assert_eq!(bytes[section_offset..], before[section_offset..]);
}

#[test]
fn longer_rewrite_that_exactly_fills_the_padding_succeeds() {
    // The old command is 64 bytes (12 + 46 + NUL, rounded up); 8 more bytes of padding.
    let section_offset = commands_end(&[OLD_RPATH]) + 8;
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], section_offset);
    // 6 more characters: 12 + 52 + NUL = 65 -> 72 bytes.
    let n = rewrite_rpath_prefixes(
        &mut bytes,
        &map_of(&[(OLD, "/old/dd/Build/Products/Debug-12345")]),
    )
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        MACH_HEADER_64_LEN + le32(&bytes, 20).unwrap() as usize,
        section_offset
    );
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![
            "/old/dd/Build/Products/Debug-12345/PackageFrameworks".to_string()
        ]]
    );
    assert!(bytes[section_offset..section_offset + 16]
        .iter()
        .all(|&b| b == SECTION_FILL));
}

#[test]
fn longer_rewrite_without_enough_padding_is_an_error_and_leaves_the_bytes() {
    let section_offset = commands_end(&[OLD_RPATH, SECOND_RPATH]) + 8;
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], section_offset);
    let before = bytes.clone();
    let new_root = format!("/new/{}", "d".repeat(100));
    let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
    let text = format!("{err:#}");
    // 12 + 123 + NUL = 136 bytes instead of 64.
    assert!(text.contains("need 72 more bytes"), "{text}");
    assert!(text.contains("only 8 bytes of padding"), "{text}");
    assert_eq!(bytes, before);
}

#[test]
fn longer_rewrite_into_padding_that_is_not_zero_is_an_error() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
    let end = commands_end(&[OLD_RPATH]);
    bytes[end + 3] = 0x7f;
    let before = bytes.clone();
    let new_root = format!("/new/{}", "d".repeat(100));
    let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
    assert!(format!("{err:#}").contains("not zero padding"), "{err:#}");
    assert_eq!(bytes, before);
}

#[test]
fn link_edit_offsets_limit_the_padding_too() {
    // No section content: the lowest offset is the __LINKEDIT segment's.
    let mut image = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
    let commands = parse_load_commands(&image).unwrap();
    let text = commands.commands[0];
    // Clear the section's file offset (as for a zero-fill section).
    let section_offset_field = text.offset + SEGMENT_COMMAND_64_LEN + 48;
    image[section_offset_field..section_offset_field + 4].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        first_content_offset(&image, &commands).unwrap(),
        Some(1024 + 16)
    );
    // And an LC_SYMTAB-style offset below it wins.
    let mut with_symtab = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
    let uuid = parse_load_commands(&with_symtab).unwrap().commands[2];
    let mut symtab = [0u8; 24];
    symtab[..4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
    symtab[4..8].copy_from_slice(&24u32.to_le_bytes());
    symtab[8..12].copy_from_slice(&600u32.to_le_bytes()); // symoff
    symtab[16..20].copy_from_slice(&900u32.to_le_bytes()); // stroff
    with_symtab[uuid.offset..uuid.offset + 24].copy_from_slice(&symtab);
    let commands = parse_load_commands(&with_symtab).unwrap();
    assert_eq!(
        first_content_offset(&with_symtab, &commands).unwrap(),
        Some(600)
    );
}

#[test]
fn non_matching_prefix_rewrites_nothing() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
    let before = bytes.clone();
    let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/elsewhere/dd", "/new")])).unwrap();
    assert_eq!(n, 0);
    assert_eq!(bytes, before);
    // An empty map, an empty `from` and `/` never match either.
    assert_eq!(rewrite_rpath_prefixes(&mut bytes, &[]).unwrap(), 0);
    assert_eq!(
        rewrite_rpath_prefixes(&mut bytes, &map_of(&[("", "/new"), ("/", "/new")])).unwrap(),
        0
    );
    // A map from a path to itself changes nothing.
    assert_eq!(
        rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, OLD)])).unwrap(),
        0
    );
    assert_eq!(bytes, before);
}

#[test]
fn string_prefix_that_is_not_a_path_prefix_does_not_match() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/bc/x", "/a/b", "/a/b/y"], 1024);
    let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/a/b", "/z")])).unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![
            "/a/bc/x".to_string(),
            "/z".to_string(),
            "/z/y".to_string()
        ]]
    );
}

#[test]
fn trailing_slashes_in_the_map_are_ignored() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/b/y", "/a/b"], 1024);
    let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[("/a/b/", "/z/")])).unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec!["/z/y".to_string(), "/z".to_string()]]
    );
}

#[test]
fn longest_from_wins() {
    let map = map_of(&[
        ("/a", "/short"),
        ("/a/b/c", "/longest"),
        ("/a/b", "/middle"),
    ]);
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &["/a/b/c/d", "/a/b/x", "/a/y"], 1024);
    assert_eq!(rewrite_rpath_prefixes(&mut bytes, &map).unwrap(), 3);
    assert_eq!(
        rpaths_of(&bytes),
        vec![vec![
            "/longest/d".to_string(),
            "/middle/x".to_string(),
            "/short/y".to_string()
        ]]
    );
}

#[test]
fn replacement_with_a_nul_byte_is_an_error() {
    let mut bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
    let before = bytes.clone();
    let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, "/new\0/x")])).unwrap_err();
    assert!(format!("{err:#}").contains("NUL"), "{err:#}");
    assert_eq!(bytes, before);
}

#[test]
fn fat_file_with_two_slices_is_rewritten_in_both() {
    let new_root = format!("/new/{}", "d".repeat(60));
    for fat64 in [false, true] {
        let arm = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 1024);
        let intel = synthetic_macho(CPU_TYPE_X86_64, &[SECOND_RPATH, OLD_RPATH, OLD], 2048);
        let mut bytes = fat_file(fat64, &[arm.clone(), intel.clone()]);
        let before = bytes.clone();
        let n = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap();
        assert_eq!(n, 3, "fat64={fat64}");
        assert_eq!(
            rpaths_of(&bytes),
            vec![
                vec![
                    format!("{new_root}/PackageFrameworks"),
                    SECOND_RPATH.to_string()
                ],
                vec![
                    SECOND_RPATH.to_string(),
                    format!("{new_root}/PackageFrameworks"),
                    new_root.clone()
                ],
            ]
        );
        // The fat header and the slice sizes did not change.
        assert_eq!(bytes.len(), before.len());
        let table = 8 + 2 * if fat64 { 32 } else { 20 };
        assert_eq!(bytes[..table], before[..table]);
        // Each slice equals the thin image rewritten on its own.
        let ranges = macho64_slice_ranges(&bytes).unwrap();
        for (range, thin) in ranges.into_iter().zip([arm, intel]) {
            let mut alone = thin;
            rewrite_rpath_prefixes(&mut alone, &map_of(&[(OLD, &new_root)])).unwrap();
            assert_eq!(bytes[range], alone[..]);
        }
    }
}

#[test]
fn fat_file_is_untouched_when_one_slice_has_no_room() {
    let arm = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 1024);
    let tight = synthetic_macho(CPU_TYPE_X86_64, &[OLD_RPATH], commands_end(&[OLD_RPATH]));
    let mut bytes = fat_file(false, &[arm, tight]);
    let before = bytes.clone();
    let new_root = format!("/new/{}", "d".repeat(60));
    let err = rewrite_rpath_prefixes(&mut bytes, &map_of(&[(OLD, &new_root)])).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("slice 1"), "{text}");
    assert!(text.contains("only 0 bytes of padding"), "{text}");
    assert_eq!(bytes, before);
}

#[test]
fn other_file_kinds_are_left_alone() {
    let map = map_of(&[(OLD, "/new")]);
    // 32-bit and big-endian Mach-O magics, a Java class file, text, and nothing at all.
    let mut class_file = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34];
    class_file.extend_from_slice(&[0x11; 200]);
    let inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xcf],
        b"#!/bin/sh\necho /old/dd/Build/Products/Debug/PackageFrameworks\n".to_vec(),
        [0xfeed_faceu32.to_le_bytes().to_vec(), vec![0u8; 100]].concat(),
        [MH_MAGIC_64.to_be_bytes().to_vec(), vec![0u8; 100]].concat(),
        class_file,
        // A fat header whose only slice is not a 64-bit Mach-O.
        fat_file(
            false,
            &[[0xfeed_faceu32.to_le_bytes().to_vec(), vec![0u8; 60]].concat()],
        ),
    ];
    for input in inputs {
        let mut bytes = input.clone();
        assert_eq!(
            rewrite_rpath_prefixes(&mut bytes, &map).unwrap(),
            0,
            "{input:02x?}"
        );
        assert_eq!(bytes, input);
    }
}

#[test]
fn truncated_and_corrupt_input_never_panics_or_half_writes() {
    let new_root = format!("/new/{}", "d".repeat(40));
    let map = map_of(&[(OLD, &new_root)]);
    let thin = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH, SECOND_RPATH], 512);
    let fat = fat_file(
        false,
        &[
            thin.clone(),
            synthetic_macho(CPU_TYPE_X86_64, &[OLD_RPATH], 512),
        ],
    );
    let fat64 = fat_file(true, std::slice::from_ref(&thin));
    let header_end = commands_end(&[OLD_RPATH, SECOND_RPATH]);

    for image in [&thin, &fat, &fat64] {
        // Every truncation.
        for len in 0..image.len() {
            let mut bytes = image[..len].to_vec();
            let before = bytes.clone();
            match rewrite_rpath_prefixes(&mut bytes, &map) {
                Ok(0) | Err(_) => assert_eq!(bytes, before, "truncated to {len}"),
                Ok(_) => assert_eq!(bytes.len(), before.len()),
            }
        }
        // Every byte of the headers and load commands replaced by a few values.
        for at in 0..(header_end + 64).min(image.len()) {
            for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut bytes = image.to_vec();
                bytes[at] = value;
                let before = bytes.clone();
                match rewrite_rpath_prefixes(&mut bytes, &map) {
                    Ok(0) | Err(_) => assert_eq!(bytes, before, "byte {at} = {value:#x}"),
                    Ok(_) => assert_eq!(bytes.len(), before.len()),
                }
                // The signature reader takes the same untrusted bytes.
                let _ = read_slice_signature(&before);
            }
        }
    }
    // A thin image cut inside its header or load commands is an error, not "no run paths".
    for len in [8, MACH_HEADER_64_LEN, header_end - 1] {
        let mut bytes = thin[..len].to_vec();
        assert!(
            rewrite_rpath_prefixes(&mut bytes, &map).is_err(),
            "truncated to {len}"
        );
    }
    // A fat file with one slice past the end of the file.
    let mut cut = fat[..fat.len() - 1].to_vec();
    let err = rewrite_rpath_prefixes(&mut cut, &map).unwrap_err();
    assert!(format!("{err:#}").contains("outside"), "{err:#}");
}

// ------------------------------------------------------------------- files, pure-Rust signer

fn write_executable(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn ad_hoc_options(identifier: &str) -> PureSignOptions {
    PureSignOptions {
        identifier: identifier.to_string(),
        team_id: String::new(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: SigningMaterial::AdHoc,
    }
}

/// A products directory at `<tmp>/old` whose `App` names `<tmp>/old/PackageFrameworks`.
struct Products {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    app: PathBuf,
    old_rpath: String,
}

fn products(sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Products {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap().join("old");
    let old_rpath = format!("{}/PackageFrameworks", root.display());
    let app = root.join("App.app/App");
    write_executable(
        &app,
        &sign(&synthetic_macho(
            CPU_TYPE_ARM64,
            &[&old_rpath, SECOND_RPATH],
            4096,
        )),
    );
    Products {
        _tmp: tmp,
        root,
        app,
        old_rpath,
    }
}

fn root_map(products: &Products, to: &str) -> Vec<(String, String)> {
    vec![(products.root.to_string_lossy().into_owned(), to.to_string())]
}

#[test]
fn relocate_products_rewrites_signs_and_replaces_only_matching_files() {
    let p = products(|unsigned| unsigned.to_vec());
    let other = p.root.join("App.app/Frameworks/Kit.framework/Kit");
    let other_bytes = synthetic_macho(CPU_TYPE_ARM64, &["@loader_path/Frameworks"], 4096);
    write_executable(&other, &other_bytes);
    fs::write(p.root.join("App.app/notes.txt"), p.old_rpath.as_bytes()).unwrap();
    // A matching Mach-O outside the root, reachable only through symlinks.
    let outside_dir = p.root.parent().unwrap().join("outside");
    let outside = outside_dir.join("Tool");
    let outside_bytes = synthetic_macho(CPU_TYPE_ARM64, &[&p.old_rpath], 4096);
    write_executable(&outside, &outside_bytes);
    std::os::unix::fs::symlink(&outside, p.root.join("App.app/ToolLink")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, p.root.join("DirLink")).unwrap();
    let other_inode = fs::metadata(&other).unwrap().ino();
    let app_inode = fs::metadata(&p.app).unwrap().ino();

    let new_root = "/new/derived-data/ReusedProducts/Debug";
    let report = relocate_products(&p.root, &root_map(&p, new_root)).unwrap();
    assert_eq!(
        report,
        RelocateReport {
            files_rewritten: 1,
            rpaths_rewritten: 1
        }
    );

    let app_bytes = fs::read(&p.app).unwrap();
    assert_eq!(
        rpaths_of(&app_bytes),
        vec![vec![
            format!("{new_root}/PackageFrameworks"),
            SECOND_RPATH.to_string()
        ]]
    );
    let app_meta = fs::metadata(&p.app).unwrap();
    assert_eq!(app_meta.permissions().mode() & 0o7777, 0o755);
    assert_ne!(
        app_meta.ino(),
        app_inode,
        "the file is replaced, not written in place"
    );
    let verified = xcloom_sign::verify_signature_pure(&p.app).unwrap();
    assert!(verified.valid && verified.adhoc, "{verified:?}");
    assert_eq!(verified.identifier, "App");
    assert!(!verified.has_entitlements);

    assert_eq!(fs::read(&other).unwrap(), other_bytes);
    assert_eq!(fs::metadata(&other).unwrap().ino(), other_inode);
    assert_eq!(fs::read(&outside).unwrap(), outside_bytes);
    assert!(fs::symlink_metadata(p.root.join("App.app/ToolLink"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        file_names(&p.root.join("App.app")),
        ["App", "Frameworks", "ToolLink", "notes.txt"]
    );

    // Nothing matches any more: a second run changes nothing.
    let again = relocate_products(&p.root, &root_map(&p, new_root)).unwrap();
    assert_eq!(again, RelocateReport::default());
    assert_eq!(fs::read(&p.app).unwrap(), app_bytes);
}

#[test]
fn relocate_products_takes_a_single_file_and_a_fat_file() {
    let p = products(|unsigned| unsigned.to_vec());
    let intel = synthetic_macho(CPU_TYPE_X86_64, &[SECOND_RPATH, &p.old_rpath], 4096);
    let fat = fat_file(false, &[fs::read(&p.app).unwrap(), intel]);
    let fat_path = p.root.join("Universal");
    write_executable(&fat_path, &fat);

    let new_root = format!("/new/{}", "d".repeat(300));
    let report = relocate_products(&fat_path, &root_map(&p, &new_root)).unwrap();
    assert_eq!(
        report,
        RelocateReport {
            files_rewritten: 1,
            rpaths_rewritten: 2
        }
    );
    assert_eq!(
        rpaths_of(&fs::read(&fat_path).unwrap()),
        vec![
            vec![
                format!("{new_root}/PackageFrameworks"),
                SECOND_RPATH.to_string()
            ],
            vec![
                SECOND_RPATH.to_string(),
                format!("{new_root}/PackageFrameworks")
            ],
        ]
    );
    let verified = xcloom_sign::verify_signature_pure(&fat_path).unwrap();
    assert!(verified.valid && verified.adhoc, "{verified:?}");
    assert_eq!(verified.slice_cdhashes.len(), 2);
    // The single-file call did not touch its sibling.
    assert_eq!(rpaths_of(&fs::read(&p.app).unwrap())[0][0], p.old_rpath);
}

#[test]
fn relocate_products_accepts_its_own_output_and_keeps_the_signature_facts() {
    let mut entitlements = plist::Dictionary::new();
    entitlements.insert("get-task-allow".to_string(), plist::Value::Boolean(true));
    let p = products(|unsigned| {
        let mut options = ad_hoc_options("com.example.relocated-tool");
        options.entitlements = Some(entitlements.clone());
        xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
    });
    let middle = format!("/middle/{}", "m".repeat(120));
    let last = "/last";
    for (from, to) in [
        (p.root.to_string_lossy().into_owned(), middle.clone()),
        (middle.clone(), last.to_string()),
    ] {
        let report = relocate_products(&p.root, &[(from, to.clone())]).unwrap();
        assert_eq!(report.files_rewritten, 1);
        assert_eq!(
            rpaths_of(&fs::read(&p.app).unwrap())[0][0],
            format!("{to}/PackageFrameworks")
        );
        let verified = xcloom_sign::verify_signature_pure(&p.app).unwrap();
        assert!(verified.valid && verified.adhoc, "{verified:?}");
        assert_eq!(verified.identifier, "com.example.relocated-tool");
        assert!(verified.has_entitlements && verified.has_der_entitlements);
        assert_eq!(
            xcloom_sign::read_embedded_entitlements(&p.app),
            Some(entitlements.clone())
        );
    }
}

#[test]
fn relocate_products_refuses_a_certificate_signature() {
    let p = products(|unsigned| {
        let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let cert =
            xcloom_sign::der_cms::build_self_signed_x509_cert_der(&key, "Relocation Test", "US")
                .unwrap();
        let mut options = ad_hoc_options("com.example.signed");
        options.material = SigningMaterial::from_der_and_key(vec![cert], key).unwrap();
        xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
    });
    let before = fs::read(&p.app).unwrap();
    let err = relocate_products(&p.root, &root_map(&p, "/new")).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("signed with a certificate"), "{text}");
    assert!(text.contains("App.app/App"), "{text}");
    assert_eq!(fs::read(&p.app).unwrap(), before);
    assert_eq!(file_names(&p.root.join("App.app")), ["App"]);
}

#[test]
fn relocate_products_refuses_an_ad_hoc_signature_that_seals_a_bundle() {
    let p = products(|unsigned| {
        let mut options = ad_hoc_options("com.example.sealed");
        options.info_plist_bytes = Some(b"<plist><dict/></plist>".to_vec());
        xcloom_sign::sign_macho_bytes(unsigned, &options).unwrap()
    });
    let before = fs::read(&p.app).unwrap();
    let err = relocate_products(&p.root, &root_map(&p, "/new")).unwrap_err();
    assert!(format!("{err:#}").contains("seals its bundle"), "{err:#}");
    assert_eq!(fs::read(&p.app).unwrap(), before);
}

#[test]
fn relocate_products_reports_a_file_it_cannot_grow_or_parse() {
    // No padding at all: the longer run path cannot be written, and nothing is signed.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("products");
    let tight = root.join("Tight");
    let tight_bytes = synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], commands_end(&[OLD_RPATH]));
    write_executable(&tight, &tight_bytes);
    let new_root = format!("/new/{}", "d".repeat(100));
    let err = relocate_products(&root, &map_of(&[(OLD, &new_root)])).unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("Tight") && text.contains("only 0 bytes of padding"),
        "{text}"
    );
    assert_eq!(fs::read(&tight).unwrap(), tight_bytes);
    assert_eq!(file_names(&root), ["Tight"]);

    // A Mach-O cut inside its load commands is reported, not skipped.
    fs::write(&tight, &tight_bytes[..100]).unwrap();
    let err = relocate_products(&root, &map_of(&[(OLD, "/new")])).unwrap_err();
    assert!(format!("{err:#}").contains("load commands"), "{err:#}");

    // A root that does not exist.
    assert!(relocate_products(&root.join("missing"), &map_of(&[(OLD, "/new")])).is_err());
}

#[test]
fn corrupt_signature_never_panics() {
    let mut entitlements = plist::Dictionary::new();
    entitlements.insert("get-task-allow".to_string(), plist::Value::Boolean(true));
    let mut options = ad_hoc_options("com.example.fuzzed");
    options.entitlements = Some(entitlements);
    let signed = xcloom_sign::sign_macho_bytes(
        &synthetic_macho(CPU_TYPE_ARM64, &[OLD_RPATH], 512),
        &options,
    )
    .unwrap();
    let signature = read_slice_signature(&signed).unwrap().unwrap();
    assert_eq!(signature.identifier, "com.example.fuzzed");
    assert_eq!(signature.flags & (CS_ADHOC | CS_LINKER_SIGNED), CS_ADHOC);
    assert!(!signature.has_cms && !signature.seals_bundle);
    assert!(signature.entitlements_xml.is_some() && signature.has_der_entitlements);

    let commands = parse_load_commands(&signed).unwrap();
    let command = commands
        .commands
        .iter()
        .find(|c| c.cmd == LC_CODE_SIGNATURE)
        .unwrap();
    let blob_start = le32(&signed, command.offset + 8).unwrap() as usize;
    let path = Path::new("fuzzed");
    // The load command and the blob index, CodeDirectory header and identifier.
    let positions = (command.offset..command.offset + 16)
        .chain(blob_start..(blob_start + 260).min(signed.len()));
    for at in positions {
        for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
            let mut bytes = signed.clone();
            bytes[at] = value;
            let _ = read_slice_signature(&bytes);
            let _ = resign_plan(path, &bytes);
        }
    }
    for len in blob_start..signed.len() {
        let _ = read_slice_signature(&signed[..len]);
    }
}

// ------------------------------------------------------------ real linker, dyld and codesign

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod oracle {
    use super::*;
    use std::process::Command;
    use std::sync::OnceLock;

    const OLD_VALUE: i32 = 11;
    const NEW_VALUE: i32 = 22;
    const RELATIVE_RPATH: &str = "@executable_path/Frameworks";

    /// Products built once by the real toolchain. `old_root` plays the products directory of
    /// the DerivedData that linked `exe`: `exe` names `<old_root>/PackageFrameworks` as its
    /// first run path, and the dylib there returns [`OLD_VALUE`].
    struct Fixture {
        dir: tempfile::TempDir,
        old_root: PathBuf,
        exe: Vec<u8>,
        /// The build of the dylib that returns [`NEW_VALUE`].
        new_dylib: Vec<u8>,
    }

    /// Run a tool to its end; its output on success, a description on failure.
    fn run(command: &mut Command) -> Result<String, String> {
        let out = command
            .output()
            .map_err(|e| format!("{command:?} could not be started: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(text)
        } else {
            Err(format!("{command:?} failed ({}): {text}", out.status))
        }
    }

    fn clang(archs: &[&str]) -> Command {
        let mut command = Command::new("/usr/bin/xcrun");
        command.arg("clang");
        for arch in archs {
            command.args(["-arch", arch]);
        }
        command
    }

    fn build_fixture(archs: &[&str]) -> Result<Fixture, String> {
        let io = |e: std::io::Error| e.to_string();
        let dir = tempfile::tempdir().map_err(io)?;
        let base = fs::canonicalize(dir.path()).map_err(io)?;
        let old_root = base.join("origin-derived-data/Build/Products/Debug");
        let old_frameworks = old_root.join("PackageFrameworks");
        let staging = base.join("staging");
        fs::create_dir_all(&old_frameworks).map_err(io)?;
        fs::create_dir_all(&staging).map_err(io)?;

        let build_dylib = |value: i32, out: &Path| -> Result<(), String> {
            let source = staging.join(format!("value{value}.c"));
            fs::write(
                &source,
                format!("int relocate_value(void) {{ return {value}; }}\n"),
            )
            .map_err(io)?;
            run(clang(archs)
                .args(["-dynamiclib", "-install_name", "@rpath/libvalue.dylib"])
                .arg(&source)
                .arg("-o")
                .arg(out))
            .map(|_| ())
        };
        build_dylib(OLD_VALUE, &old_frameworks.join("libvalue.dylib"))?;
        let new_dylib_path = staging.join("libvalue.dylib");
        build_dylib(NEW_VALUE, &new_dylib_path)?;

        let main_source = staging.join("main.c");
        fs::write(
            &main_source,
            "int relocate_value(void);\nint main(void) { return relocate_value(); }\n",
        )
        .map_err(io)?;
        let exe_path = staging.join("tool");
        run(clang(archs)
            .arg(&main_source)
            .arg("-L")
            .arg(&staging)
            .arg("-lvalue")
            // The absolute run path comes before the relative one, as in a real build.
            .arg(format!("-Wl,-rpath,{}", old_frameworks.display()))
            .arg(format!("-Wl,-rpath,{RELATIVE_RPATH}"))
            // Room for a longer run path, as `install_name_tool` needs it too.
            .arg("-Wl,-headerpad_max_install_names")
            .arg("-o")
            .arg(&exe_path))?;

        Ok(Fixture {
            exe: fs::read(&exe_path).map_err(io)?,
            new_dylib: fs::read(&new_dylib_path).map_err(io)?,
            old_root,
            dir,
        })
    }

    static THIN: OnceLock<Fixture> = OnceLock::new();
    static UNIVERSAL: OnceLock<Result<Fixture, String>> = OnceLock::new();

    /// A static is never dropped; remove the fixture directories when the test binary exits.
    extern "C" fn remove_fixture_dirs() {
        let universal = UNIVERSAL.get().and_then(|fixture| fixture.as_ref().ok());
        for fixture in [THIN.get(), universal].into_iter().flatten() {
            let _ = fs::remove_dir_all(fixture.dir.path());
        }
    }

    fn register_cleanup() {
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| {
            // SAFETY: `remove_fixture_dirs` is an `extern "C" fn()` that does not unwind.
            unsafe {
                libc::atexit(remove_fixture_dirs);
            }
        });
    }

    fn thin() -> &'static Fixture {
        register_cleanup();
        THIN.get_or_init(|| {
            build_fixture(&[])
                .unwrap_or_else(|e| panic!("building the run path fixture with clang failed: {e}"))
        })
    }

    fn universal() -> &'static Fixture {
        register_cleanup();
        UNIVERSAL
            .get_or_init(|| build_fixture(&["arm64", "x86_64"]))
            .as_ref()
            .unwrap_or_else(|e| {
                panic!("this machine cannot build a universal (arm64 + x86_64) fixture: {e}")
            })
    }

    /// A copy of the fixture's products at `<tmp>/<new_name>`: the executable still names the
    /// old directory, and the dylib next to it returns [`NEW_VALUE`].
    struct ClonedProducts {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        exe: PathBuf,
        /// `(old products directory, this directory)`.
        map: Vec<(String, String)>,
        old_rpath: String,
        new_rpath: String,
    }

    fn clone_products(fixture: &Fixture, new_name: &str) -> ClonedProducts {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap().join(new_name);
        let exe = root.join("tool");
        write_executable(&exe, &fixture.exe);
        write_executable(
            &root.join("PackageFrameworks/libvalue.dylib"),
            &fixture.new_dylib,
        );
        ClonedProducts {
            map: vec![(
                fixture.old_root.to_string_lossy().into_owned(),
                root.to_string_lossy().into_owned(),
            )],
            old_rpath: format!("{}/PackageFrameworks", fixture.old_root.display()),
            new_rpath: format!("{}/PackageFrameworks", root.display()),
            _tmp: tmp,
            root,
            exe,
        }
    }

    fn exit_code(exe: &Path) -> i32 {
        let status = Command::new(exe).status().unwrap();
        status
            .code()
            .unwrap_or_else(|| panic!("{} was killed: {status}", exe.display()))
    }

    /// Run paths as `otool -l` prints them, all architectures in file order.
    fn otool_rpaths(path: &Path) -> Vec<String> {
        let text = run(Command::new("/usr/bin/xcrun")
            .args(["otool", "-arch", "all", "-l"])
            .arg(path))
        .unwrap();
        let mut out = Vec::new();
        let mut in_rpath = false;
        for line in text.lines() {
            let line = line.trim();
            if let Some(cmd) = line.strip_prefix("cmd ") {
                in_rpath = cmd == "LC_RPATH";
            } else if in_rpath && let Some(rest) = line.strip_prefix("path ") {
                out.push(rest.rsplit_once(" (offset").unwrap().0.to_string());
            }
        }
        out
    }

    fn codesign_verify(path: &Path, extra: &[&str]) {
        run(Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "--verbose=4"])
            .args(extra)
            .arg(path))
        .unwrap_or_else(|e| panic!("{e}"));
    }

    fn codesign_display(path: &Path, extra: &[&str]) -> String {
        run(Command::new("/usr/bin/codesign")
            .args(["-d", "--verbose=4"])
            .args(extra)
            .arg(path))
        .unwrap()
    }

    fn identifier_of(display: &str) -> String {
        display
            .lines()
            .find_map(|line| line.strip_prefix("Identifier="))
            .unwrap_or_else(|| panic!("no Identifier in: {display}"))
            .to_string()
    }

    /// Copy the thin fixture to `<tmp>/<new_name>`, relocate it, and check the result against
    /// otool, codesign and dyld.
    fn relocate_thin_clone(new_name: &str) {
        let clone = clone_products(thin(), new_name);
        assert_eq!(
            otool_rpaths(&clone.exe),
            [clone.old_rpath.as_str(), RELATIVE_RPATH]
        );
        // Before: the copy loads the dylib of the directory it came from.
        assert_eq!(exit_code(&clone.exe), OLD_VALUE);
        let display = codesign_display(&clone.exe, &[]);
        assert!(display.contains("linker-signed"), "{display}");
        let identifier = identifier_of(&display);

        let report = relocate_products(&clone.root, &clone.map).unwrap();
        assert_eq!(
            report,
            RelocateReport {
                files_rewritten: 1,
                rpaths_rewritten: 1
            }
        );
        assert_eq!(
            otool_rpaths(&clone.exe),
            [clone.new_rpath.as_str(), RELATIVE_RPATH]
        );
        codesign_verify(&clone.exe, &[]);
        let display = codesign_display(&clone.exe, &[]);
        assert_eq!(identifier_of(&display), identifier);
        assert!(display.contains("Signature=adhoc"), "{display}");
        // After: the copy loads its own dylib.
        assert_eq!(exit_code(&clone.exe), NEW_VALUE);
    }

    #[test]
    fn clang_built_executable_loads_the_new_dylib_after_a_same_length_relocation() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let name = "cloned-derived-data/Reuse/Products/Debug";
        assert_eq!(name.len(), "origin-derived-data/Build/Products/Debug".len());
        relocate_thin_clone(name);
    }

    #[test]
    fn clang_built_executable_loads_the_new_dylib_after_a_shorter_relocation() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        relocate_thin_clone("n");
    }

    #[test]
    fn clang_built_executable_loads_the_new_dylib_after_a_longer_relocation() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        relocate_thin_clone(&format!(
            "{}/{}/Debug",
            "longer-derived-data".repeat(6),
            "ReusedProducts".repeat(6)
        ));
    }

    #[test]
    fn clang_built_executable_is_relocated_twice() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        // A copy of a relocated copy: the first relocation's signature is the input of the second.
        let first = clone_products(thin(), "first-copy");
        relocate_products(&first.root, &first.map).unwrap();
        assert_eq!(exit_code(&first.exe), NEW_VALUE);

        let tmp = tempfile::tempdir().unwrap();
        let second_root = fs::canonicalize(tmp.path())
            .unwrap()
            .join("second-copy-with-a-longer-name");
        let second_exe = second_root.join("tool");
        write_executable(&second_exe, &fs::read(&first.exe).unwrap());
        let first_rpath = format!("{}/PackageFrameworks", first.root.display());
        let second_rpath = format!("{}/PackageFrameworks", second_root.display());
        // Before the second relocation, the binary's LC_RPATH still points at `first-copy`
        // (and NOT `second-copy-with-a-longer-name`).
        assert_eq!(
            otool_rpaths(&second_exe),
            [first_rpath.as_str(), RELATIVE_RPATH]
        );
        // Only the first copy has a dylib, so the second runs while it names the first.
        assert_eq!(exit_code(&second_exe), NEW_VALUE);
        let first_dylib = first.root.join("PackageFrameworks/libvalue.dylib");
        fs::remove_file(&first_dylib).unwrap();
        // Do NOT execute the deliberately broken unrewritten binary (dyld aborts with
        // EXC_CRASH / SIGABRT and writes a macOS `.ips` crash report). Instead verify via
        // Mach-O LC_RPATH inspection that it still points at the now-missing first-copy dylib
        // and not at `second_root`, then relocate and execute only the rewritten binary.
        assert!(!first_dylib.exists());
        let unrewritten_rpaths = otool_rpaths(&second_exe);
        assert_eq!(unrewritten_rpaths, [first_rpath.as_str(), RELATIVE_RPATH]);
        assert!(!unrewritten_rpaths.iter().any(|r| r == &second_rpath));
        write_executable(
            &second_root.join("PackageFrameworks/libvalue.dylib"),
            &thin().new_dylib,
        );

        let map = vec![(
            first.root.to_string_lossy().into_owned(),
            second_root.to_string_lossy().into_owned(),
        )];
        let report = relocate_products(&second_root, &map).unwrap();
        assert_eq!(report.files_rewritten, 1);
        assert_eq!(
            otool_rpaths(&second_exe),
            [
                format!("{}/PackageFrameworks", second_root.display()).as_str(),
                RELATIVE_RPATH
            ]
        );
        codesign_verify(&second_exe, &[]);
        assert_eq!(exit_code(&second_exe), NEW_VALUE);
    }

    #[test]
    fn clang_built_universal_executable_is_relocated_in_both_slices() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let clone = clone_products(universal(), &format!("universal-{}", "u".repeat(150)));
        let (old, new) = (clone.old_rpath.as_str(), clone.new_rpath.as_str());
        assert_eq!(
            otool_rpaths(&clone.exe),
            [old, RELATIVE_RPATH, old, RELATIVE_RPATH]
        );
        assert_eq!(exit_code(&clone.exe), OLD_VALUE);

        let report = relocate_products(&clone.root, &clone.map).unwrap();
        assert_eq!(
            report,
            RelocateReport {
                files_rewritten: 1,
                rpaths_rewritten: 2
            }
        );
        assert_eq!(
            otool_rpaths(&clone.exe),
            [new, RELATIVE_RPATH, new, RELATIVE_RPATH]
        );
        codesign_verify(&clone.exe, &["--all-architectures"]);
        for arch in ["arm64", "x86_64"] {
            codesign_verify(&clone.exe, &["--arch", arch]);
            let display = codesign_display(&clone.exe, &["--arch", arch]);
            assert!(display.contains("Signature=adhoc"), "{arch}: {display}");
        }
        assert_eq!(exit_code(&clone.exe), NEW_VALUE);
    }

    #[test]
    fn codesign_ad_hoc_identifier_and_entitlements_survive_the_relocation() {
        let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let clone = clone_products(thin(), "signed-by-codesign");
        let entitlements = clone.root.join("tool.entitlements");
        fs::write(
            &entitlements,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n",
        )
        .unwrap();
        run(Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--identifier",
                "com.example.relocated-tool",
                "--entitlements",
            ])
            .arg(&entitlements)
            .arg(&clone.exe))
        .unwrap();
        fs::remove_file(&entitlements).unwrap();
        assert_eq!(exit_code(&clone.exe), OLD_VALUE);

        assert_eq!(
            relocate_products(&clone.root, &clone.map)
                .unwrap()
                .files_rewritten,
            1
        );
        codesign_verify(&clone.exe, &[]);
        let display = codesign_display(&clone.exe, &["--entitlements", "-", "--xml"]);
        assert_eq!(identifier_of(&display), "com.example.relocated-tool");
        assert!(display.contains("Signature=adhoc"), "{display}");
        assert!(
            display.contains("com.apple.security.get-task-allow"),
            "{display}"
        );
        assert_eq!(exit_code(&clone.exe), NEW_VALUE);
    }
}

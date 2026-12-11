use crate::models::BinaryHardeningInfo;
use std::io::{Read, Seek};
use zip::ZipArchive;

const MAX_BINARIES_TO_INSPECT: usize = 24;
const MAX_BINARY_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_BINARY_BYTES: u64 = 64 * 1024 * 1024;

// ELF constants (System V ABI)
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ET_DYN: u16 = 3;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 0x1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const DT_NULL: u64 = 0;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

// Mach-O constants (Apple <mach-o/loader.h> & <mach-o/fat.h>)
const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
const MH_PIE: u32 = 0x0020_0000;
const LC_SYMTAB: u32 = 0x2;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;

pub(crate) fn scan_archive_binaries<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    ipa_executable_name: Option<&str>,
) -> Vec<BinaryHardeningInfo> {
    // Collect candidate entries with priority: main IPA binary / arm64-v8a libs first
    let mut candidates: Vec<(u8, String, u64)> = Vec::new();
    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() || entry.size() < 64 || entry.size() > MAX_BINARY_READ_BYTES {
            continue;
        }
        let name = entry.name().trim_start_matches("./").to_string();
        let lower = name.to_ascii_lowercase();
        let size = entry.size();

        if lower.ends_with(".so") && (lower.starts_with("lib/") || lower.starts_with("libs/")) {
            let prio = if lower.contains("arm64-v8a") {
                1
            } else if lower.contains("armeabi-v7a") {
                2
            } else {
                3
            };
            candidates.push((prio, name, size));
        } else if lower.starts_with("payload/") {
            // Main iOS Mach-O executable or embedded frameworks
            if let Some(exec_name) = ipa_executable_name {
                if name.ends_with(&format!(".app/{exec_name}")) {
                    candidates.push((0, name, size));
                    continue;
                }
            }
            if lower.contains(".framework/") {
                if let Some(file_part) = name.rsplit('/').next() {
                    if !file_part.contains('.') && !file_part.is_empty() {
                        candidates.push((2, name, size));
                    }
                }
            } else if lower.ends_with(".dylib") {
                candidates.push((3, name, size));
            }
        }
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // Deduplicate same .so filename across ABIs, preferring arm64-v8a so reports stay concise
    let mut seen_so_names = std::collections::BTreeSet::new();
    let mut results = Vec::new();
    let mut total_bytes = 0u64;

    for (_, entry_name, size) in candidates {
        if results.len() >= MAX_BINARIES_TO_INSPECT {
            break;
        }
        if total_bytes.saturating_add(size) > MAX_TOTAL_BINARY_BYTES {
            continue;
        }
        if entry_name.to_ascii_lowercase().ends_with(".so") {
            let base = entry_name
                .rsplit('/')
                .next()
                .unwrap_or(&entry_name)
                .to_string();
            if !seen_so_names.insert(base) {
                continue;
            }
        }
        let Ok(mut file) = archive.by_name(&entry_name) else {
            continue;
        };
        let mut buf = Vec::with_capacity((size as usize).min(MAX_BINARY_READ_BYTES as usize));
        if file
            .by_ref()
            .take(MAX_BINARY_READ_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        total_bytes = total_bytes.saturating_add(buf.len() as u64);

        if let Some(info) = inspect_binary_bytes(&entry_name, &buf, size) {
            results.push(info);
        }
    }

    results
}

pub(crate) fn inspect_binary_bytes(
    path: &str,
    data: &[u8],
    reported_size: u64,
) -> Option<BinaryHardeningInfo> {
    if data.len() < 32 {
        return None;
    }
    if data.starts_with(ELF_MAGIC) {
        return parse_elf_hardening(path, data, reported_size);
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if matches!(
        magic_be,
        FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64
    ) || matches!(magic_le, MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64)
    {
        return parse_macho_hardening(path, data, reported_size);
    }
    None
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn elf_machine_name(e_machine: u16, is_64: bool) -> String {
    match e_machine {
        183 => "arm64-v8a".into(),
        40 => "armeabi-v7a".into(),
        62 => "x86_64".into(),
        3 => "x86".into(),
        243 => {
            if is_64 {
                "riscv64".into()
            } else {
                "riscv32".into()
            }
        }
        other => format!("elf-machine-{other}"),
    }
}

fn parse_elf_hardening(path: &str, data: &[u8], reported_size: u64) -> Option<BinaryHardeningInfo> {
    let class = *data.get(4)?;
    let endian = *data.get(5)?;
    let is_64 = match class {
        ELFCLASS64 => true,
        ELFCLASS32 => false,
        _ => return None,
    };
    let le = match endian {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        _ => return None,
    };

    let e_type = read_u16(data, 16, le)?;
    let e_machine = read_u16(data, 18, le)?;
    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is_64 {
        (
            read_u64(data, 32, le)? as usize,
            read_u64(data, 40, le)? as usize,
            read_u16(data, 54, le)? as usize,
            read_u16(data, 56, le)? as usize,
            read_u16(data, 58, le)? as usize,
            read_u16(data, 60, le)? as usize,
        )
    } else {
        (
            read_u32(data, 28, le)? as usize,
            read_u32(data, 32, le)? as usize,
            read_u16(data, 42, le)? as usize,
            read_u16(data, 44, le)? as usize,
            read_u16(data, 46, le)? as usize,
            read_u16(data, 48, le)? as usize,
        )
    };

    let pie = e_type == ET_DYN;
    let mut has_relro = false;
    let mut has_bind_now = false;
    let mut nx: Option<bool> = None;
    let mut dynamic_range: Option<(usize, usize)> = None;

    let ph_limit = e_phnum.min(128);
    if e_phoff > 0 && e_phentsize >= 32 {
        for i in 0..ph_limit {
            let Some(off) = e_phoff.checked_add(i.checked_mul(e_phentsize)?) else {
                break;
            };
            if off + e_phentsize > data.len() {
                break;
            }
            let p_type = read_u32(data, off, le)?;
            let p_flags = if is_64 {
                read_u32(data, off + 4, le)?
            } else {
                read_u32(data, off + 24, le)?
            };
            match p_type {
                PT_GNU_RELRO => has_relro = true,
                PT_GNU_STACK => nx = Some((p_flags & PF_X) == 0),
                PT_DYNAMIC => {
                    let (p_offset, p_filesz) = if is_64 {
                        (
                            read_u64(data, off + 8, le)? as usize,
                            read_u64(data, off + 32, le)? as usize,
                        )
                    } else {
                        (
                            read_u32(data, off + 4, le)? as usize,
                            read_u32(data, off + 16, le)? as usize,
                        )
                    };
                    if let Some(end) = p_offset.checked_add(p_filesz) {
                        if end <= data.len() {
                            dynamic_range = Some((p_offset, end));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some((start, end)) = dynamic_range {
        let step = if is_64 { 16 } else { 8 };
        let mut cursor = start;
        let mut steps = 0usize;
        while cursor + step <= end && steps < 512 {
            steps += 1;
            let (tag, val) = if is_64 {
                (read_u64(data, cursor, le)?, read_u64(data, cursor + 8, le)?)
            } else {
                (
                    u64::from(read_u32(data, cursor, le)?),
                    u64::from(read_u32(data, cursor + 4, le)?),
                )
            };
            cursor += step;
            if tag == DT_NULL {
                break;
            }
            if tag == DT_BIND_NOW
                || (tag == DT_FLAGS && (val & DF_BIND_NOW) != 0)
                || (tag == DT_FLAGS_1 && (val & DF_1_NOW) != 0)
            {
                has_bind_now = true;
            }
        }
    }

    let relro = if has_relro && has_bind_now {
        "Full"
    } else if has_relro {
        "Partial"
    } else {
        "None"
    };

    // Inspect section headers for .symtab (stripped check) & dynamic string table (canary / fortify)
    let mut has_symtab = false;
    let mut dynsym_strtab_idx: Option<usize> = None;
    let mut section_ranges: Vec<(u32, usize, usize)> = Vec::new();
    let sh_limit = e_shnum.min(256);
    if e_shoff > 0 && e_shentsize >= 40 {
        for i in 0..sh_limit {
            let Some(off) = e_shoff.checked_add(i.checked_mul(e_shentsize)?) else {
                break;
            };
            if off + e_shentsize > data.len() {
                break;
            }
            let sh_type = read_u32(data, off + 4, le)?;
            let (sh_offset, sh_size, sh_link) = if is_64 {
                (
                    read_u64(data, off + 24, le)? as usize,
                    read_u64(data, off + 32, le)? as usize,
                    read_u32(data, off + 40, le)? as usize,
                )
            } else {
                (
                    read_u32(data, off + 16, le)? as usize,
                    read_u32(data, off + 20, le)? as usize,
                    read_u32(data, off + 24, le)? as usize,
                )
            };
            if sh_type == SHT_SYMTAB {
                has_symtab = true;
            } else if sh_type == SHT_DYNSYM {
                dynsym_strtab_idx = Some(sh_link);
            }
            section_ranges.push((sh_type, sh_offset, sh_size));
        }
    }

    let mut canary = false;
    let mut fortify = false;
    let scan_strtab = |bytes: &[u8], canary: &mut bool, fortify: &mut bool| {
        for raw_sym in bytes.split(|b| *b == 0) {
            if raw_sym.len() < 5 || raw_sym.len() > 96 {
                continue;
            }
            if raw_sym == b"__stack_chk_fail" || raw_sym == b"__stack_chk_guard" {
                *canary = true;
            } else if raw_sym.ends_with(b"_chk") && raw_sym.starts_with(b"__") {
                *fortify = true;
            }
            if *canary && *fortify {
                break;
            }
        }
    };

    if let Some(idx) = dynsym_strtab_idx {
        if let Some((sh_type, off, size)) = section_ranges.get(idx).copied() {
            if sh_type == SHT_STRTAB {
                if let Some(slice) = data.get(off..off.saturating_add(size).min(data.len())) {
                    scan_strtab(slice, &mut canary, &mut fortify);
                }
            }
        }
    } else {
        // Fallback: scan any small SHT_STRTAB sections
        for (sh_type, off, size) in &section_ranges {
            if *sh_type == SHT_STRTAB && *size <= 4 * 1024 * 1024 {
                if let Some(slice) = data.get(*off..off.saturating_add(*size).min(data.len())) {
                    scan_strtab(slice, &mut canary, &mut fortify);
                }
            }
        }
    }

    Some(BinaryHardeningInfo {
        path: path.to_string(),
        format: if is_64 {
            "ELF64".into()
        } else {
            "ELF32".into()
        },
        arch: Some(elf_machine_name(e_machine, is_64)),
        size_bytes: reported_size,
        pie: Some(pie),
        relro: Some(relro.into()),
        nx: Some(nx.unwrap_or(true)),
        canary: Some(canary),
        fortify: Some(fortify),
        stripped: Some(!has_symtab),
        arc: None,
        encrypted: None,
    })
}

fn macho_cpu_name(cpu_type: u32) -> String {
    match cpu_type {
        0x0100_000c => "arm64".into(),
        0x0000_000c => "armv7".into(),
        0x0100_0007 => "x86_64".into(),
        0x0000_0007 => "i386".into(),
        other => format!("cpu-0x{other:x}"),
    }
}

fn parse_macho_hardening(
    path: &str,
    data: &[u8],
    reported_size: u64,
) -> Option<BinaryHardeningInfo> {
    let magic_be = read_u32(data, 0, false)?;
    let slice = if matches!(
        magic_be,
        FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64
    ) {
        let is_fat64 = matches!(magic_be, FAT_MAGIC_64 | FAT_CIGAM_64);
        let fat_le = matches!(magic_be, FAT_CIGAM | FAT_CIGAM_64);
        let nfat = read_u32(data, 4, fat_le)? as usize;
        let entry_size = if is_fat64 { 32 } else { 20 };
        let mut chosen: Option<&[u8]> = None;
        for i in 0..nfat.min(16) {
            let off = 8 + i * entry_size;
            if off + entry_size > data.len() {
                break;
            }
            let cpu = read_u32(data, off, fat_le)?;
            let (slice_off, slice_size) = if is_fat64 {
                (
                    read_u64(data, off + 8, fat_le)? as usize,
                    read_u64(data, off + 16, fat_le)? as usize,
                )
            } else {
                (
                    read_u32(data, off + 8, fat_le)? as usize,
                    read_u32(data, off + 12, fat_le)? as usize,
                )
            };
            if let Some(sub) =
                data.get(slice_off..slice_off.saturating_add(slice_size).min(data.len()))
            {
                if chosen.is_none() || cpu == 0x0100_000c {
                    chosen = Some(sub);
                    if cpu == 0x0100_000c {
                        break;
                    }
                }
            }
        }
        chosen?
    } else {
        data
    };

    if slice.len() < 32 {
        return None;
    }
    let m_le = read_u32(slice, 0, true)?;
    let (is_64, le) = match m_le {
        MH_MAGIC_64 => (true, true),
        MH_CIGAM_64 => (true, false),
        MH_MAGIC => (false, true),
        MH_CIGAM => (false, false),
        _ => return None,
    };

    let cpu_type = read_u32(slice, 4, le)?;
    let ncmds = read_u32(slice, 16, le)? as usize;
    let flags = read_u32(slice, 24, le)?;
    let pie = (flags & MH_PIE) != 0;
    let nx = (flags & MH_ALLOW_STACK_EXECUTION) == 0;

    let mut cursor = if is_64 { 32 } else { 28 };
    let mut encrypted: Option<bool> = None;
    let mut strtab_range: Option<(usize, usize)> = None;

    for _ in 0..ncmds.min(512) {
        if cursor + 8 > slice.len() {
            break;
        }
        let cmd = read_u32(slice, cursor, le)?;
        let cmdsize = read_u32(slice, cursor + 4, le)? as usize;
        if cmdsize < 8 || cursor + cmdsize > slice.len() {
            break;
        }
        match cmd {
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 if cmdsize >= 20 => {
                let cryptid = read_u32(slice, cursor + 16, le)?;
                encrypted = Some(cryptid != 0);
            }
            LC_SYMTAB if cmdsize >= 24 => {
                let stroff = read_u32(slice, cursor + 16, le)? as usize;
                let strsize = read_u32(slice, cursor + 20, le)? as usize;
                if let Some(end) = stroff.checked_add(strsize) {
                    if end <= slice.len() {
                        strtab_range = Some((stroff, end));
                    }
                }
            }
            _ => {}
        }
        cursor += cmdsize;
    }

    let mut canary = false;
    let mut arc = false;
    if let Some((start, end)) = strtab_range {
        if let Some(strtab) = slice.get(start..end) {
            for sym in strtab.split(|b| *b == 0) {
                if sym == b"___stack_chk_fail" || sym == b"___stack_chk_guard" {
                    canary = true;
                } else if sym == b"_objc_release" || sym == b"_objc_retain" {
                    arc = true;
                }
                if canary && arc {
                    break;
                }
            }
        }
    }

    Some(BinaryHardeningInfo {
        path: path.to_string(),
        format: if is_64 {
            "Mach-O 64".into()
        } else {
            "Mach-O 32".into()
        },
        arch: Some(macho_cpu_name(cpu_type)),
        size_bytes: reported_size,
        pie: Some(pie),
        relro: None,
        nx: Some(nx),
        canary: Some(canary),
        fortify: None,
        stripped: None,
        arc: Some(arc),
        encrypted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_elf64_hardening_flags() {
        // Minimal valid ELF64 LE shared object with PT_GNU_RELRO, PT_GNU_STACK (RW), PT_DYNAMIC (BIND_NOW)
        let mut elf = vec![0u8; 512];
        elf[0..4].copy_from_slice(ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum = 3

        // Phdr 0: PT_GNU_RELRO
        elf[64..68].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());
        // Phdr 1: PT_GNU_STACK (RW, non-exec)
        let p1 = 64 + 56;
        elf[p1..p1 + 4].copy_from_slice(&PT_GNU_STACK.to_le_bytes());
        elf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
                                                                  // Phdr 2: PT_DYNAMIC at offset 300, size 32
        let p2 = 64 + 112;
        elf[p2..p2 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[p2 + 8..p2 + 16].copy_from_slice(&300u64.to_le_bytes());
        elf[p2 + 32..p2 + 40].copy_from_slice(&32u64.to_le_bytes());
        // Dynamic entry: DT_BIND_NOW
        elf[300..308].copy_from_slice(&DT_BIND_NOW.to_le_bytes());
        elf[308..316].copy_from_slice(&1u64.to_le_bytes());

        let info = inspect_binary_bytes("lib/arm64-v8a/libnative.so", &elf, 512).expect("elf64");
        assert_eq!(info.format, "ELF64");
        assert_eq!(info.arch.as_deref(), Some("arm64-v8a"));
        assert_eq!(info.pie, Some(true));
        assert_eq!(info.relro.as_deref(), Some("Full"));
        assert_eq!(info.nx, Some(true));
        assert_eq!(info.stripped, Some(true));
    }

    #[test]
    fn parses_synthetic_macho64_pie_arc_canary_and_cryptid() {
        let mut macho = vec![0u8; 256];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        macho[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        macho[24..28].copy_from_slice(&MH_PIE.to_le_bytes());

        // LC_ENCRYPTION_INFO_64 at offset 32 (size 24, cryptid = 0 -> decrypted)
        macho[32..36].copy_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        macho[48..52].copy_from_slice(&0u32.to_le_bytes()); // cryptid = 0

        // LC_SYMTAB at offset 56 (size 24, stroff = 128, strsize = 64)
        macho[56..60].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        macho[60..64].copy_from_slice(&24u32.to_le_bytes());
        macho[72..76].copy_from_slice(&128u32.to_le_bytes());
        macho[76..80].copy_from_slice(&64u32.to_le_bytes());

        let syms = b"\0___stack_chk_fail\0_objc_release\0";
        macho[128..128 + syms.len()].copy_from_slice(syms);

        let info = inspect_binary_bytes("Payload/Demo.app/Demo", &macho, 256).expect("macho64");
        assert_eq!(info.format, "Mach-O 64");
        assert_eq!(info.arch.as_deref(), Some("arm64"));
        assert_eq!(info.pie, Some(true));
        assert_eq!(info.nx, Some(true));
        assert_eq!(info.canary, Some(true));
        assert_eq!(info.arc, Some(true));
        assert_eq!(info.encrypted, Some(false));
    }
}

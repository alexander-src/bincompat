#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    analyze_bytes, analyze_file, analyze_file_with_options, diff_analyses,
    diff_analyses_with_options, diff_exported_abi_only, load_scan_snapshot_with_kind, render_diff,
    AnalyzeOptions, DiffOptions, DiffRegression, Endianness, OutputFormat, PieStatus, SnapshotKind,
    SymbolBinding, SymbolType, SymbolVisibility, VER_FLG_BASE, VER_FLG_WEAK,
};

const BINCOMPAT: &str = env!("CARGO_BIN_EXE_bincompat");

struct StrTab {
    bytes: Vec<u8>,
}

impl StrTab {
    fn new() -> Self {
        Self { bytes: vec![0] }
    }

    fn push(&mut self, s: &str) -> u32 {
        let off = u32::try_from(self.bytes.len()).unwrap();
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        off
    }
}

fn put_u16(buf: &mut Vec<u8>, v: u16, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_u32(buf: &mut Vec<u8>, v: u32, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_u64(buf: &mut Vec<u8>, v: u64, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_i64(buf: &mut Vec<u8>, v: i64, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        v
    } else {
        (v + align - 1) & !(align - 1)
    }
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    buf.resize(target, 0);
}

#[derive(Clone)]
struct VerdefSpec<'a> {
    index: u16,
    flags: u16,
    name: &'a str,
    parents: &'a [&'a str],
}

#[derive(Clone)]
struct SymSpec<'a> {
    name: &'a str,
    binding: u8,    // STB_LOCAL=0, STB_GLOBAL=1, STB_WEAK=2, STB_GNU_UNIQUE=10
    sym_type: u8,   // STT_NOTYPE=0, OBJECT=1, FUNC=2, TLS=6, GNU_IFUNC=10
    visibility: u8, // STV_DEFAULT=0, INTERNAL=1, HIDDEN=2, PROTECTED=3
    shndx: u16,     // 0=SHN_UNDEF, 1=defined, 0xfff1=SHN_ABS
    value: u64,
    size: u64,
    versym: u16, // raw Elf64_Versym (including optional 0x8000 hidden bit)
}

#[derive(Clone)]
struct VerneedSpec<'a> {
    library: &'a str,
    tag: &'a str,
    index: u16,
}

#[derive(Clone)]
struct DsoSpec<'a> {
    le: bool,
    is_pie_exec: bool,
    soname: Option<&'a str>,
    needed: &'a [&'a str],
    verdefs: &'a [VerdefSpec<'a>],
    verneeds: &'a [VerneedSpec<'a>],
    symbols: &'a [SymSpec<'a>],
    strip_sections: bool,
}

const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;

const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;

const STV_DEFAULT: u8 = 0;
const STV_INTERNAL: u8 = 1;
const STV_HIDDEN: u8 = 2;
const STV_PROTECTED: u8 = 3;

const SHN_ABS: u16 = 0xfff1;
const VERSYM_HIDDEN: u16 = 0x8000;

fn elf_hash_name(name: &str) -> u32 {
    let mut h: u32 = 0;
    for &b in name.as_bytes() {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

fn build_synthetic_dso(spec: &DsoSpec<'_>) -> Vec<u8> {
    let le = spec.le;
    let mut dynstr = StrTab::new();

    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();

    // Build .gnu.version_d (SHT_GNU_VERDEF)
    let mut verdef_bytes = Vec::new();
    for (idx, vd) in spec.verdefs.iter().enumerate() {
        let name_off = dynstr.push(vd.name);
        let parent_offs: Vec<u32> = vd.parents.iter().map(|p| dynstr.push(p)).collect();
        let cnt = u16::try_from(1 + parent_offs.len()).unwrap();
        let entry_size = 20u32 + u32::from(cnt) * 8u32;
        let vd_next = if idx + 1 < spec.verdefs.len() {
            entry_size
        } else {
            0
        };
        put_u16(&mut verdef_bytes, 1, le); // vd_version
        put_u16(&mut verdef_bytes, vd.flags, le); // vd_flags
        put_u16(&mut verdef_bytes, vd.index, le); // vd_ndx
        put_u16(&mut verdef_bytes, cnt, le); // vd_cnt
        put_u32(&mut verdef_bytes, elf_hash_name(vd.name), le); // vd_hash
        put_u32(&mut verdef_bytes, 20, le); // vd_aux
        put_u32(&mut verdef_bytes, vd_next, le); // vd_next

        // First Verdaux: version name itself
        put_u32(&mut verdef_bytes, name_off, le);
        put_u32(
            &mut verdef_bytes,
            if parent_offs.is_empty() { 0 } else { 8 },
            le,
        );
        // Subsequent Verdaux: parent versions
        for (p_idx, p_off) in parent_offs.iter().enumerate() {
            put_u32(&mut verdef_bytes, *p_off, le);
            put_u32(
                &mut verdef_bytes,
                if p_idx + 1 < parent_offs.len() { 8 } else { 0 },
                le,
            );
        }
    }

    // Build .gnu.version_r (SHT_GNU_VERNEED)
    let mut verneed_bytes = Vec::new();
    for (idx, vn) in spec.verneeds.iter().enumerate() {
        let lib_off = dynstr.push(vn.library);
        let tag_off = dynstr.push(vn.tag);
        let vn_next = if idx + 1 < spec.verneeds.len() {
            32u32
        } else {
            0u32
        };
        put_u16(&mut verneed_bytes, 1, le); // vn_version
        put_u16(&mut verneed_bytes, 1, le); // vn_cnt
        put_u32(&mut verneed_bytes, lib_off, le); // vn_file
        put_u32(&mut verneed_bytes, 16, le); // vn_aux
        put_u32(&mut verneed_bytes, vn_next, le); // vn_next
        put_u32(&mut verneed_bytes, elf_hash_name(vn.tag), le); // vna_hash
        put_u16(&mut verneed_bytes, 0, le); // vna_flags
        put_u16(&mut verneed_bytes, vn.index, le); // vna_other
        put_u32(&mut verneed_bytes, tag_off, le); // vna_name
        put_u32(&mut verneed_bytes, 0, le); // vna_next
    }

    // Build .dynsym and .gnu.version
    let mut dynsym_bytes = Vec::new();
    let mut versym_bytes = Vec::new();
    dynsym_bytes.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    put_u16(&mut versym_bytes, 0, le);
    for sym in spec.symbols {
        let name_off = dynstr.push(sym.name);
        put_u32(&mut dynsym_bytes, name_off, le);
        dynsym_bytes.push((sym.binding << 4) | (sym.sym_type & 0x0f));
        dynsym_bytes.push(sym.visibility & 0x03);
        put_u16(&mut dynsym_bytes, sym.shndx, le);
        put_u64(&mut dynsym_bytes, sym.value, le);
        put_u64(&mut dynsym_bytes, sym.size, le);
        put_u16(&mut versym_bytes, sym.versym, le);
    }
    let sym_count = u32::try_from(spec.symbols.len() + 1).unwrap();

    // Minimal SysV DT_HASH table so stripped PT_DYNAMIC path knows exact nchain = sym_count.
    let mut hash_bytes = Vec::new();
    put_u32(&mut hash_bytes, 1, le); // nbucket
    put_u32(&mut hash_bytes, sym_count, le); // nchain
    put_u32(&mut hash_bytes, 0, le); // bucket[0]
    for _ in 0..sym_count {
        put_u32(&mut hash_bytes, 0, le);
    }

    // Section string table
    let mut shstrtab = StrTab::new();
    let sh_dynstr = shstrtab.push(".dynstr");
    let sh_dynsym = shstrtab.push(".dynsym");
    let sh_versym = shstrtab.push(".gnu.version");
    let sh_verdef = shstrtab.push(".gnu.version_d");
    let sh_verneed = shstrtab.push(".gnu.version_r");
    let sh_hash = shstrtab.push(".hash");
    let sh_dynamic = shstrtab.push(".dynamic");
    let sh_shstrtab = shstrtab.push(".shstrtab");

    let phnum: u16 = if spec.is_pie_exec { 4 } else { 3 }; // PT_LOAD, PT_DYNAMIC, PT_GNU_STACK [, PT_INTERP]
    let phoff: usize = 64;
    let payload_start = align_up(phoff + usize::from(phnum) * 56, 16);

    let mut body = vec![0u8; payload_start];

    // Optional PT_INTERP string when testing PIE executable with --check-exports
    let (interp_off, interp_len) = if spec.is_pie_exec {
        let off = body.len();
        let s = b"/lib64/ld-linux-x86-64.so.2\0";
        body.extend_from_slice(s);
        pad_to(&mut body, 8);
        (off, s.len())
    } else {
        (0, 0)
    };

    let dynstr_off = body.len();
    body.extend_from_slice(&dynstr.bytes);
    pad_to(&mut body, 8);

    let dynsym_off = body.len();
    body.extend_from_slice(&dynsym_bytes);
    pad_to(&mut body, 8);

    let versym_off = body.len();
    body.extend_from_slice(&versym_bytes);
    pad_to(&mut body, 8);

    let verdef_off = body.len();
    body.extend_from_slice(&verdef_bytes);
    pad_to(&mut body, 8);

    let verneed_off = body.len();
    body.extend_from_slice(&verneed_bytes);
    pad_to(&mut body, 8);

    let hash_off = body.len();
    body.extend_from_slice(&hash_bytes);
    pad_to(&mut body, 8);

    // Build .dynamic with virtual addresses equal to file offsets (single PT_LOAD at vaddr 0).
    let mut dynamic_bytes = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic_bytes, 1, le); // DT_NEEDED
        put_u64(&mut dynamic_bytes, u64::from(*off), le);
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic_bytes, 14, le); // DT_SONAME
        put_u64(&mut dynamic_bytes, u64::from(off), le);
    }
    put_i64(&mut dynamic_bytes, 5, le); // DT_STRTAB
    put_u64(&mut dynamic_bytes, dynstr_off as u64, le);
    put_i64(&mut dynamic_bytes, 10, le); // DT_STRSZ
    put_u64(&mut dynamic_bytes, dynstr.bytes.len() as u64, le);
    put_i64(&mut dynamic_bytes, 6, le); // DT_SYMTAB
    put_u64(&mut dynamic_bytes, dynsym_off as u64, le);
    put_i64(&mut dynamic_bytes, 11, le); // DT_SYMENT
    put_u64(&mut dynamic_bytes, 24, le);
    put_i64(&mut dynamic_bytes, 4, le); // DT_HASH
    put_u64(&mut dynamic_bytes, hash_off as u64, le);
    put_i64(&mut dynamic_bytes, 0x6fff_fff0, le); // DT_VERSYM
    put_u64(&mut dynamic_bytes, versym_off as u64, le);
    if !spec.verdefs.is_empty() {
        put_i64(&mut dynamic_bytes, 0x6fff_fffc, le); // DT_VERDEF
        put_u64(&mut dynamic_bytes, verdef_off as u64, le);
        put_i64(&mut dynamic_bytes, 0x6fff_fffd, le); // DT_VERDEFNUM
        put_u64(&mut dynamic_bytes, spec.verdefs.len() as u64, le);
    }
    if !spec.verneeds.is_empty() {
        put_i64(&mut dynamic_bytes, 0x6fff_fffe, le); // DT_VERNEED
        put_u64(&mut dynamic_bytes, verneed_off as u64, le);
        put_i64(&mut dynamic_bytes, 0x6fff_ffff, le); // DT_VERNEEDNUM
        put_u64(&mut dynamic_bytes, spec.verneeds.len() as u64, le);
    }
    if spec.is_pie_exec {
        put_i64(&mut dynamic_bytes, 0x6fff_fffb, le); // DT_FLAGS_1
        put_u64(&mut dynamic_bytes, 0x0800_0001, le); // DF_1_PIE | DF_1_NOW
    }
    put_i64(&mut dynamic_bytes, 0, le); // DT_NULL
    put_u64(&mut dynamic_bytes, 0, le);

    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic_bytes);
    pad_to(&mut body, 8);

    let load_end = body.len();

    let (shoff, shnum, shstrndx) = if spec.strip_sections {
        (0u64, 0u16, 0u16)
    } else {
        let shstrtab_off = body.len();
        body.extend_from_slice(&shstrtab.bytes);
        pad_to(&mut body, 8);
        let sh_table_off = body.len() as u64;

        // Section indices:
        // 0: NULL
        // 1: .dynstr
        // 2: .dynsym
        // 3: .gnu.version
        // 4: .hash
        // 5: .dynamic
        // optional: .gnu.version_d, .gnu.version_r
        // last: .shstrtab
        struct ShdrEntry {
            name: u32,
            ty: u32,
            off: u64,
            sz: u64,
            link: u32,
            info: u32,
            align: u64,
            entsize: u64,
        }
        let mut shdrs: Vec<ShdrEntry> = vec![
            ShdrEntry {
                name: 0,
                ty: 0,
                off: 0,
                sz: 0,
                link: 0,
                info: 0,
                align: 0,
                entsize: 0,
            },
            ShdrEntry {
                name: sh_dynstr,
                ty: 3,
                off: dynstr_off as u64,
                sz: dynstr.bytes.len() as u64,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            },
            ShdrEntry {
                name: sh_dynsym,
                ty: 11,
                off: dynsym_off as u64,
                sz: dynsym_bytes.len() as u64,
                link: 1,
                info: 1,
                align: 8,
                entsize: 24,
            },
            ShdrEntry {
                name: sh_versym,
                ty: 0x6fff_ffff,
                off: versym_off as u64,
                sz: versym_bytes.len() as u64,
                link: 2,
                info: 0,
                align: 2,
                entsize: 2,
            },
            ShdrEntry {
                name: sh_hash,
                ty: 5,
                off: hash_off as u64,
                sz: hash_bytes.len() as u64,
                link: 2,
                info: 0,
                align: 4,
                entsize: 4,
            },
            ShdrEntry {
                name: sh_dynamic,
                ty: 6,
                off: dynamic_off as u64,
                sz: dynamic_bytes.len() as u64,
                link: 1,
                info: 0,
                align: 8,
                entsize: 16,
            },
        ];
        if !spec.verdefs.is_empty() {
            shdrs.push(ShdrEntry {
                name: sh_verdef,
                ty: 0x6fff_fffd,
                off: verdef_off as u64,
                sz: verdef_bytes.len() as u64,
                link: 1,
                info: u32::try_from(spec.verdefs.len()).unwrap(),
                align: 8,
                entsize: 0,
            });
        }
        if !spec.verneeds.is_empty() {
            shdrs.push(ShdrEntry {
                name: sh_verneed,
                ty: 0x6fff_fffe,
                off: verneed_off as u64,
                sz: verneed_bytes.len() as u64,
                link: 1,
                info: u32::try_from(spec.verneeds.len()).unwrap(),
                align: 8,
                entsize: 0,
            });
        }
        let shstr_idx = u16::try_from(shdrs.len()).unwrap();
        shdrs.push(ShdrEntry {
            name: sh_shstrtab,
            ty: 3,
            off: shstrtab_off as u64,
            sz: shstrtab.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        });
        for sh in &shdrs {
            put_u32(&mut body, sh.name, le);
            put_u32(&mut body, sh.ty, le);
            put_u64(&mut body, 0, le);
            put_u64(&mut body, sh.off, le);
            put_u64(&mut body, sh.off, le);
            put_u64(&mut body, sh.sz, le);
            put_u32(&mut body, sh.link, le);
            put_u32(&mut body, sh.info, le);
            put_u64(&mut body, sh.align, le);
            put_u64(&mut body, sh.entsize, le);
        }
        (sh_table_off, u16::try_from(shdrs.len()).unwrap(), shstr_idx)
    };

    // Write ELF64 header at offset 0
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le); // ET_DYN
    put_u16(&mut ehdr, 62, le); // EM_X86_64
    put_u32(&mut ehdr, 1, le); // EV_CURRENT
    put_u64(&mut ehdr, if spec.is_pie_exec { 0x1000 } else { 0 }, le); // e_entry
    put_u64(&mut ehdr, phoff as u64, le); // e_phoff
    put_u64(&mut ehdr, shoff, le); // e_shoff
    put_u32(&mut ehdr, 0, le); // e_flags
    put_u16(&mut ehdr, 64, le); // e_ehsize
    put_u16(&mut ehdr, 56, le); // e_phentsize
    put_u16(&mut ehdr, phnum, le); // e_phnum
    put_u16(&mut ehdr, if spec.strip_sections { 0 } else { 64 }, le); // e_shentsize
    put_u16(&mut ehdr, shnum, le); // e_shnum
    put_u16(&mut ehdr, shstrndx, le); // e_shstrndx
    body[0..64].copy_from_slice(&ehdr);

    // Write program headers at offset 64
    let mut phdrs = Vec::new();
    let push_phdr = |buf: &mut Vec<u8>, ty: u32, flags: u32, off: u64, vaddr: u64, sz: u64| {
        put_u32(buf, ty, le);
        put_u32(buf, flags, le);
        put_u64(buf, off, le);
        put_u64(buf, vaddr, le);
        put_u64(buf, vaddr, le);
        put_u64(buf, sz, le);
        put_u64(buf, sz, le);
        put_u64(buf, 0x1000, le);
    };
    push_phdr(&mut phdrs, 1, 5, 0, 0, load_end as u64); // PT_LOAD
    push_phdr(
        &mut phdrs,
        2,
        6,
        dynamic_off as u64,
        dynamic_off as u64,
        dynamic_bytes.len() as u64,
    ); // PT_DYNAMIC
    push_phdr(&mut phdrs, 0x6474_e551, 6, 0, 0, 0); // PT_GNU_STACK (RW = NX enabled)
    if spec.is_pie_exec {
        push_phdr(
            &mut phdrs,
            3,
            4,
            interp_off as u64,
            interp_off as u64,
            interp_len as u64,
        ); // PT_INTERP
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    body
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_exports_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parses_synthetic_verdef_and_exports_across_endianness_bindings_visibilities_and_hidden_compat() {
    let verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libfoo.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "LIBFOO_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "LIBFOO_2.0",
            parents: &["LIBFOO_1.0"],
        },
        VerdefSpec {
            index: 4,
            flags: VER_FLG_WEAK,
            name: "LIBFOO_PRIVATE",
            parents: &["LIBFOO_2.0"],
        },
    ];
    let symbols = [
        // Default versioned function: foo_compute@@LIBFOO_2.0
        SymSpec {
            name: "foo_compute",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 128,
            versym: 3,
        },
        // Hidden compat version of same symbol: foo_compute@LIBFOO_1.0
        SymSpec {
            name: "foo_compute",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x0f00,
            size: 96,
            versym: 2 | VERSYM_HIDDEN,
        },
        // Weak protected object
        SymSpec {
            name: "foo_version_str",
            binding: STB_WEAK,
            sym_type: STT_OBJECT,
            visibility: STV_PROTECTED,
            shndx: 1,
            value: 0x2000,
            size: 16,
            versym: 2,
        },
        // STB_GNU_UNIQUE TLS symbol (unversioned VER_NDX_GLOBAL = 1)
        SymSpec {
            name: "foo_tls_state",
            binding: STB_GNU_UNIQUE,
            sym_type: STT_TLS,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x2020,
            size: 8,
            versym: 1,
        },
        // GNU IFUNC export
        SymSpec {
            name: "foo_memcpy",
            binding: STB_GLOBAL,
            sym_type: STT_GNU_IFUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1200,
            size: 40,
            versym: 3,
        },
        // Must be skipped: VER_NDX_LOCAL (0)
        SymSpec {
            name: "foo_local_script_hidden",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1300,
            size: 12,
            versym: 0,
        },
        // Must be skipped: STV_HIDDEN
        SymSpec {
            name: "foo_stv_hidden",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_HIDDEN,
            shndx: 1,
            value: 0x1320,
            size: 12,
            versym: 2,
        },
        // Must be skipped: STV_INTERNAL
        SymSpec {
            name: "foo_stv_internal",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_INTERNAL,
            shndx: 1,
            value: 0x1340,
            size: 12,
            versym: 2,
        },
        // Must be skipped: STB_LOCAL
        SymSpec {
            name: "foo_stb_local",
            binding: STB_LOCAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1360,
            size: 12,
            versym: 2,
        },
        // Must be skipped: GNU ld synthetic SHN_ABS version marker symbol
        SymSpec {
            name: "LIBFOO_1.0",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_DEFAULT,
            shndx: SHN_ABS,
            value: 0,
            size: 0,
            versym: 2,
        },
        // Must be skipped: undefined import (SHN_UNDEF)
        SymSpec {
            name: "memcpy",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 0,
            value: 0,
            size: 0,
            versym: 5,
        },
    ];
    let verneeds = [VerneedSpec {
        library: "libc.so.6",
        tag: "GLIBC_2.14",
        index: 5,
    }];

    for le in [true, false] {
        let bytes = build_synthetic_dso(&DsoSpec {
            le,
            is_pie_exec: false,
            soname: Some("libfoo.so.1"),
            needed: &["libc.so.6"],
            verdefs: &verdefs,
            verneeds: &verneeds,
            symbols: &symbols,
            strip_sections: false,
        });

        let analysis = analyze_bytes(&bytes).unwrap();
        assert_eq!(
            analysis.endianness,
            if le {
                Endianness::Little
            } else {
                Endianness::Big
            }
        );
        assert_eq!(analysis.hardening.pie, PieStatus::Dso);
        assert_eq!(analysis.soname.as_deref(), Some("libfoo.so.1"));

        // Verify all 4 version definitions including BASE, WEAK, and parent chains
        assert_eq!(analysis.verdefs.len(), 4);
        assert_eq!(analysis.verdefs[0].name, "libfoo.so.1");
        assert!(analysis.verdefs[0].is_base);
        assert!(!analysis.verdefs[0].is_weak);
        assert_eq!(analysis.verdefs[1].name, "LIBFOO_1.0");
        assert!(analysis.verdefs[1].parents.is_empty());
        assert_eq!(analysis.verdefs[2].name, "LIBFOO_2.0");
        assert_eq!(analysis.verdefs[2].parents, vec!["LIBFOO_1.0"]);
        assert_eq!(analysis.verdefs[3].name, "LIBFOO_PRIVATE");
        assert!(analysis.verdefs[3].is_weak);
        assert_eq!(analysis.verdefs[3].parents, vec!["LIBFOO_2.0"]);

        // Verify exactly 5 exported symbols remain after filtering hidden/local/ABS/undef
        let qualified: Vec<String> = analysis
            .exported_symbols
            .iter()
            .map(|s| s.qualified_name())
            .collect();
        assert_eq!(
            qualified,
            vec![
                "foo_compute@LIBFOO_1.0",
                "foo_compute@@LIBFOO_2.0",
                "foo_memcpy@@LIBFOO_2.0",
                "foo_tls_state",
                "foo_version_str@@LIBFOO_1.0",
            ]
        );

        let compat = &analysis.exported_symbols[0];
        assert!(!compat.is_default_version);
        assert_eq!(compat.binding, SymbolBinding::Global);
        assert_eq!(compat.sym_type, SymbolType::Func);
        assert_eq!(compat.visibility, SymbolVisibility::Default);
        assert_eq!(compat.size, 96);

        let default_fn = &analysis.exported_symbols[1];
        assert!(default_fn.is_default_version);
        assert_eq!(default_fn.size, 128);

        let ifunc = &analysis.exported_symbols[2];
        assert_eq!(ifunc.sym_type, SymbolType::Ifunc);

        let tls = &analysis.exported_symbols[3];
        assert_eq!(tls.binding, SymbolBinding::Unique);
        assert_eq!(tls.sym_type, SymbolType::Tls);
        assert_eq!(tls.version, None);

        let protected_obj = &analysis.exported_symbols[4];
        assert_eq!(protected_obj.binding, SymbolBinding::Weak);
        assert_eq!(protected_obj.sym_type, SymbolType::Object);
        assert_eq!(protected_obj.visibility, SymbolVisibility::Protected);
    }

    // Verify include_exports: false skips export collection on streaming analyze_file_with_options
    let dir = temp_test_dir("skip_exports");
    let lib_path = dir.join("libfoo.so");
    let bytes = build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: false,
        soname: Some("libfoo.so.1"),
        needed: &["libc.so.6"],
        verdefs: &verdefs,
        verneeds: &verneeds,
        symbols: &symbols,
        strip_sections: false,
    });
    fs::write(&lib_path, &bytes).unwrap();
    let fast = analyze_file_with_options(
        &lib_path,
        AnalyzeOptions {
            include_attributed_symbols: false,
            include_exports: false,
        },
    )
    .unwrap();
    assert!(fast.verdefs.is_empty());
    assert!(fast.exported_symbols.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parses_stripped_pt_dynamic_dt_verdef_matching_sectioned_elf() {
    let verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libstrip.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "STRIP_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "STRIP_1.1",
            parents: &["STRIP_1.0"],
        },
    ];
    let symbols = [
        SymSpec {
            name: "strip_open",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 64,
            versym: 2,
        },
        SymSpec {
            name: "strip_open_v2",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1080,
            size: 80,
            versym: 3,
        },
        SymSpec {
            name: "strip_compat",
            binding: STB_WEAK,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1100,
            size: 32,
            versym: 2 | VERSYM_HIDDEN,
        },
        SymSpec {
            name: "strip_unversioned",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_PROTECTED,
            shndx: 1,
            value: 0x2000,
            size: 16,
            versym: 1,
        },
    ];

    for le in [true, false] {
        let sectioned_bytes = build_synthetic_dso(&DsoSpec {
            le,
            is_pie_exec: false,
            soname: Some("libstrip.so.1"),
            needed: &["libc.so.6"],
            verdefs: &verdefs,
            verneeds: &[],
            symbols: &symbols,
            strip_sections: false,
        });
        let stripped_bytes = build_synthetic_dso(&DsoSpec {
            le,
            is_pie_exec: false,
            soname: Some("libstrip.so.1"),
            needed: &["libc.so.6"],
            verdefs: &verdefs,
            verneeds: &[],
            symbols: &symbols,
            strip_sections: true,
        });

        let sectioned = analyze_bytes(&sectioned_bytes).unwrap();
        let stripped = analyze_bytes(&stripped_bytes).unwrap();
        assert_eq!(sectioned.verdefs, stripped.verdefs);
        assert_eq!(sectioned.exported_symbols, stripped.exported_symbols);
        assert_eq!(stripped.verdefs.len(), 3);
        assert_eq!(stripped.exported_symbols.len(), 4);

        // Also check streaming file path
        let dir = temp_test_dir(if le { "stripped_le" } else { "stripped_be" });
        let p = dir.join("libstrip.so");
        fs::write(&p, &stripped_bytes).unwrap();
        let from_file = analyze_file(&p).unwrap();
        assert_eq!(from_file.verdefs, stripped.verdefs);
        assert_eq!(from_file.exported_symbols, stripped.exported_symbols);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn diff_detects_bc201_bc202_bc203_and_tracks_non_breaking_additions_across_all_formats() {
    let base_verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libabi.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "ABI_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "ABI_2.0",
            parents: &["ABI_1.0"],
        },
        VerdefSpec {
            index: 4,
            flags: 0,
            name: "ABI_LEGACY",
            parents: &[],
        },
    ];
    let base_syms = [
        SymSpec {
            name: "abi_removed",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "abi_type_change",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1040,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "abi_vis_change",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x2000,
            size: 16,
            versym: 2,
        },
        SymSpec {
            name: "abi_demoted_default",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1080,
            size: 48,
            versym: 3, // default @@ABI_2.0
        },
    ];

    // Breaking candidate:
    // - BC201: `abi_removed@@ABI_1.0` deleted
    // - BC202: `ABI_LEGACY` removed AND `ABI_2.0` parent changed from `ABI_1.0` -> none
    // - BC203: `abi_type_change` FUNC -> OBJECT, `abi_vis_change` DEFAULT -> PROTECTED,
    //          `abi_demoted_default` @@ABI_2.0 -> @ABI_2.0 (hidden)
    // - Improvements: added `ABI_3.0` and `abi_new_fn@@ABI_3.0`
    let break_verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libabi.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "ABI_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "ABI_2.0",
            parents: &[], // parent ABI_1.0 dropped!
        },
        VerdefSpec {
            index: 4,
            flags: 0,
            name: "ABI_3.0",
            parents: &["ABI_2.0"],
        },
    ];
    let break_syms = [
        SymSpec {
            name: "abi_type_change",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x2040,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "abi_vis_change",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_PROTECTED,
            shndx: 1,
            value: 0x2000,
            size: 16,
            versym: 2,
        },
        SymSpec {
            name: "abi_demoted_default",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1080,
            size: 48,
            versym: 3 | VERSYM_HIDDEN, // demoted to @ABI_2.0!
        },
        SymSpec {
            name: "abi_new_fn",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1100,
            size: 64,
            versym: 4,
        },
    ];

    let base_bytes = build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: false,
        soname: Some("libabi.so.1"),
        needed: &["libc.so.6"],
        verdefs: &base_verdefs,
        verneeds: &[],
        symbols: &base_syms,
        strip_sections: false,
    });
    let break_bytes = build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: false,
        soname: Some("libabi.so.1"),
        needed: &["libc.so.6"],
        verdefs: &break_verdefs,
        verneeds: &[],
        symbols: &break_syms,
        strip_sections: false,
    });

    let base = analyze_bytes(&base_bytes).unwrap();
    let cand_break = analyze_bytes(&break_bytes).unwrap();
    let diff = diff_analyses(&base, &cand_break);
    assert!(!diff.passed);

    let bc201: Vec<_> = diff
        .regressions
        .iter()
        .filter(|r| matches!(r, DiffRegression::RemovedExportedSymbol { .. }))
        .collect();
    let bc202: Vec<_> = diff
        .regressions
        .iter()
        .filter(|r| matches!(r, DiffRegression::ExportedVersionDefChanged { .. }))
        .collect();
    let bc203: Vec<_> = diff
        .regressions
        .iter()
        .filter(|r| matches!(r, DiffRegression::IncompatibleExportChange { .. }))
        .collect();

    assert_eq!(bc201.len(), 1);
    assert_eq!(bc202.len(), 2); // removed ABI_LEGACY + changed ABI_2.0 parents
    assert_eq!(bc203.len(), 3); // FUNC->OBJECT, DEFAULT->PROTECTED, @@ABI_2.0->@ABI_2.0
    assert_eq!(diff.improvements.added_verdefs, vec!["ABI_3.0"]);
    assert_eq!(diff.improvements.added_exports, vec!["abi_new_fn@@ABI_3.0"]);

    // Verify all 6 diff formats render export & verdef regressions cleanly
    for fmt in [
        OutputFormat::Text,
        OutputFormat::Json,
        OutputFormat::Markdown,
        OutputFormat::Sarif,
        OutputFormat::Github,
        OutputFormat::Html,
    ] {
        let out = render_diff(fmt, "v1/libabi.so.1", "v2/libabi.so.1", &diff);
        if fmt == OutputFormat::Text {
            assert!(out.contains("[EXPORT]"), "missing [EXPORT] in Text:\n{out}");
            assert!(out.contains("[VERDEF]"), "missing [VERDEF] in Text:\n{out}");
        } else {
            assert!(out.contains("BC201"), "missing BC201 in {fmt:?}:\n{out}");
            assert!(out.contains("BC202"), "missing BC202 in {fmt:?}:\n{out}");
            assert!(out.contains("BC203"), "missing BC203 in {fmt:?}:\n{out}");
        }
        assert!(
            out.contains("abi_removed@@ABI_1.0"),
            "missing removed symbol in {fmt:?}:\n{out}"
        );
        assert!(
            out.contains("ABI_LEGACY"),
            "missing removed verdef in {fmt:?}:\n{out}"
        );
    }

    // --ignore-exports suppresses all BC201..BC203 regressions
    let ignored = diff_analyses_with_options(
        &base,
        &cand_break,
        DiffOptions {
            ignore_exports: true,
            ..DiffOptions::default()
        },
    );
    assert!(ignored.passed);
    assert!(ignored.regressions.is_empty());

    // Non-breaking additive candidate passes with exit 0 and records improvements
    let mut add_verdefs = base_verdefs.to_vec();
    add_verdefs.push(VerdefSpec {
        index: 5,
        flags: 0,
        name: "ABI_3.0",
        parents: &["ABI_2.0"],
    });
    let mut add_syms = base_syms.to_vec();
    add_syms.push(SymSpec {
        name: "abi_added",
        binding: STB_GLOBAL,
        sym_type: STT_FUNC,
        visibility: STV_DEFAULT,
        shndx: 1,
        value: 0x1200,
        size: 32,
        versym: 5,
    });
    let add_bytes = build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: false,
        soname: Some("libabi.so.1"),
        needed: &["libc.so.6"],
        verdefs: &add_verdefs,
        verneeds: &[],
        symbols: &add_syms,
        strip_sections: false,
    });
    let cand_add = analyze_bytes(&add_bytes).unwrap();
    let add_diff = diff_analyses(&base, &cand_add);
    assert!(add_diff.passed);
    assert!(add_diff.regressions.is_empty());
    assert_eq!(add_diff.improvements.added_verdefs, vec!["ABI_3.0"]);
    assert_eq!(
        add_diff.improvements.added_exports,
        vec!["abi_added@@ABI_3.0"]
    );

    // Non-DSO PIE executable: default diff does not check exports, --check-exports forces it
    let pie_v1 = analyze_bytes(&build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: true,
        soname: None,
        needed: &["libc.so.6"],
        verdefs: &[],
        verneeds: &[],
        symbols: &[SymSpec {
            name: "plugin_hook",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 16,
            versym: 1,
        }],
        strip_sections: false,
    }))
    .unwrap();
    let pie_v2 = analyze_bytes(&build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: true,
        soname: None,
        needed: &["libc.so.6"],
        verdefs: &[],
        verneeds: &[],
        symbols: &[],
        strip_sections: false,
    }))
    .unwrap();
    assert_eq!(pie_v1.hardening.pie, PieStatus::Pie);
    assert!(diff_analyses(&pie_v1, &pie_v2).passed);
    let forced = diff_analyses_with_options(
        &pie_v1,
        &pie_v2,
        DiffOptions {
            check_exports: true,
            ..DiffOptions::default()
        },
    );
    assert!(!forced.passed);
    assert_eq!(forced.regressions.len(), 1);
    assert!(matches!(
        forced.regressions[0],
        DiffRegression::RemovedExportedSymbol { .. }
    ));
}

#[test]
fn cli_exports_subcommand_supports_text_json_html_themes_filter_batch_and_xss_escaping() {
    let dir = temp_test_dir("cli_exports");
    let sub = dir.join("nested");
    let skip_dir = dir.join("ignored");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&skip_dir).unwrap();

    let verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libdemo.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "DEMO_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "DEMO_2.0",
            parents: &["DEMO_1.0"],
        },
    ];
    let syms = [
        SymSpec {
            name: "demo_init",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 64,
            versym: 2,
        },
        SymSpec {
            name: "demo_run",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1080,
            size: 96,
            versym: 3,
        },
        SymSpec {
            name: "<script>alert(\"x&'y\")</script>",
            binding: STB_GLOBAL,
            sym_type: STT_OBJECT,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x2000,
            size: 8,
            versym: 1,
        },
    ];

    let lib1 = dir.join("libdemo.so");
    let lib2 = sub.join("libextra.so");
    let lib_skip = skip_dir.join("libskip.so");
    let non_elf = dir.join("notes.txt");
    fs::write(
        &lib1,
        build_synthetic_dso(&DsoSpec {
            le: true,
            is_pie_exec: false,
            soname: Some("libdemo.so.1"),
            needed: &["libc.so.6"],
            verdefs: &verdefs,
            verneeds: &[],
            symbols: &syms,
            strip_sections: false,
        }),
    )
    .unwrap();
    fs::write(
        &lib2,
        build_synthetic_dso(&DsoSpec {
            le: true,
            is_pie_exec: false,
            soname: Some("libextra.so.1"),
            needed: &[],
            verdefs: &[],
            verneeds: &[],
            symbols: &[SymSpec {
                name: "extra_helper",
                binding: STB_GLOBAL,
                sym_type: STT_FUNC,
                visibility: STV_DEFAULT,
                shndx: 1,
                value: 0x1000,
                size: 32,
                versym: 1,
            }],
            strip_sections: false,
        }),
    )
    .unwrap();
    fs::write(&lib_skip, fs::read(&lib2).unwrap()).unwrap();
    fs::write(&non_elf, "not an elf file").unwrap();

    // 1. Single-file text with --filter
    let out_text = Command::new(BINCOMPAT)
        .args(["exports", "--filter", "*@@DEMO_2.0"])
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(out_text.status.code(), Some(0));
    let text_s = String::from_utf8_lossy(&out_text.stdout);
    assert!(text_s.contains("SONAME:  libdemo.so.1"));
    assert!(text_s.contains("DEMO_2.0 -> DEMO_1.0"));
    assert!(text_s.contains("demo_run@@DEMO_2.0"));
    assert!(!text_s.contains("demo_init@@DEMO_1.0"));

    // 2. Single-file JSON written with -o
    let json_path = dir.join("exports_single.json");
    let out_json = Command::new(BINCOMPAT)
        .args(["exports", "--format", "json", "-o"])
        .arg(&json_path)
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(out_json.status.code(), Some(0));
    let (snap, kind) = load_scan_snapshot_with_kind(&json_path).unwrap();
    assert_eq!(kind, SnapshotKind::ExportsOnly);
    assert!(matches!(snap, bincompat::ScanSnapshot::Single { .. }));

    // 3. HTML single-file across auto / dark / light themes + XSS escaping check
    for (theme, expected_css) in [
        ("auto", "@media (prefers-color-scheme: dark)"),
        ("dark", "color-scheme: dark;"),
        ("light", "color-scheme: light;"),
    ] {
        let out_html = Command::new(BINCOMPAT)
            .args(["exports", "--format", "html", "--theme", theme])
            .arg(&lib1)
            .output()
            .unwrap();
        assert_eq!(out_html.status.code(), Some(0));
        let html = String::from_utf8_lossy(&out_html.stdout);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(
            html.contains(expected_css),
            "theme {theme} missing {expected_css}"
        );
        assert!(!html.contains("<script>"), "unescaped <script> in HTML!");
        assert!(
            html.contains("&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"),
            "missing escaped XSS payload in HTML:\n{html}"
        );
    }

    // 4. Recursive batch exports with --exclude and HTML output
    let out_batch_html = Command::new(BINCOMPAT)
        .args([
            "exports",
            "-r",
            "--exclude",
            "ignored/**",
            "--format",
            "html",
            "--theme",
            "dark",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(out_batch_html.status.code(), Some(0));
    let batch_html = String::from_utf8_lossy(&out_batch_html.stdout);
    assert!(batch_html.contains("libdemo.so.1"));
    assert!(batch_html.contains("libextra.so.1"));
    assert!(!batch_html.contains("libskip.so"));
    assert!(!batch_html.contains("<script>"));

    // 5. Invalid format and invalid theme exit with code 2
    let bad_fmt = Command::new(BINCOMPAT)
        .args(["exports", "--format", "sarif"])
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(bad_fmt.status.code(), Some(2));

    let bad_theme = Command::new(BINCOMPAT)
        .args(["exports", "--theme", "neon"])
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(bad_theme.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_supports_exports_and_scan_json_snapshots_and_directory_dso_diffs() {
    let dir = temp_test_dir("cli_diff_exports");
    let v1_dir = dir.join("v1");
    let v2_dir = dir.join("v2");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();

    let v1_verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libcalc.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "CALC_1.0",
            parents: &[],
        },
    ];
    let v1_verneeds = [VerneedSpec {
        library: "libc.so.6",
        tag: "GLIBC_2.34",
        index: 3,
    }];
    let v1_syms = [
        SymSpec {
            name: "calc_add",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "calc_sub",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1040,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "pthread_create",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 0,
            value: 0,
            size: 0,
            versym: 3,
        },
    ];
    let v2_syms = [
        SymSpec {
            name: "calc_add",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 1,
            value: 0x1000,
            size: 32,
            versym: 2,
        },
        SymSpec {
            name: "pthread_create",
            binding: STB_GLOBAL,
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            shndx: 0,
            value: 0,
            size: 0,
            versym: 3,
        },
    ];

    let v1_so = v1_dir.join("libcalc.so");
    let v2_so = v2_dir.join("libcalc.so");
    fs::write(
        &v1_so,
        build_synthetic_dso(&DsoSpec {
            le: true,
            is_pie_exec: false,
            soname: Some("libcalc.so.1"),
            needed: &["libc.so.6"],
            verdefs: &v1_verdefs,
            verneeds: &v1_verneeds,
            symbols: &v1_syms,
            strip_sections: false,
        }),
    )
    .unwrap();
    fs::write(
        &v2_so,
        build_synthetic_dso(&DsoSpec {
            le: true,
            is_pie_exec: false,
            soname: Some("libcalc.so.1"),
            needed: &["libc.so.6"],
            verdefs: &v1_verdefs,
            verneeds: &v1_verneeds,
            symbols: &v2_syms,
            strip_sections: false,
        }),
    )
    .unwrap();

    // 1. Single scan JSON snapshot vs live v2.so -> catches BC201 without false import regressions
    let v1_scan_json = dir.join("v1_scan.json");
    let scan_status = Command::new(BINCOMPAT)
        .args(["scan", "--format", "json", "-o"])
        .arg(&v1_scan_json)
        .arg(&v1_so)
        .status()
        .unwrap();
    assert_eq!(scan_status.code(), Some(0));

    let diff_scan = Command::new(BINCOMPAT)
        .args(["diff", "--format", "json"])
        .arg(&v1_scan_json)
        .arg(&v2_so)
        .output()
        .unwrap();
    assert_eq!(diff_scan.status.code(), Some(1));
    let diff_scan_out = String::from_utf8_lossy(&diff_scan.stdout);
    assert!(diff_scan_out.contains("BC201"));
    assert!(diff_scan_out.contains("calc_sub@@CALC_1.0"));
    assert!(!diff_scan_out.contains("BC101"));
    assert!(!diff_scan_out.contains("BC103"));

    // 2. Single exports JSON snapshot vs live v2.so -> catches BC201 with ZERO false BC101/BC103!
    let v1_exp_json = dir.join("v1_exports.json");
    let exp_status = Command::new(BINCOMPAT)
        .args(["exports", "--format", "json", "-o"])
        .arg(&v1_exp_json)
        .arg(&v1_so)
        .status()
        .unwrap();
    assert_eq!(exp_status.code(), Some(0));

    let diff_exp = Command::new(BINCOMPAT)
        .args(["diff", "--format", "json"])
        .arg(&v1_exp_json)
        .arg(&v2_so)
        .output()
        .unwrap();
    assert_eq!(diff_exp.status.code(), Some(1));
    let diff_exp_out = String::from_utf8_lossy(&diff_exp.stdout);
    assert!(diff_exp_out.contains("BC201"));
    assert!(diff_exp_out.contains("calc_sub@@CALC_1.0"));
    assert!(
        !diff_exp_out.contains("BC101"),
        "exports snapshot must not cause false BC101:\n{diff_exp_out}"
    );
    assert!(
        !diff_exp_out.contains("BC103"),
        "exports snapshot must not cause false BC103:\n{diff_exp_out}"
    );

    // Identical exports snapshot vs live v1.so passes with exit 0!
    let diff_exp_same = Command::new(BINCOMPAT)
        .args(["diff"])
        .arg(&v1_exp_json)
        .arg(&v1_so)
        .output()
        .unwrap();
    assert_eq!(
        diff_exp_same.status.code(),
        Some(0),
        "expected exit 0:\n{}",
        String::from_utf8_lossy(&diff_exp_same.stdout)
    );

    // 3. Live directory diff detects DSO export break automatically, and --ignore-exports skips it
    let diff_dir = Command::new(BINCOMPAT)
        .args(["diff", "-r", "--format", "json"])
        .arg(&v1_dir)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(diff_dir.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&diff_dir.stdout).contains("BC201"));

    let diff_dir_ignored = Command::new(BINCOMPAT)
        .args(["diff", "-r", "--ignore-exports"])
        .arg(&v1_dir)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(diff_dir_ignored.status.code(), Some(0));

    // 4. Batch exports JSON snapshot vs live directory (both directions) and batch vs batch
    let batch_v1_exp = dir.join("batch_v1_exports.json");
    let batch_v2_exp = dir.join("batch_v2_exports.json");
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["exports", "-r", "--format", "json", "-o"])
            .arg(&batch_v1_exp)
            .arg(&v1_dir)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["exports", "-r", "--format", "json", "-o"])
            .arg(&batch_v2_exp)
            .arg(&v2_dir)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    for (a, b) in [
        (&batch_v1_exp, &v2_dir),
        (&v1_dir, &batch_v2_exp),
        (&batch_v1_exp, &batch_v2_exp),
    ] {
        let out = Command::new(BINCOMPAT)
            .args(["diff", "-r", "--format", "json"])
            .arg(a)
            .arg(b)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("BC201"), "missing BC201:\n{s}");
        assert!(!s.contains("BC101"), "unexpected BC101:\n{s}");
        assert!(!s.contains("BC103"), "unexpected BC103:\n{s}");
    }

    // 5. Batch scan JSON snapshot (which omits exports for perf) diffed against live dir must NOT emit false BC201
    let batch_v1_scan = dir.join("batch_v1_scan.json");
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["scan", "-r", "--format", "json", "-o"])
            .arg(&batch_v1_scan)
            .arg(&v1_dir)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    let diff_dir_vs_scan = Command::new(BINCOMPAT)
        .args(["diff", "-r"])
        .arg(&v1_dir)
        .arg(&batch_v1_scan)
        .output()
        .unwrap();
    assert_eq!(
        diff_dir_vs_scan.status.code(),
        Some(0),
        "live dir vs batch scan snapshot must not emit false BC201:\n{}",
        String::from_utf8_lossy(&diff_dir_vs_scan.stdout)
    );

    // 6. Direct library API diff_exported_abi_only check
    let a1 = analyze_file(&v1_so).unwrap();
    let a2 = analyze_file(&v2_so).unwrap();
    let exp_only = diff_exported_abi_only(&a1, &a2, DiffOptions::default());
    assert!(!exp_only.passed);
    assert_eq!(exp_only.regressions.len(), 1);
    assert!(
        diff_exported_abi_only(
            &a1,
            &a2,
            DiffOptions {
                ignore_exports: true,
                ..DiffOptions::default()
            }
        )
        .passed
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct ReadelfVerdef {
    index: u16,
    name: String,
    parents: Vec<String>,
    is_base: bool,
}

#[cfg(target_os = "linux")]
fn parse_readelf_verdefs(path: &Path) -> Option<Vec<ReadelfVerdef>> {
    let out = Command::new("readelf")
        .args(["--version-info", "-W"])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut in_verdef = false;
    let mut defs: Vec<ReadelfVerdef> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Version definition section") {
            in_verdef = true;
            continue;
        }
        if in_verdef && trimmed.starts_with("Version needs section") {
            break;
        }
        if !in_verdef {
            continue;
        }
        if let Some(name_pos) = trimmed.find("Name: ") {
            let name = trimmed[name_pos + 6..].trim().to_string();
            let is_base = trimmed.contains("Flags: BASE");
            let index = trimmed
                .split("Index: ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|tok| tok.parse::<u16>().ok())?;
            defs.push(ReadelfVerdef {
                index,
                name,
                parents: Vec::new(),
                is_base,
            });
        } else if let Some(parent_pos) = trimmed.find("Parent ") {
            if let Some(colon) = trimmed[parent_pos..].find(": ") {
                let parent = trimmed[parent_pos + colon + 2..].trim().to_string();
                if let Some(last) = defs.last_mut() {
                    last.parents.push(parent);
                }
            }
        }
    }
    Some(defs)
}

#[cfg(target_os = "linux")]
fn parse_nm_defined_exports(path: &Path) -> Option<Vec<String>> {
    let out = Command::new("nm")
        .args(["-D", "--defined-only"])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut syms = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            let sym_type = parts[1];
            // Skip GNU ld synthetic SHN_ABS version marker symbols (`0000000000000000 A ZLIB_1.2.0`)
            if sym_type == "A" {
                continue;
            }
            syms.push(parts[2].to_string());
        }
    }
    syms.sort();
    Some(syms)
}

#[cfg(target_os = "linux")]
#[test]
fn matches_readelf_verdef_and_nm_exports_on_live_linux_dsos() {
    let candidates = [
        [
            "/usr/lib/libz.so.1",
            "/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib/x86_64-linux-gnu/libz.so.1",
            "/usr/lib64/libz.so.1",
            "/lib/aarch64-linux-gnu/libz.so.1",
            "/usr/lib/aarch64-linux-gnu/libz.so.1",
        ],
        [
            "/usr/lib/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib64/libc.so.6",
            "/lib/aarch64-linux-gnu/libc.so.6",
            "/usr/lib/aarch64-linux-gnu/libc.so.6",
        ],
    ];

    let mut tested = 0usize;
    for group in &candidates {
        let Some(path) = group.iter().map(Path::new).find(|p| p.is_file()) else {
            continue;
        };
        let Some(expected_verdefs) = parse_readelf_verdefs(path) else {
            continue;
        };
        let Some(expected_syms) = parse_nm_defined_exports(path) else {
            continue;
        };
        if expected_verdefs.is_empty() || expected_syms.is_empty() {
            continue;
        }

        let analysis = analyze_file(path).unwrap();
        assert_eq!(analysis.hardening.pie, PieStatus::Dso);

        // 1. Exact DT_VERDEF parity against readelf --version-info -W
        let actual_verdefs: Vec<ReadelfVerdef> = analysis
            .verdefs
            .iter()
            .map(|vd| ReadelfVerdef {
                index: vd.index,
                name: vd.name.clone(),
                parents: vd.parents.clone(),
                is_base: vd.is_base,
            })
            .collect();
        assert_eq!(
            actual_verdefs,
            expected_verdefs,
            "DT_VERDEF mismatch on {}",
            path.display()
        );

        // 2. Exact exported symbol parity against nm -D --defined-only
        let mut actual_syms: Vec<String> = analysis
            .exported_symbols
            .iter()
            .map(|s| s.qualified_name())
            .collect();
        actual_syms.sort();

        // Compare multiset counts so duplicate names or missing compat versions cannot hide
        let mut actual_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for s in &actual_syms {
            *actual_counts.entry(s.as_str()).or_insert(0) += 1;
        }
        let mut expected_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for s in &expected_syms {
            *expected_counts.entry(s.as_str()).or_insert(0) += 1;
        }
        assert_eq!(
            actual_counts,
            expected_counts,
            "exported symbol mismatch on {}",
            path.display()
        );

        // 3. Stripped section headers in-memory: PT_DYNAMIC DT_VERDEF fallback matches sectioned parse 100%
        let mut stripped = fs::read(path).unwrap();
        stripped[40..48].fill(0); // e_shoff = 0
        stripped[58..64].fill(0); // e_shentsize = 0, e_shnum = 0, e_shstrndx = 0
        let stripped_analysis = analyze_bytes(&stripped).unwrap();
        assert_eq!(
            stripped_analysis.verdefs,
            analysis.verdefs,
            "stripped PT_DYNAMIC DT_VERDEF mismatch on {}",
            path.display()
        );
        assert_eq!(
            stripped_analysis.exported_symbols,
            analysis.exported_symbols,
            "stripped PT_DYNAMIC exported symbols mismatch on {}",
            path.display()
        );

        tested += 1;
    }

    assert!(
        tested > 0,
        "expected at least one live Linux system DSO (libz.so.1 or libc.so.6) with readelf & nm available"
    );
}

#[test]
fn parses_lld_mold_deduplicated_shared_verdaux_and_rejects_true_intra_entry_cycle() {
    // Build a DSO whose Verdef[0] (BASE, index 1) and Verdef[1] (index 2) both
    // reference the SAME deduplicated Elf64_Verdaux record at offset 40, matching
    // real LLD/mold output on libraries like libgallium/libjansson/libjson-glib.
    let base_verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libshared.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "libshared.so.1",
            parents: &[],
        },
    ];
    let symbols = [SymSpec {
        name: "shared_api_entry",
        binding: STB_GLOBAL,
        sym_type: STT_FUNC,
        visibility: STV_DEFAULT,
        shndx: 1,
        value: 0x1000,
        size: 32,
        versym: 2,
    }];
    let mut bytes = build_synthetic_dso(&DsoSpec {
        le: true,
        is_pie_exec: false,
        soname: Some("libshared.so.1"),
        needed: &[],
        verdefs: &base_verdefs,
        verneeds: &[],
        symbols: &symbols,
        strip_sections: false,
    });

    // Locate .gnu.version_d section offset from section headers and rewrite
    // Verdef[0] (at +0, vd_next=20, vd_aux=40) and Verdef[1] (at +20, vd_next=0, vd_aux=20)
    // so both point to the single shared Verdaux at +40.
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut verdef_off = None;
    for i in 0..e_shnum {
        let sh = e_shoff + i * 64;
        let sh_type = u32::from_le_bytes(bytes[sh + 4..sh + 8].try_into().unwrap());
        if sh_type == 0x6fff_fffd {
            let off = u64::from_le_bytes(bytes[sh + 24..sh + 32].try_into().unwrap()) as usize;
            verdef_off = Some(off);
            break;
        }
    }
    let vd_off = verdef_off.expect("SHT_GNU_VERDEF section must exist");
    let orig_name_off = u32::from_le_bytes(bytes[vd_off + 20..vd_off + 24].try_into().unwrap());
    let orig_hash = u32::from_le_bytes(bytes[vd_off + 8..vd_off + 12].try_into().unwrap());

    // Compact layout:
    //   +0..+20 : Verdef[0] (BASE, ndx=1, cnt=1, vd_aux=40, vd_next=20)
    //  +20..+40 : Verdef[1] (ndx=2, cnt=1, vd_aux=20, vd_next=0)
    //  +40..+48 : shared Verdaux (vda_name=orig_name_off, vda_next=0)
    let mut compact = Vec::with_capacity(48);
    // Verdef[0]
    put_u16(&mut compact, 1, true);
    put_u16(&mut compact, VER_FLG_BASE, true);
    put_u16(&mut compact, 1, true);
    put_u16(&mut compact, 1, true);
    put_u32(&mut compact, orig_hash, true);
    put_u32(&mut compact, 40, true); // vd_aux -> +40
    put_u32(&mut compact, 20, true); // vd_next -> +20
                                     // Verdef[1]
    put_u16(&mut compact, 1, true);
    put_u16(&mut compact, 0, true);
    put_u16(&mut compact, 2, true);
    put_u16(&mut compact, 1, true);
    put_u32(&mut compact, orig_hash, true);
    put_u32(&mut compact, 20, true); // vd_aux -> +20 + 20 = +40 (shared!)
    put_u32(&mut compact, 0, true); // vd_next -> end
                                    // Shared Verdaux at +40
    put_u32(&mut compact, orig_name_off, true);
    put_u32(&mut compact, 0, true);

    bytes[vd_off..vd_off + compact.len()].copy_from_slice(&compact);

    // 1. Section-based parse must accept shared Verdaux cleanly.
    let analysis = analyze_bytes(&bytes).expect("shared Verdaux across Verdefs must parse");
    assert_eq!(analysis.verdefs.len(), 2);
    assert_eq!(analysis.verdefs[0].name, "libshared.so.1");
    assert!(analysis.verdefs[0].is_base);
    assert_eq!(analysis.verdefs[1].name, "libshared.so.1");
    assert!(!analysis.verdefs[1].is_base);
    assert_eq!(analysis.exported_symbols.len(), 1);
    assert_eq!(
        analysis.exported_symbols[0].qualified_name(),
        "shared_api_entry@@libshared.so.1"
    );

    // 2. Stripped PT_DYNAMIC fallback must also accept shared Verdaux cleanly.
    let mut stripped = bytes.clone();
    stripped[40..48].fill(0);
    stripped[58..64].fill(0);
    let stripped_analysis =
        analyze_bytes(&stripped).expect("stripped PT_DYNAMIC shared Verdaux must parse");
    assert_eq!(stripped_analysis.verdefs, analysis.verdefs);
    assert_eq!(
        stripped_analysis.exported_symbols,
        analysis.exported_symbols
    );

    // 3. A malformed Verdaux chain (vd_cnt=2 but vda_next=0) must still fail cleanly.
    let mut malformed = bytes;
    malformed[vd_off + 6..vd_off + 8].copy_from_slice(&2u16.to_le_bytes());
    let err = analyze_bytes(&malformed).unwrap_err();
    assert!(
        err.to_string().contains("Elf64_Verdaux"),
        "expected CorruptVerdef error, got: {err}"
    );
}

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use bincompat::{
    all_matrix_targets, analyze_bytes, check_dependency_trees, check_dependency_trees_with_cache,
    collect_dependency_tree_analyses, collect_dependency_tree_analyses_with_cache, evaluate_matrix,
    load_policy_config, lookup_distro, render_matrix, render_starter_config,
    resolve_dependency_tree, resolve_dependency_tree_with_cache, supported_target_ids,
    AbiTagRequirement, AttributedSymbol, BinaryAnalysis, Endianness, GnuProperties,
    HardeningReport, HtmlTheme, MatrixMetadata, MatrixRenderOptions, NxStatus, OutputFormat,
    PieStatus, Policy, RelroStatus, TargetLibc, TreeOptions, TreeParseCache, Version,
    VersionRequirement, VersionTag, DEFAULT_INIT_TARGET,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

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

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    buf: &mut Vec<u8>,
    le: bool,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    put_u32(buf, sh_name, le);
    put_u32(buf, sh_type, le);
    put_u64(buf, 0, le);
    put_u64(buf, 0, le);
    put_u64(buf, sh_offset, le);
    put_u64(buf, sh_size, le);
    put_u32(buf, sh_link, le);
    put_u32(buf, 0, le);
    put_u64(buf, sh_addralign, le);
    put_u64(buf, sh_entsize, le);
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat-r7p2-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds a synthetic ELF64 DSO with either a standard GNU ld `.gnu.version_d`
/// layout or an LLD/mold tail-deduplicated shared `Elf64_Verdaux` layout.
///
/// Returns `(elf_bytes, verdef_file_offset, verdef_size, dynamic_file_offset)`.
fn seed_verdef_dso(
    le: bool,
    strip_sections: bool,
    shared_verdaux: bool,
) -> (Vec<u8>, usize, usize, usize) {
    let mut dynstr = StrTab::new();
    let s_soname = dynstr.push("libdemo.so.1");
    let s_v1 = dynstr.push("DEMO_1.0");
    let s_v2 = dynstr.push("DEMO_2.0");
    let s_v3 = dynstr.push("DEMO_3.0");
    let s_sym1 = dynstr.push("demo_init");
    let s_sym2 = dynstr.push("demo_run");
    let s_sym3 = dynstr.push("demo_close");

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0, le);
    for (name_off, shndx, vidx) in [(s_sym1, 1u16, 2u16), (s_sym2, 1, 3), (s_sym3, 1, 4)] {
        put_u32(&mut dynsym, name_off, le);
        dynsym.push((1u8 << 4) | 2); // STB_GLOBAL | STT_FUNC
        dynsym.push(0); // STV_DEFAULT
        put_u16(&mut dynsym, shndx, le);
        put_u64(&mut dynsym, 0x1000, le);
        put_u64(&mut dynsym, 16, le);
        put_u16(&mut versym, vidx, le);
    }

    let mut verdef = Vec::new();
    if shared_verdaux {
        // LLD / mold shared tail Verdaux layout:
        // All 4 Elf64_Verdef headers first (4 * 20 = 80 bytes), then shared Verdaux chain:
        //   off 80:  aux_base (libdemo.so.1, vda_next = 0)
        //   off 88:  aux_v3   (DEMO_3.0,     vda_next = 8 -> aux_v2)
        //   off 96:  aux_v2   (DEMO_2.0,     vda_next = 8 -> aux_v1)
        //   off 104: aux_v1   (DEMO_1.0,     vda_next = 0)
        // Entry 1 (off 0,  BASE,     cnt=1, aux=80, next=20)
        // Entry 2 (off 20, DEMO_1.0, cnt=1, aux=84, next=20) -> 20+84 = 104 (aux_v1)
        // Entry 3 (off 40, DEMO_2.0, cnt=2, aux=56, next=20) -> 40+56 = 96  (aux_v2 -> aux_v1)
        // Entry 4 (off 60, DEMO_3.0, cnt=3, aux=28, next=0)  -> 60+28 = 88  (aux_v3 -> aux_v2 -> aux_v1)
        for (flags, ndx, cnt, aux, next) in [
            (1u16, 1u16, 1u16, 80u32, 20u32),
            (0, 2, 1, 84, 20),
            (0, 3, 2, 56, 20),
            (0, 4, 3, 28, 0),
        ] {
            put_u16(&mut verdef, 1, le);
            put_u16(&mut verdef, flags, le);
            put_u16(&mut verdef, ndx, le);
            put_u16(&mut verdef, cnt, le);
            put_u32(&mut verdef, 0, le);
            put_u32(&mut verdef, aux, le);
            put_u32(&mut verdef, next, le);
        }
        // aux_base at 80
        put_u32(&mut verdef, s_soname, le);
        put_u32(&mut verdef, 0, le);
        // aux_v3 at 88 -> next=8 (to 96)
        put_u32(&mut verdef, s_v3, le);
        put_u32(&mut verdef, 8, le);
        // aux_v2 at 96 -> next=8 (to 104)
        put_u32(&mut verdef, s_v2, le);
        put_u32(&mut verdef, 8, le);
        // aux_v1 at 104 -> next=0
        put_u32(&mut verdef, s_v1, le);
        put_u32(&mut verdef, 0, le);
    } else {
        // Standard GNU ld layout: each Verdef immediately followed by its own Verdaux list.
        // Entry 1 (off 0): BASE, cnt=1, size=28
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 1, le);
        put_u32(&mut verdef, 0, le);
        put_u32(&mut verdef, 20, le);
        put_u32(&mut verdef, 28, le);
        put_u32(&mut verdef, s_soname, le);
        put_u32(&mut verdef, 0, le);

        // Entry 2 (off 28): DEMO_1.0, cnt=1, size=28
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 0, le);
        put_u16(&mut verdef, 2, le);
        put_u16(&mut verdef, 1, le);
        put_u32(&mut verdef, 0, le);
        put_u32(&mut verdef, 20, le);
        put_u32(&mut verdef, 28, le);
        put_u32(&mut verdef, s_v1, le);
        put_u32(&mut verdef, 0, le);

        // Entry 3 (off 56): DEMO_2.0 -> DEMO_1.0, cnt=2, size=36
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 0, le);
        put_u16(&mut verdef, 3, le);
        put_u16(&mut verdef, 2, le);
        put_u32(&mut verdef, 0, le);
        put_u32(&mut verdef, 20, le);
        put_u32(&mut verdef, 36, le);
        put_u32(&mut verdef, s_v2, le);
        put_u32(&mut verdef, 8, le);
        put_u32(&mut verdef, s_v1, le);
        put_u32(&mut verdef, 0, le);

        // Entry 4 (off 92): DEMO_3.0 -> DEMO_2.0 -> DEMO_1.0, cnt=3, size=44
        put_u16(&mut verdef, 1, le);
        put_u16(&mut verdef, 0, le);
        put_u16(&mut verdef, 4, le);
        put_u16(&mut verdef, 3, le);
        put_u32(&mut verdef, 0, le);
        put_u32(&mut verdef, 20, le);
        put_u32(&mut verdef, 0, le);
        put_u32(&mut verdef, s_v3, le);
        put_u32(&mut verdef, 8, le);
        put_u32(&mut verdef, s_v2, le);
        put_u32(&mut verdef, 8, le);
        put_u32(&mut verdef, s_v1, le);
        put_u32(&mut verdef, 0, le);
    }

    // Minimal SYSV hash table (nbucket=1, nchain=4) so stripped PT_DYNAMIC knows dynsym count.
    let mut sysv_hash = Vec::new();
    put_u32(&mut sysv_hash, 1, le);
    put_u32(&mut sysv_hash, 4, le);
    put_u32(&mut sysv_hash, 0, le);
    for _ in 0..4 {
        put_u32(&mut sysv_hash, 0, le);
    }

    let phoff = 64usize;
    let ph_size = 2 * 56;
    let mut body = vec![0u8; phoff + ph_size];

    let align8 = |v: &mut Vec<u8>| {
        while v.len() % 8 != 0 {
            v.push(0);
        }
    };

    align8(&mut body);
    let dynstr_off = body.len();
    body.extend_from_slice(&dynstr.bytes);

    align8(&mut body);
    let dynsym_off = body.len();
    body.extend_from_slice(&dynsym);

    align8(&mut body);
    let versym_off = body.len();
    body.extend_from_slice(&versym);

    align8(&mut body);
    let verdef_off = body.len();
    body.extend_from_slice(&verdef);

    align8(&mut body);
    let hash_off = body.len();
    body.extend_from_slice(&sysv_hash);

    let mut dynamic = Vec::new();
    for (tag, val) in [
        (14i64, u64::from(s_soname)), // DT_SONAME
        (5, dynstr_off as u64),       // DT_STRTAB
        (10, dynstr.bytes.len() as u64),
        (6, dynsym_off as u64), // DT_SYMTAB
        (11, 24u64),            // DT_SYMENT
        (4, hash_off as u64),   // DT_HASH
        (0x6fff_fff0, versym_off as u64),
        (0x6fff_fffc, verdef_off as u64),
        (0x6fff_fffd, 4u64), // DT_VERDEFNUM
        (0, 0),
    ] {
        put_i64(&mut dynamic, tag, le);
        put_u64(&mut dynamic, val, le);
    }

    align8(&mut body);
    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic);
    let load_end = body.len();

    let (shoff, shnum) = if strip_sections {
        (0u64, 0u16)
    } else {
        align8(&mut body);
        let sh_table_off = body.len() as u64;
        push_shdr(&mut body, le, 0, 0, 0, 0, 0, 0, 0);
        push_shdr(
            &mut body,
            le,
            0,
            3,
            dynstr_off as u64,
            dynstr.bytes.len() as u64,
            0,
            1,
            0,
        );
        push_shdr(
            &mut body,
            le,
            0,
            11,
            dynsym_off as u64,
            dynsym.len() as u64,
            1,
            8,
            24,
        );
        push_shdr(
            &mut body,
            le,
            0,
            0x6fff_ffff,
            versym_off as u64,
            versym.len() as u64,
            2,
            2,
            2,
        );
        push_shdr(
            &mut body,
            le,
            0,
            0x6fff_fffd,
            verdef_off as u64,
            verdef.len() as u64,
            1,
            8,
            0,
        );
        push_shdr(
            &mut body,
            le,
            0,
            6,
            dynamic_off as u64,
            dynamic.len() as u64,
            1,
            8,
            16,
        );
        (sh_table_off, 6u16)
    };

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le); // ET_DYN
    put_u16(&mut ehdr, 62, le); // EM_X86_64
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0, le);
    put_u64(&mut ehdr, phoff as u64, le);
    put_u64(&mut ehdr, shoff, le);
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 2, le);
    put_u16(&mut ehdr, if strip_sections { 0 } else { 64 }, le);
    put_u16(&mut ehdr, shnum, le);
    put_u16(&mut ehdr, 0, le);
    body[0..64].copy_from_slice(&ehdr);

    let mut phdrs = Vec::new();
    for (ty, flags, off, sz) in [
        (1u32, 5u32, 0u64, load_end as u64),
        (2u32, 6u32, dynamic_off as u64, dynamic.len() as u64),
    ] {
        put_u32(&mut phdrs, ty, le);
        put_u32(&mut phdrs, flags, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, sz, le);
        put_u64(&mut phdrs, sz, le);
        put_u64(&mut phdrs, 0x1000, le);
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    (body, verdef_off, verdef.len(), dynamic_off)
}

#[test]
fn adversarial_verdef_shared_verdaux_and_corrupt_tables_1200_cases() {
    let configs = [
        (true, false, false),
        (true, true, false),
        (false, false, false),
        (false, true, false),
        (true, false, true),
        (true, true, true),
        (false, false, true),
        (false, true, true),
    ];

    let mut seeds = Vec::with_capacity(configs.len());
    for &(le, strip_sections, shared_verdaux) in &configs {
        let (bytes, vd_off, vd_len, dyn_off) = seed_verdef_dso(le, strip_sections, shared_verdaux);
        let parsed = analyze_bytes(&bytes).expect("seed DSO must parse cleanly");
        assert_eq!(parsed.verdefs.len(), 4);
        assert_eq!(parsed.verdefs[0].name, "libdemo.so.1");
        assert_eq!(parsed.verdefs[1].name, "DEMO_1.0");
        assert!(parsed.verdefs[1].parents.is_empty());
        assert_eq!(parsed.verdefs[2].name, "DEMO_2.0");
        assert_eq!(parsed.verdefs[2].parents, vec!["DEMO_1.0"]);
        assert_eq!(parsed.verdefs[3].name, "DEMO_3.0");
        assert_eq!(parsed.verdefs[3].parents, vec!["DEMO_2.0", "DEMO_1.0"]);
        assert_eq!(parsed.exported_symbols.len(), 3);
        seeds.push((bytes, vd_off, vd_len, dyn_off, le));
    }

    // Explicit adversarial corner cases on LLD/mold shared Verdaux seed (index 4: LE, sectioned, shared):
    let (shared_le, vd_off, vd_len, _, _) = &seeds[4];

    // 1. Truncated in the middle of shared Verdaux tail
    let mut trunc_aux = shared_le.clone();
    trunc_aux.truncate(vd_off + vd_len - 4);
    assert!(analyze_bytes(&trunc_aux).is_err());

    // 2. Self-cycle in shared Verdaux (aux_v2 vda_next = 0xffffffff - 7 = -8 pointing back to aux_v3)
    let mut cyclic_shared_aux = shared_le.clone();
    let back8 = (-8i32) as u32;
    cyclic_shared_aux[vd_off + 96 + 4..vd_off + 96 + 8].copy_from_slice(&back8.to_le_bytes());
    assert!(analyze_bytes(&cyclic_shared_aux).is_err());

    // 3. Huge vd_cnt = 65535 on entry 4 while vda_next = 8
    let mut huge_cnt = shared_le.clone();
    huge_cnt[vd_off + 60 + 6..vd_off + 60 + 8].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(analyze_bytes(&huge_cnt).is_err());

    // 4. Huge vd_aux = 0xffff_fffe (wrapping arithmetic check)
    let mut huge_aux = shared_le.clone();
    huge_aux[vd_off + 20 + 12..vd_off + 20 + 16].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    assert!(analyze_bytes(&huge_aux).is_err());

    // 5. Huge vd_next = 0x7fff_ffff beyond section end
    let mut huge_next = shared_le.clone();
    huge_next[vd_off + 16..vd_off + 20].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    assert!(analyze_bytes(&huge_next).is_err());

    // 6. Out-of-bounds vda_name offset
    let mut bad_name = shared_le.clone();
    bad_name[vd_off + 104..vd_off + 108].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    assert!(analyze_bytes(&bad_name).is_err());

    // 7. Two-node cycle in vd_next (entry 2 -> entry 3 -> entry 2)
    let mut vd_cycle = shared_le.clone();
    let back20 = (-20i32) as u32;
    vd_cycle[vd_off + 40 + 16..vd_off + 40 + 20].copy_from_slice(&back20.to_le_bytes());
    assert!(analyze_bytes(&vd_cycle).is_err());

    // 8. Stripped PT_DYNAMIC seed with huge DT_VERDEFNUM = 0xffff_ffff must fail fast, never hang
    let (stripped_shared, _, _, dyn_off, _) = &seeds[5];
    let mut huge_verdefnum = stripped_shared.clone();
    // DT_VERDEFNUM is the 9th dynamic entry (index 8), value at offset 8*16 + 8
    let val_pos = dyn_off + 8 * 16 + 8;
    huge_verdefnum[val_pos..val_pos + 8].copy_from_slice(&0xffff_ffffu64.to_le_bytes());
    assert!(analyze_bytes(&huge_verdefnum).is_err());

    // 1,200 deterministic adversarial mutations across all 8 seeds (standard & shared Verdaux,
    // LE & BE, sectioned & stripped): zero panics, zero hangs.
    let mut rng = XorShift64::new(0x5a7e_f00d_beef_7002);
    let boundary_u32s = [
        0u32,
        1,
        2,
        4,
        8,
        16,
        20,
        28,
        80,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_fff8,
        0xffff_ffec,
        0xffff_ffff,
    ];
    let boundary_u16s = [0u16, 1, 2, 3, 4, 0x7fff, 0x8000, 0xffff];

    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for iter in 0..1_200usize {
        let (seed, vd_off, vd_len, dyn_off, le) = &seeds[iter % seeds.len()];
        let mut buf = seed.clone();

        match iter % 6 {
            0 => {
                // Targeted u32 boundary injection inside .gnu.version_d (vd_aux, vd_next, vda_name, vda_next)
                if *vd_len >= 4 {
                    for _ in 0..(1 + rng.next_usize(3)) {
                        let rel = rng.next_usize(vd_len - 3);
                        let pos = vd_off + rel;
                        let val = boundary_u32s[rng.next_usize(boundary_u32s.len())];
                        let enc = if *le {
                            val.to_le_bytes()
                        } else {
                            val.to_be_bytes()
                        };
                        buf[pos..pos + 4].copy_from_slice(&enc);
                    }
                }
            }
            1 => {
                // Targeted u16 header corruption (vd_version, vd_flags, vd_ndx, vd_cnt)
                if *vd_len >= 8 {
                    for _ in 0..(1 + rng.next_usize(4)) {
                        let rel = rng.next_usize(vd_len - 1);
                        let pos = vd_off + rel;
                        let val = boundary_u16s[rng.next_usize(boundary_u16s.len())];
                        let enc = if *le {
                            val.to_le_bytes()
                        } else {
                            val.to_be_bytes()
                        };
                        buf[pos..pos + 2].copy_from_slice(&enc);
                    }
                }
            }
            2 => {
                // Truncation specifically through the verdef / dynamic region
                let cut_base = (*vd_off).min(buf.len());
                let cut = cut_base + rng.next_usize(buf.len().saturating_sub(cut_base).max(1));
                buf.truncate(cut.min(buf.len()));
            }
            3 => {
                // Mutate DT_VERDEF / DT_VERDEFNUM / DT_STRTAB dynamic tags
                let span = buf.len().saturating_sub(*dyn_off).min(160);
                if span >= 8 {
                    let pos = dyn_off + rng.next_usize(span - 7);
                    let val = u64::from(boundary_u32s[rng.next_usize(boundary_u32s.len())]);
                    let enc = if *le {
                        val.to_le_bytes()
                    } else {
                        val.to_be_bytes()
                    };
                    buf[pos..pos + 8].copy_from_slice(&enc);
                }
            }
            4 => {
                // Random byte splice inside .gnu.version_d
                for _ in 0..(1 + rng.next_usize(12)) {
                    let pos = vd_off + rng.next_usize((*vd_len).max(1));
                    if pos < buf.len() {
                        buf[pos] = rng.next_u8();
                    }
                }
            }
            _ => {
                // Full-file random bit flips
                for _ in 0..(1 + rng.next_usize(10)) {
                    let pos = rng.next_usize(buf.len());
                    buf[pos] ^= 1u8 << rng.next_usize(8);
                }
            }
        }

        match analyze_bytes(&buf) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }

    assert_eq!(ok_count + err_count, 1_200);
    assert!(
        err_count > 600,
        "expected majority of adversarial verdef mutations to error"
    );
}

/// Strict zero-dependency RFC 4180 CSV parser returning `Vec<Vec<String>>`.
/// Rejects unescaped quotes inside fields, trailing garbage after closing quotes,
/// and unterminated quoted fields.
fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let bytes = input.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let mut row: Vec<String> = Vec::new();
        loop {
            let mut field = String::new();
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                            field.push('"');
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        field.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated quoted CSV field".to_string());
                }
                if i < bytes.len() && bytes[i] != b',' && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    return Err(format!(
                        "unexpected byte 0x{:02x} after closing CSV quote",
                        bytes[i]
                    ));
                }
            } else {
                while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'\n' && bytes[i] != b'\r'
                {
                    if bytes[i] == b'"' {
                        return Err("unescaped quote inside unquoted CSV field".to_string());
                    }
                    let ch = input[i..].chars().next().unwrap();
                    field.push(ch);
                    i += ch.len_utf8();
                }
            }
            row.push(field);

            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
                continue;
            }
            if i < bytes.len() && bytes[i] == b'\r' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            break;
        }
        rows.push(row);
    }

    Ok(rows)
}

/// Strict zero-dependency RFC 8259 JSON syntax validator.
struct StrictJsonValidator<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonValidator<'a> {
    fn validate(input: &'a str) -> Result<(), String> {
        let mut p = Self {
            src: input.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.src.len() {
            return Err(format!("trailing bytes at offset {}", p.pos));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > 64 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        if self.pos >= self.src.len() {
            return Err("unexpected EOF in JSON".to_string());
        }
        match self.src[self.pos] {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string(),
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1;
        self.skip_ws();
        if self.pos < self.src.len() && self.src[self.pos] == b'}' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
                return Err(format!("expected object key string at {}", self.pos));
            }
            self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("unterminated JSON object".to_string());
            }
            match self.src[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(());
                }
                other => return Err(format!("expected ',' or '}}' got 0x{other:02x}")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1;
        self.skip_ws();
        if self.pos < self.src.len() && self.src[self.pos] == b']' {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.src[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(());
                }
                other => return Err(format!("expected ',' or ']' got 0x{other:02x}")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<(), String> {
        self.pos += 1;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(());
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} in JSON string at {}",
                    self.pos
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err("unterminated escape in JSON string".to_string());
                }
                match self.src[self.pos] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                    b'u' => {
                        self.pos += 1;
                        if self.pos + 4 > self.src.len() {
                            return Err("truncated \\u escape".to_string());
                        }
                        for &hex in &self.src[self.pos..self.pos + 4] {
                            if !hex.is_ascii_hexdigit() {
                                return Err("invalid hex digit in \\u escape".to_string());
                            }
                        }
                        self.pos += 4;
                    }
                    other => return Err(format!("invalid JSON escape \\0x{other:02x}")),
                }
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<(), String> {
        if self.src[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.src.len() {
            return Err("truncated JSON number".to_string());
        }
        if self.src[self.pos] == b'0' {
            self.pos += 1;
        } else if self.src[self.pos].is_ascii_digit() {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        } else {
            return Err(format!("invalid JSON number at {}", self.pos));
        }
        if self.pos < self.src.len() && self.src[self.pos] == b'.' {
            self.pos += 1;
            let start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == start {
                return Err("missing fractional digits in JSON number".to_string());
            }
        }
        if self.pos < self.src.len() && matches!(self.src[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.src.len() && matches!(self.src[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == start {
                return Err("missing exponent digits in JSON number".to_string());
            }
        }
        Ok(())
    }
}

fn build_hostile_fragment(rng: &mut XorShift64) -> String {
    let tokens = [
        ",",
        "\"",
        "\"\"",
        "\n",
        "\r",
        "\r\n",
        "\t",
        "\\",
        "<script>alert(1)</script>",
        "</script><img src=x onerror=alert(2)>",
        "<svg/onload=alert(3)>",
        "&amp;'\"<>",
        "|cell|break|",
        "`code``span`",
        "\x01\x08\x0c\x1f",
        "lib_日本語.so.1",
        "path/with spaces, \"quotes\" & <tags>",
        "=HYPERLINK(\"http://evil\",\"click\")",
    ];
    let mut s = String::new();
    let parts = 2 + rng.next_usize(4);
    for _ in 0..parts {
        s.push_str(tokens[rng.next_usize(tokens.len())]);
    }
    s
}

#[test]
fn adversarial_matrix_hostile_paths_and_symbols_800_cases() {
    let targets = all_matrix_targets();
    let expected_cols = 3 + targets.len();
    let mut rng = XorShift64::new(0x0a17_c5e1_f00d_0800);

    let glibc_versions = ["2.17", "2.28", "2.34", "2.36", "2.39", "2.43"];
    let formats = [
        OutputFormat::Csv,
        OutputFormat::Json,
        OutputFormat::Html,
        OutputFormat::Markdown,
        OutputFormat::Text,
    ];

    for case_idx in 0..800usize {
        let hostile_path = format!("/opt/case_{case_idx}/{}", build_hostile_fragment(&mut rng));
        let hostile_soname = format!("lib{}_{}.so.1", case_idx, build_hostile_fragment(&mut rng));
        let hostile_sym = format!("sym_{}_{}", case_idx, build_hostile_fragment(&mut rng));

        let is_static = case_idx % 9 == 0;
        let is_musl = case_idx % 9 == 1;
        let has_relr = !is_static && !is_musl && rng.next_bool();

        let mut max_versions = BTreeMap::new();
        let mut requirements = Vec::new();
        let mut abi_tags = Vec::new();
        let mut needed = Vec::new();
        let mut interpreter = None;

        if is_musl {
            interpreter = Some("/lib/ld-musl-x86_64.so.1".to_string());
            needed.push("libc.musl-x86_64.so.1".to_string());
        } else if !is_static {
            let ver_str = glibc_versions[rng.next_usize(glibc_versions.len())];
            let ver = Version::parse(ver_str).unwrap();
            let tag = format!("GLIBC_{ver_str}");
            let parsed = VersionTag::parse(&tag);
            max_versions.insert("GLIBC".to_string(), ver);
            requirements.push(VersionRequirement {
                library: "libc.so.6".to_string(),
                raw_tag: tag,
                parsed,
                version_index: 2,
                symbols: vec![AttributedSymbol {
                    name: hostile_sym,
                    is_weak: rng.next_bool(),
                    is_hidden: false,
                }],
            });
            needed.push("libc.so.6".to_string());
            needed.push(hostile_soname.clone());
            interpreter = Some("/lib64/ld-linux-x86-64.so.2".to_string());
            if has_relr {
                abi_tags.push(AbiTagRequirement {
                    library: "libc.so.6".to_string(),
                    tag: "GLIBC_ABI_DT_RELR".to_string(),
                    symbol_count: 1,
                });
            }
        }

        let analysis = BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86_64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: !is_static,
            soname: Some(hostile_soname),
            interpreter,
            needed,
            rpath: if rng.next_bool() {
                Some(format!("/opt/{}", build_hostile_fragment(&mut rng)))
            } else {
                None
            },
            runpath: None,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: has_relr,
            has_textrel: rng.next_bool(),
            max_versions,
            requirements,
            abi_tags,
            fortified_symbols: Vec::new(),
            dynsym_count: 4,
            verdefs: Vec::new(),
            exported_symbols: Vec::new(),
            gnu_properties: GnuProperties::default(),
            hardening: HardeningReport {
                pie: if rng.next_bool() {
                    PieStatus::Pie
                } else {
                    PieStatus::NoPie
                },
                relro: if rng.next_bool() {
                    RelroStatus::Full
                } else {
                    RelroStatus::Partial
                },
                nx: if rng.next_bool() {
                    NxStatus::Enabled
                } else {
                    NxStatus::Disabled
                },
                stack_canary: rng.next_bool(),
            },
        };

        let mut base_policy = Policy::default();
        if case_idx % 4 == 0 {
            base_policy.require_pie = true;
            base_policy.require_nx = true;
            base_policy.min_relro = Some(RelroStatus::Full);
        }
        if case_idx % 5 == 0 {
            base_policy.forbid_rpath = true;
        }

        let inputs = vec![(hostile_path.clone(), analysis)];
        let report = evaluate_matrix(&inputs, &base_policy, &targets, MatrixMetadata::default());

        for &fmt in &formats {
            let rendered = render_matrix(
                fmt,
                &report,
                MatrixRenderOptions {
                    theme: if case_idx % 2 == 0 {
                        HtmlTheme::Auto
                    } else {
                        HtmlTheme::Dark
                    },
                },
            )
            .unwrap_or_else(|e| panic!("case {case_idx} format {fmt:?} failed: {e}"));

            match fmt {
                OutputFormat::Csv => {
                    let rows = parse_rfc4180_csv(&rendered).unwrap_or_else(|e| {
                        panic!("case {case_idx} invalid RFC 4180 CSV: {e}\n{rendered}")
                    });
                    assert_eq!(
                        rows.len(),
                        2,
                        "case {case_idx} expected header + 1 data row"
                    );
                    assert_eq!(rows[0].len(), expected_cols);
                    assert_eq!(rows[0][0], "path");
                    assert_eq!(rows[0][1], "arch");
                    assert_eq!(rows[0][2], "oldest_glibc_target");
                    assert_eq!(rows[1].len(), expected_cols);
                    assert_eq!(
                        rows[1][0], hostile_path,
                        "case {case_idx} CSV path did not round-trip identically"
                    );
                    assert_eq!(rows[1][1], "x86_64");
                }
                OutputFormat::Json => {
                    StrictJsonValidator::validate(&rendered).unwrap_or_else(|e| {
                        panic!("case {case_idx} invalid RFC 8259 JSON: {e}\n{rendered}")
                    });
                }
                OutputFormat::Html => {
                    assert!(rendered.starts_with("<!DOCTYPE html>"));
                    assert!(rendered.trim_end().ends_with("</html>"));
                    let lower = rendered.to_ascii_lowercase();
                    assert!(
                        !lower.contains("<script"),
                        "case {case_idx} raw <script tag leaked into HTML"
                    );
                    assert!(
                        !lower.contains("<img"),
                        "case {case_idx} raw <img tag leaked into HTML"
                    );
                    assert!(
                        !lower.contains("<svg"),
                        "case {case_idx} raw <svg tag leaked into HTML"
                    );
                }
                OutputFormat::Markdown | OutputFormat::Text => {
                    assert!(!rendered.is_empty());
                }
                _ => unreachable!(),
            }
        }
    }
}

#[test]
fn init_starter_config_round_trips_all_15_targets_and_aliases() {
    let dir = make_temp_dir("init-all-targets");

    let canonical_ids = supported_target_ids();
    assert_eq!(
        canonical_ids.len(),
        15,
        "expected all 15 built-in targets (14 glibc + alpine)"
    );

    let aliases: [(&str, &str); 22] = [
        ("centos7", "centos-7"),
        ("rhel7", "centos-7"),
        ("manylinux2014", "centos-7"),
        ("al2", "amazon-linux-2"),
        ("amzn2", "amazon-linux-2"),
        ("rocky-8", "rhel-8"),
        ("alma-8", "rhel-8"),
        ("manylinux-2-28", "rhel-8"),
        ("focal", "ubuntu-20.04"),
        ("bullseye", "debian-11"),
        ("rocky9", "rhel-9"),
        ("manylinux-2-34", "rhel-9"),
        ("al2023", "amazon-linux-2023"),
        ("jammy", "ubuntu-22.04"),
        ("bookworm", "debian-12"),
        ("noble", "ubuntu-24.04"),
        ("rocky-10", "rhel-10"),
        ("trixie", "debian-13"),
        ("f42", "fedora-42"),
        ("resolute", "ubuntu-26.04"),
        ("musl", "alpine"),
        ("alpine-linux", "alpine"),
    ];

    let mut cases: Vec<(Option<&str>, &str)> = Vec::new();
    cases.push((None, DEFAULT_INIT_TARGET));
    for id in &canonical_ids {
        cases.push((Some(*id), *id));
    }
    for (alias, canonical) in aliases {
        cases.push((Some(alias), canonical));
    }

    for (idx, (input_target, expected_canonical)) in cases.iter().enumerate() {
        let toml_text = render_starter_config(*input_target)
            .unwrap_or_else(|e| panic!("render_starter_config({input_target:?}) failed: {e}"));
        assert!(
            toml_text.contains(&format!("target = \"{expected_canonical}\"")),
            "starter config for {input_target:?} missing canonical target '{expected_canonical}'"
        );

        let cfg_path = dir.join(format!("starter_{idx}.toml"));
        fs::write(&cfg_path, toml_text.as_bytes()).unwrap();

        let loaded = load_policy_config(&cfg_path)
            .unwrap_or_else(|e| panic!("load_policy_config failed for {input_target:?}: {e}"));
        assert_eq!(loaded.target.as_deref(), Some(*expected_canonical));
        assert_eq!(loaded.require_hardening, Some(true));
        assert_eq!(loaded.forbid_rpath, Some(true));
        assert_eq!(loaded.forbid_textrel, Some(true));
        assert_eq!(loaded.ignore_weak_symbols, Some(false));
        assert_eq!(loaded.exclude, vec!["*.debug", "**/tests/**"]);

        let mut policy = Policy::default();
        loaded
            .apply_to_policy(&mut policy, true)
            .unwrap_or_else(|e| panic!("apply_to_policy failed for {input_target:?}: {e}"));

        assert!(policy.require_pie);
        assert!(policy.require_nx);
        assert_eq!(policy.min_relro, Some(RelroStatus::Full));
        assert!(policy.require_canary);
        assert!(policy.forbid_rpath);
        assert!(policy.forbid_textrel);

        if *expected_canonical == "alpine" {
            assert_eq!(policy.target_libc, Some(TargetLibc::Musl));
            assert!(policy.max_versions.is_empty());
        } else {
            let baseline = lookup_distro(expected_canonical).unwrap();
            assert_eq!(
                policy.max_versions.get("GLIBC"),
                Version::parse(baseline.glibc).as_ref()
            );
            assert_eq!(
                policy.max_versions.get("GLIBCXX"),
                Version::parse(baseline.glibcxx).as_ref()
            );
            if baseline.supports_dt_relr {
                assert!(!policy.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR"));
            } else {
                assert!(policy.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR"));
            }
        }
    }

    assert!(render_starter_config(Some("unknown-distro-99")).is_err());
    let _ = fs::remove_dir_all(&dir);
}

fn build_synthetic_tree_elf(
    soname: Option<&str>,
    needed: &[&str],
    runpath: Option<&str>,
    glibc_tag: Option<&str>,
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();
    let soname_off = soname.map(|s| dynstr.push(s));
    let runpath_off = runpath.map(|s| dynstr.push(s));
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = glibc_tag.map(|t| dynstr.push(t));
    let s_sym = dynstr.push("demo_import");

    let mut dynamic = Vec::new();
    for off in needed_offs {
        put_i64(&mut dynamic, 1, true); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(off), true);
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic, 14, true); // DT_SONAME
        put_u64(&mut dynamic, u64::from(off), true);
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic, 29, true); // DT_RUNPATH
        put_u64(&mut dynamic, u64::from(off), true);
    }
    put_i64(&mut dynamic, 0, true);
    put_u64(&mut dynamic, 0, true);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    let mut verneed = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0, true);

    if let Some(tag_off) = s_tag {
        put_u32(&mut dynsym, s_sym, true);
        dynsym.push((1u8 << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0, true);
        put_u64(&mut dynsym, 0, true);
        put_u64(&mut dynsym, 0, true);
        put_u16(&mut versym, 2, true);

        put_u16(&mut verneed, 1, true);
        put_u16(&mut verneed, 1, true);
        put_u32(&mut verneed, s_libc, true);
        put_u32(&mut verneed, 16, true);
        put_u32(&mut verneed, 0, true);
        put_u32(&mut verneed, 0, true);
        put_u16(&mut verneed, 0, true);
        put_u16(&mut verneed, 2, true);
        put_u32(&mut verneed, tag_off, true);
        put_u32(&mut verneed, 0, true);
    }

    let mut body = vec![0u8; 64];
    let align8 = |v: &mut Vec<u8>| {
        while v.len() % 8 != 0 {
            v.push(0);
        }
    };

    align8(&mut body);
    let dynstr_off = body.len();
    body.extend_from_slice(&dynstr.bytes);

    align8(&mut body);
    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic);

    align8(&mut body);
    let dynsym_off = body.len();
    body.extend_from_slice(&dynsym);

    align8(&mut body);
    let versym_off = body.len();
    body.extend_from_slice(&versym);

    align8(&mut body);
    let verneed_off = body.len();
    body.extend_from_slice(&verneed);

    align8(&mut body);
    let shoff = body.len() as u64;
    push_shdr(&mut body, true, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut body,
        true,
        0,
        3,
        dynstr_off as u64,
        dynstr.bytes.len() as u64,
        0,
        1,
        0,
    );
    push_shdr(
        &mut body,
        true,
        0,
        6,
        dynamic_off as u64,
        dynamic.len() as u64,
        1,
        8,
        16,
    );
    push_shdr(
        &mut body,
        true,
        0,
        11,
        dynsym_off as u64,
        dynsym.len() as u64,
        1,
        8,
        24,
    );
    push_shdr(
        &mut body,
        true,
        0,
        0x6fff_ffff,
        versym_off as u64,
        versym.len() as u64,
        3,
        2,
        2,
    );
    let mut shnum = 5u16;
    if !verneed.is_empty() {
        push_shdr(
            &mut body,
            true,
            0,
            0x6fff_fffe,
            verneed_off as u64,
            verneed.len() as u64,
            1,
            8,
            0,
        );
        shnum += 1;
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, true); // ET_DYN
    put_u16(&mut ehdr, 62, true); // EM_X86_64
    put_u32(&mut ehdr, 1, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, shoff, true);
    put_u32(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 56, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, shnum, true);
    put_u16(&mut ehdr, 0, true);
    body[0..64].copy_from_slice(&ehdr);
    body
}

#[test]
fn tree_parse_cache_deduplicates_shared_dsos_and_matches_uncached() {
    let dir = make_temp_dir("tree-parse-cache");
    let bin_dir = dir.join("bin");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    // Diamond shared DSO topology:
    //   app1 -> libcommon.so.1, libutil.so.1
    //   app2 -> libcommon.so.1, libutil.so.1, libbase.so.1
    //   app3 -> libcommon.so.1
    //   libcommon.so.1 -> libbase.so.1
    //   libutil.so.1   -> libbase.so.1
    fs::write(
        lib_dir.join("libbase.so.1"),
        build_synthetic_tree_elf(Some("libbase.so.1"), &[], None, Some("GLIBC_2.17")),
    )
    .unwrap();
    fs::write(
        lib_dir.join("libcommon.so.1"),
        build_synthetic_tree_elf(
            Some("libcommon.so.1"),
            &["libbase.so.1"],
            Some("$ORIGIN"),
            Some("GLIBC_2.28"),
        ),
    )
    .unwrap();
    fs::write(
        lib_dir.join("libutil.so.1"),
        build_synthetic_tree_elf(
            Some("libutil.so.1"),
            &["libbase.so.1"],
            Some("$ORIGIN"),
            Some("GLIBC_2.34"),
        ),
    )
    .unwrap();

    let app1 = bin_dir.join("app1.bin");
    let app2 = bin_dir.join("app2.bin");
    let app3 = bin_dir.join("app3.bin");
    fs::write(
        &app1,
        build_synthetic_tree_elf(
            None,
            &["libcommon.so.1", "libutil.so.1"],
            Some("$ORIGIN/../lib"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();
    fs::write(
        &app2,
        build_synthetic_tree_elf(
            None,
            &["libcommon.so.1", "libutil.so.1", "libbase.so.1"],
            Some("$ORIGIN/../lib"),
            Some("GLIBC_2.28"),
        ),
    )
    .unwrap();
    fs::write(
        &app3,
        build_synthetic_tree_elf(
            None,
            &["libcommon.so.1"],
            Some("$ORIGIN/../lib"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();

    let roots = vec![app1.clone(), app2.clone(), app3.clone()];
    let opts = TreeOptions {
        no_default_paths: true,
        ..TreeOptions::default()
    };

    // 1. collect_dependency_tree_analyses_with_cache: 6 unique ELF64s parsed at most ONCE.
    let mut collect_cache = TreeParseCache::new();
    let collected =
        collect_dependency_tree_analyses_with_cache(&roots, &opts, &mut collect_cache).unwrap();
    assert_eq!(collected.entries.len(), 6);
    assert!(collected.missing_libraries.is_empty());
    assert_eq!(collected.cycle_count, 0);
    assert_eq!(
        collect_cache.cache_misses(),
        6,
        "each unique ELF64 (3 roots + 3 shared libs) must be parsed exactly once"
    );
    assert!(
        collect_cache.cache_hits() >= 5,
        "expected >= 5 shared DSO cache hits across app2 and app3, got {}",
        collect_cache.cache_hits()
    );
    assert_eq!(collect_cache.cached_analyses(), 6);

    // Must match convenience wrapper identically.
    let collected_default = collect_dependency_tree_analyses(&roots, &opts).unwrap();
    assert_eq!(collected, collected_default);

    // 2. check_dependency_trees_with_cache: exact hits, misses, and policy evaluation parity.
    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap(); // GLIBC <= 2.28 -> libutil.so.1 (2.34) fails
    let mut check_cache = TreeParseCache::new();
    let report =
        check_dependency_trees_with_cache(&roots, &policy, &opts, true, false, &mut check_cache)
            .unwrap();
    assert!(!report.passed);
    assert_eq!(report.entries.len(), 6);
    assert_eq!(check_cache.cache_misses(), 6);
    assert!(check_cache.cache_hits() >= 5);

    let report_default = check_dependency_trees(&roots, &policy, &opts, true, false).unwrap();
    assert_eq!(report.passed, report_default.passed);
    assert_eq!(report.entries.len(), report_default.entries.len());
    let failed_paths: BTreeSet<String> = report
        .entries
        .iter()
        .filter(|e| !e.evaluation.passed)
        .map(|e| e.path.clone())
        .collect();
    assert_eq!(failed_paths.len(), 1);
    assert!(failed_paths
        .iter()
        .next()
        .unwrap()
        .ends_with("libutil.so.1"));

    // 3. resolve_dependency_tree_with_cache across all 3 roots matches uncached per-root trees.
    let mut tree_cache = TreeParseCache::new();
    for root in &roots {
        let cached_tree = resolve_dependency_tree_with_cache(root, &opts, &mut tree_cache).unwrap();
        let fresh_tree = resolve_dependency_tree(root, &opts).unwrap();
        assert_eq!(cached_tree, fresh_tree);
    }
    assert_eq!(tree_cache.cache_misses(), 6);
    assert!(tree_cache.cache_hits() >= 5);
    assert_eq!(tree_cache.cached_analyses(), 6);

    tree_cache.clear();
    assert_eq!(tree_cache.cache_hits(), 0);
    assert_eq!(tree_cache.cache_misses(), 0);
    assert_eq!(tree_cache.cached_analyses(), 0);

    // 4. Mutual cycle shared across 2 roots must preserve exact cycle_count and unique entries.
    fs::write(
        lib_dir.join("libcyc_a.so.1"),
        build_synthetic_tree_elf(
            Some("libcyc_a.so.1"),
            &["libcyc_b.so.1"],
            Some("$ORIGIN"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();
    fs::write(
        lib_dir.join("libcyc_b.so.1"),
        build_synthetic_tree_elf(
            Some("libcyc_b.so.1"),
            &["libcyc_a.so.1"],
            Some("$ORIGIN"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();
    let cyc1 = bin_dir.join("cyc1.bin");
    let cyc2 = bin_dir.join("cyc2.bin");
    fs::write(
        &cyc1,
        build_synthetic_tree_elf(
            None,
            &["libcyc_a.so.1"],
            Some("$ORIGIN/../lib"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();
    fs::write(
        &cyc2,
        build_synthetic_tree_elf(
            None,
            &["libcyc_a.so.1"],
            Some("$ORIGIN/../lib"),
            Some("GLIBC_2.17"),
        ),
    )
    .unwrap();

    let mut cyc_cache = TreeParseCache::new();
    let cyc_collected =
        collect_dependency_tree_analyses_with_cache(&[cyc1, cyc2], &opts, &mut cyc_cache).unwrap();
    assert_eq!(cyc_collected.entries.len(), 4);
    assert_eq!(cyc_collected.cycle_count, 2);
    assert_eq!(cyc_cache.cache_misses(), 4);
    assert!(cyc_cache.cache_hits() >= 2);

    let _ = fs::remove_dir_all(&dir);
}

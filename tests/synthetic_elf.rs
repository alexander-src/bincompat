use std::fs;
use std::process::Command;

use bincompat::{
    analyze_bytes, analyze_file, BincompatError, Endianness, NxStatus, PieStatus, Policy,
    RelroStatus, Version, VersionTag, Violation,
};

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

fn push_shdr(
    buf: &mut Vec<u8>,
    le: bool,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
) {
    put_u32(buf, 0, le); // sh_name
    put_u32(buf, sh_type, le);
    put_u64(buf, 0, le); // sh_flags
    put_u64(buf, 0, le); // sh_addr
    put_u64(buf, sh_offset, le);
    put_u64(buf, sh_size, le);
    put_u32(buf, sh_link, le);
    put_u32(buf, 0, le); // sh_info
    put_u64(buf, 8, le); // sh_addralign
    put_u64(buf, sh_entsize, le);
}

/// Builds a valid minimal ELF64 binary with PT_INTERP, .dynstr, .dynamic,
/// .dynsym, .gnu.version, and .gnu.version_r in either endianness.
fn build_synthetic_dynamic_elf(le: bool) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_libstdcxx = dynstr.push("libstdc++.so.6");
    let s_soname = dynstr.push("libdemo.so.1");
    let s_runpath = dynstr.push("$ORIGIN/../lib");
    let s_glibc_238 = dynstr.push("GLIBC_2.38");
    let s_glibc_225 = dynstr.push("GLIBC_2.2.5");
    let s_glibc_relr = dynstr.push("GLIBC_ABI_DT_RELR");
    let s_glibcxx_3430 = dynstr.push("GLIBCXX_3.4.30");
    let s_sym_strtol = dynstr.push("__isoc23_strtol");
    let s_sym_puts = dynstr.push("puts");
    let s_sym_weak = dynstr.push("__cxa_finalize");
    let s_sym_assert = dynstr.push("_ZSt21__glibcxx_assert_failPKciS0_S0_");
    let s_sym_defined = dynstr.push("local_export");

    // .dynamic (SHT_DYNAMIC = 6)
    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, le); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc), le);
    put_i64(&mut dynamic, 1, le); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libstdcxx), le);
    put_i64(&mut dynamic, 14, le); // DT_SONAME
    put_u64(&mut dynamic, u64::from(s_soname), le);
    put_i64(&mut dynamic, 29, le); // DT_RUNPATH
    put_u64(&mut dynamic, u64::from(s_runpath), le);
    put_i64(&mut dynamic, 0, le); // DT_NULL
    put_u64(&mut dynamic, 0, le);

    // .dynsym (SHT_DYNSYM = 11): 6 symbols (index 0 = null)
    let mut dynsym = Vec::new();
    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name, le);
        buf.push(info);
        buf.push(0); // st_other
        put_u16(buf, shndx, le);
        put_u64(buf, 0, le); // st_value
        put_u64(buf, 0, le); // st_size
    };
    push_sym(&mut dynsym, 0, 0, 0); // 0: null
    push_sym(&mut dynsym, s_sym_strtol, (1 << 4) | 2, 0); // 1: GLOBAL FUNC UND -> GLIBC_2.38 (idx 2, hidden bit set)
    push_sym(&mut dynsym, s_sym_puts, (1 << 4) | 2, 0); // 2: GLOBAL FUNC UND -> GLIBC_2.2.5 (idx 3)
    push_sym(&mut dynsym, s_sym_weak, (2 << 4) | 2, 0); // 3: WEAK FUNC UND -> GLIBC_2.2.5 (idx 3)
    push_sym(&mut dynsym, s_sym_assert, (1 << 4) | 2, 0); // 4: GLOBAL FUNC UND -> GLIBCXX_3.4.30 (idx 5)
    push_sym(&mut dynsym, s_sym_defined, (1 << 4) | 2, 1); // 5: defined symbol (must be ignored)

    // .gnu.version (SHT_GNU_VERSYM = 0x6fffffff)
    let mut versym = Vec::new();
    put_u16(&mut versym, 0, le); // null
    put_u16(&mut versym, 2 | 0x8000, le); // GLIBC_2.38 with hidden bit 0x8000
    put_u16(&mut versym, 3, le); // GLIBC_2.2.5
    put_u16(&mut versym, 3, le); // GLIBC_2.2.5 (weak)
    put_u16(&mut versym, 5, le); // GLIBCXX_3.4.30
    put_u16(&mut versym, 1, le); // *global* defined

    // .gnu.version_r (SHT_GNU_VERNEED = 0x6ffffffe)
    // Entry 0 (offset 0): libc.so.6 with 3 vernaux (offsets 16, 32, 48), vn_next = 64
    // Entry 1 (offset 64): libstdc++.so.6 with 1 vernaux (offset 80), vn_next = 0
    let mut verneed = Vec::new();
    // Verneed 0 (libc.so.6)
    put_u16(&mut verneed, 1, le); // vn_version
    put_u16(&mut verneed, 3, le); // vn_cnt
    put_u32(&mut verneed, s_libc, le); // vn_file
    put_u32(&mut verneed, 16, le); // vn_aux
    put_u32(&mut verneed, 64, le); // vn_next -> offset 64
                                   // Vernaux 0: GLIBC_2.38 (idx 2)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_glibc_238, le);
    put_u32(&mut verneed, 16, le);
    // Vernaux 1: GLIBC_2.2.5 (idx 3)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 3, le);
    put_u32(&mut verneed, s_glibc_225, le);
    put_u32(&mut verneed, 16, le);
    // Vernaux 2: GLIBC_ABI_DT_RELR (idx 4, zero referencing symbols)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 4, le);
    put_u32(&mut verneed, s_glibc_relr, le);
    put_u32(&mut verneed, 0, le);
    // Verneed 1 (libstdc++.so.6)
    put_u16(&mut verneed, 1, le);
    put_u16(&mut verneed, 1, le);
    put_u32(&mut verneed, s_libstdcxx, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 0, le);
    // Vernaux 0: GLIBCXX_3.4.30 (idx 5)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 5, le);
    put_u32(&mut verneed, s_glibcxx_3430, le);
    put_u32(&mut verneed, 0, le);

    let interp_bytes = b"/lib64/ld-linux-x86-64.so.2\0";

    // Layout:
    //   0..64:   Elf64_Ehdr
    //   64..120: 1 x Elf64_Phdr (PT_INTERP)
    //   120..:   interp, dynstr, dynamic, dynsym, versym, verneed
    //   end:     6 x Elf64_Shdr (null, .dynstr, .dynamic, .dynsym, .gnu.version, .gnu.version_r)
    let mut elf = vec![0u8; 64 + 56];
    let interp_off = elf.len() as u64;
    elf.extend_from_slice(interp_bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }

    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }

    let dynamic_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);

    let dynsym_off = elf.len() as u64;
    elf.extend_from_slice(&dynsym);

    let versym_off = elf.len() as u64;
    elf.extend_from_slice(&versym);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }

    let verneed_off = elf.len() as u64;
    elf.extend_from_slice(&verneed);

    let shoff = elf.len() as u64;
    // Section 0: NULL
    push_shdr(&mut elf, le, 0, 0, 0, 0, 0);
    // Section 1: .dynstr (SHT_STRTAB = 3)
    push_shdr(&mut elf, le, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
    // Section 2: .dynamic (SHT_DYNAMIC = 6, sh_link = 1)
    push_shdr(&mut elf, le, 6, dynamic_off, dynamic.len() as u64, 1, 16);
    // Section 3: .dynsym (SHT_DYNSYM = 11, sh_link = 1)
    push_shdr(&mut elf, le, 11, dynsym_off, dynsym.len() as u64, 1, 24);
    // Section 4: .gnu.version (SHT_GNU_VERSYM = 0x6fffffff, sh_link = 3)
    push_shdr(
        &mut elf,
        le,
        0x6fff_ffff,
        versym_off,
        versym.len() as u64,
        3,
        2,
    );
    // Section 5: .gnu.version_r (SHT_GNU_VERNEED = 0x6ffffffe, sh_link = 1)
    push_shdr(
        &mut elf,
        le,
        0x6fff_fffe,
        verneed_off,
        verneed.len() as u64,
        1,
        0,
    );

    // Patch ELF64 header
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le); // ET_DYN
    put_u16(&mut ehdr, if le { 62 } else { 22 }, le); // x86-64 or s390x
    put_u32(&mut ehdr, 1, le); // EV_CURRENT
    put_u64(&mut ehdr, 0, le); // e_entry
    put_u64(&mut ehdr, 64, le); // e_phoff
    put_u64(&mut ehdr, shoff, le); // e_shoff
    put_u32(&mut ehdr, 0, le); // e_flags
    put_u16(&mut ehdr, 64, le); // e_ehsize
    put_u16(&mut ehdr, 56, le); // e_phentsize
    put_u16(&mut ehdr, 1, le); // e_phnum
    put_u16(&mut ehdr, 64, le); // e_shentsize
    put_u16(&mut ehdr, 6, le); // e_shnum
    put_u16(&mut ehdr, 0, le); // e_shstrndx
    elf[0..64].copy_from_slice(&ehdr);

    // Patch Program Header (PT_INTERP = 3)
    let mut phdr = Vec::with_capacity(56);
    put_u32(&mut phdr, 3, le); // PT_INTERP
    put_u32(&mut phdr, 4, le); // PF_R
    put_u64(&mut phdr, interp_off, le);
    put_u64(&mut phdr, 0, le);
    put_u64(&mut phdr, 0, le);
    put_u64(&mut phdr, interp_bytes.len() as u64, le);
    put_u64(&mut phdr, interp_bytes.len() as u64, le);
    put_u64(&mut phdr, 1, le);
    elf[64..120].copy_from_slice(&phdr);

    elf
}

#[test]
fn parses_synthetic_le_and_be_elf_with_exact_attribution() {
    for (le, expected_endian, expected_machine) in [
        (true, Endianness::Little, "x86-64"),
        (false, Endianness::Big, "s390x"),
    ] {
        let elf = build_synthetic_dynamic_elf(le);
        let report = analyze_bytes(&elf).expect("valid synthetic ELF64 should parse");

        assert_eq!(report.elf_type, "ET_DYN");
        assert_eq!(report.machine, expected_machine);
        assert_eq!(report.endianness, expected_endian);
        assert!(report.is_dynamic);
        assert_eq!(
            report.interpreter.as_deref(),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(report.soname.as_deref(), Some("libdemo.so.1"));
        assert_eq!(report.runpath.as_deref(), Some("$ORIGIN/../lib"));
        assert_eq!(report.needed, vec!["libc.so.6", "libstdc++.so.6"]);
        assert_eq!(
            report.max_versions.get("GLIBC"),
            Some(&Version::parse("2.38").unwrap())
        );
        assert_eq!(
            report.max_versions.get("GLIBCXX"),
            Some(&Version::parse("3.4.30").unwrap())
        );
        assert_eq!(report.abi_tags.len(), 1);
        assert_eq!(report.abi_tags[0].tag, "GLIBC_ABI_DT_RELR");
        assert_eq!(report.abi_tags[0].symbol_count, 0);

        let req_238 = report
            .requirements
            .iter()
            .find(|r| r.raw_tag == "GLIBC_2.38")
            .unwrap();
        assert_eq!(req_238.symbols.len(), 1);
        assert_eq!(req_238.symbols[0].name, "__isoc23_strtol");
        assert!(req_238.symbols[0].is_hidden);
        assert!(!req_238.symbols[0].is_weak);

        let req_225 = report
            .requirements
            .iter()
            .find(|r| r.raw_tag == "GLIBC_2.2.5")
            .unwrap();
        assert_eq!(req_225.symbols.len(), 2);
        assert!(req_225
            .symbols
            .iter()
            .any(|s| s.name == "__cxa_finalize" && s.is_weak));
        assert!(req_225
            .symbols
            .iter()
            .any(|s| s.name == "puts" && !s.is_weak));

        let req_cxx = report
            .requirements
            .iter()
            .find(|r| r.raw_tag == "GLIBCXX_3.4.30")
            .unwrap();
        assert_eq!(
            req_cxx.parsed,
            VersionTag::Versioned {
                family: "GLIBCXX".to_string(),
                version: Version::parse("3.4.30").unwrap(),
            }
        );
        assert_eq!(req_cxx.symbols.len(), 1);
        assert_eq!(
            req_cxx.symbols[0].name,
            "_ZSt21__glibcxx_assert_failPKciS0_S0_"
        );
    }
}

#[test]
fn policy_enforces_version_ceilings_abi_tags_and_rpath() {
    let elf = build_synthetic_dynamic_elf(true);
    let analysis = analyze_bytes(&elf).unwrap();

    let mut strict = Policy::default();
    strict.set_max_version("GLIBC", Version::parse("2.34").unwrap());
    strict.set_max_version("GLIBCXX", Version::parse("3.4.28").unwrap());
    strict
        .forbid_abi_tags
        .insert("GLIBC_ABI_DT_RELR".to_string());
    strict.forbid_rpath = true;

    let eval = strict.evaluate(&analysis);
    assert!(!eval.passed);
    assert_eq!(eval.violations.len(), 4);
    assert!(eval.violations.iter().any(|v| matches!(
        v,
        Violation::VersionExceeded { raw_tag, .. } if raw_tag == "GLIBC_2.38"
    )));
    assert!(eval.violations.iter().any(|v| matches!(
        v,
        Violation::VersionExceeded { raw_tag, .. } if raw_tag == "GLIBCXX_3.4.30"
    )));
    assert!(eval.violations.iter().any(|v| matches!(
        v,
        Violation::ForbiddenAbiTag { tag, .. } if tag == "GLIBC_ABI_DT_RELR"
    )));
    assert!(eval.violations.iter().any(|v| matches!(
        v,
        Violation::ForbiddenRpath { kind, .. } if kind == "DT_RUNPATH"
    )));

    let mut permissive = Policy::default();
    permissive.set_max_version("GLIBC", Version::parse("2.38").unwrap());
    permissive.set_max_version("GLIBCXX", Version::parse("3.4.30").unwrap());
    assert!(permissive.evaluate(&analysis).passed);
}

#[test]
fn handles_static_elf_without_dynamic_or_verneed_sections() {
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 2, true); // ET_EXEC
    put_u16(&mut ehdr, 62, true); // x86-64
    put_u32(&mut ehdr, 1, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u32(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 56, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 0, true);

    let report = analyze_bytes(&ehdr).unwrap();
    assert_eq!(report.elf_type, "ET_EXEC");
    assert!(!report.is_dynamic);
    assert!(report.needed.is_empty());
    assert!(report.requirements.is_empty());
}

#[test]
fn rejects_cyclic_verneed_chain_without_hanging() {
    let mut elf = build_synthetic_dynamic_elf(true);
    // Locate the verneed section offset from section header 5 (last 64 bytes).
    // Verneed 0 (offset 0) has vernaux at offsets 16, 32, 48; Verneed 1 (offset 64)
    // has its vernaux at offset 80. Point Vernaux 1 (offset 32) vna_next = 48 so
    // Verneed 0 visits offset 80 first, then Verneed 1 revisits offset 80 via visited_aux.
    let shdr5_base = elf.len() - 64;
    let verneed_off =
        u64::from_le_bytes(elf[shdr5_base + 24..shdr5_base + 32].try_into().unwrap()) as usize;
    let jump_to_shared_aux = 48u32;
    elf[verneed_off + 32 + 12..verneed_off + 32 + 16]
        .copy_from_slice(&jump_to_shared_aux.to_le_bytes());

    let err = analyze_bytes(&elf).expect_err("cyclic vernaux chain must fail");
    assert!(
        matches!(&err, BincompatError::CorruptVerneed(msg) if msg.contains("cycle detected")),
        "expected CorruptVerneed with 'cycle detected', got {err:?}"
    );
}

#[test]
fn byte_by_byte_truncation_never_panics() {
    let elf = build_synthetic_dynamic_elf(true);
    for len in 0..elf.len() {
        let res = analyze_bytes(&elf[..len]);
        assert!(
            res.is_err(),
            "truncated synthetic ELF at length {len}/{} must return Err",
            elf.len()
        );
    }
}

#[test]
fn cli_exit_codes_and_output_on_synthetic_file() {
    let elf = build_synthetic_dynamic_elf(true);
    let mut path = std::env::temp_dir();
    path.push(format!("bincompat_cli_test_{}.elf", std::process::id()));
    fs::write(&path, &elf).unwrap();

    // Library analyze_file smoke check
    let parsed = analyze_file(&path).unwrap();
    assert_eq!(parsed.needed.len(), 2);

    let bin = env!("CARGO_BIN_EXE_bincompat");

    let scan = Command::new(bin).arg("scan").arg(&path).output().unwrap();
    assert_eq!(scan.status.code(), Some(0));
    let scan_stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(scan_stdout.contains("GLIBC_2.38"));
    assert!(scan_stdout.contains("__isoc23_strtol"));
    assert!(scan_stdout.contains("GLIBC_ABI_DT_RELR"));

    let pass = Command::new(bin)
        .args(["check"])
        .arg(&path)
        .args(["--max-glibc", "2.38", "--max-glibcxx", "3.4.30"])
        .output()
        .unwrap();
    assert_eq!(pass.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&pass.stdout).contains("Policy Status: PASS"));

    let fail = Command::new(bin)
        .args(["check"])
        .arg(&path)
        .args([
            "--max-glibc",
            "2.34",
            "--forbid-abi-tag",
            "GLIBC_ABI_DT_RELR",
            "--forbid-rpath",
        ])
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));
    let fail_stdout = String::from_utf8_lossy(&fail.stdout);
    assert!(fail_stdout.contains("Policy Status: FAIL"));
    assert!(fail_stdout.contains("__isoc23_strtol@GLIBC_2.38"));
    assert!(fail_stdout.contains("GLIBC_ABI_DT_RELR"));
    assert!(fail_stdout.contains("DT_RUNPATH"));

    let bad_args = Command::new(bin)
        .args(["check"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(bad_args.status.code(), Some(2));

    let _ = fs::remove_file(&path);
}

#[derive(Clone, Copy)]
struct SyntheticHardeningOpts {
    le: bool,
    e_type: u16,
    has_interp: bool,
    has_gnu_relro: bool,
    gnu_stack_flags: Option<u32>,
    dt_bind_now: bool,
    dt_flags: u64,
    dt_flags_1: u64,
    canary_in_dynsym: bool,
    canary_in_symtab: bool,
}

fn build_synthetic_hardening_elf(opts: SyntheticHardeningOpts) -> Vec<u8> {
    let le = opts.le;
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_canary = dynstr.push("__stack_chk_fail");
    let s_puts = dynstr.push("puts");

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, le); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc), le);
    if opts.dt_bind_now {
        put_i64(&mut dynamic, 24, le); // DT_BIND_NOW
        put_u64(&mut dynamic, 0, le);
    }
    if opts.dt_flags != 0 {
        put_i64(&mut dynamic, 30, le); // DT_FLAGS
        put_u64(&mut dynamic, opts.dt_flags, le);
    }
    if opts.dt_flags_1 != 0 {
        put_i64(&mut dynamic, 0x6fff_fffb, le); // DT_FLAGS_1
        put_u64(&mut dynamic, opts.dt_flags_1, le);
    }
    put_i64(&mut dynamic, 0, le); // DT_NULL
    put_u64(&mut dynamic, 0, le);

    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name, le);
        buf.push(info);
        buf.push(0);
        put_u16(buf, shndx, le);
        put_u64(buf, 0, le);
        put_u64(buf, 0, le);
    };

    // .dynsym (without .gnu.version to ensure canary scan works independently)
    let mut dynsym = Vec::new();
    push_sym(&mut dynsym, 0, 0, 0);
    push_sym(&mut dynsym, s_puts, (1 << 4) | 2, 0);
    if opts.canary_in_dynsym {
        push_sym(&mut dynsym, s_canary, (1 << 4) | 2, 0);
    }

    // Optional .symtab (simulates static/unstripped binary canary)
    let mut symtab = Vec::new();
    push_sym(&mut symtab, 0, 0, 0);
    if opts.canary_in_symtab {
        push_sym(&mut symtab, s_canary, (1 << 4) | 2, 1);
    }

    let interp_bytes = b"/lib64/ld-linux-x86-64.so.2\0";
    let mut phdr_count = 0u16;
    if opts.has_interp {
        phdr_count += 1;
    }
    if opts.has_gnu_relro {
        phdr_count += 1;
    }
    if opts.gnu_stack_flags.is_some() {
        phdr_count += 1;
    }

    let mut elf = vec![0u8; 64 + usize::from(phdr_count) * 56];
    let interp_off = elf.len() as u64;
    if opts.has_interp {
        elf.extend_from_slice(interp_bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
    }

    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }

    let dynamic_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);

    let dynsym_off = elf.len() as u64;
    elf.extend_from_slice(&dynsym);

    let symtab_off = elf.len() as u64;
    if opts.canary_in_symtab {
        elf.extend_from_slice(&symtab);
    }

    let shoff = elf.len() as u64;
    let mut shnum = 4u16;
    push_shdr(&mut elf, le, 0, 0, 0, 0, 0); // 0: NULL
    push_shdr(&mut elf, le, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0); // 1: .dynstr
    push_shdr(&mut elf, le, 6, dynamic_off, dynamic.len() as u64, 1, 16); // 2: .dynamic
    push_shdr(&mut elf, le, 11, dynsym_off, dynsym.len() as u64, 1, 24); // 3: .dynsym
    if opts.canary_in_symtab {
        push_shdr(&mut elf, le, 2, symtab_off, symtab.len() as u64, 1, 24); // 4: .symtab
        shnum += 1;
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, opts.e_type, le);
    put_u16(&mut ehdr, if le { 62 } else { 22 }, le);
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0, le);
    put_u64(&mut ehdr, if phdr_count > 0 { 64 } else { 0 }, le);
    put_u64(&mut ehdr, shoff, le);
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, phdr_count, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, shnum, le);
    put_u16(&mut ehdr, 0, le);
    elf[0..64].copy_from_slice(&ehdr);

    let mut ph_cursor = 64usize;
    let write_phdr = |elf: &mut [u8],
                      cursor: &mut usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_filesz: u64| {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, p_type, le);
        put_u32(&mut ph, p_flags, le);
        put_u64(&mut ph, p_offset, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, p_filesz, le);
        put_u64(&mut ph, p_filesz, le);
        put_u64(&mut ph, 8, le);
        elf[*cursor..*cursor + 56].copy_from_slice(&ph);
        *cursor += 56;
    };

    if opts.has_interp {
        write_phdr(
            &mut elf,
            &mut ph_cursor,
            3,
            4,
            interp_off,
            interp_bytes.len() as u64,
        );
    }
    if opts.has_gnu_relro {
        write_phdr(&mut elf, &mut ph_cursor, 0x6474_e552, 4, 0, 0);
    }
    if let Some(flags) = opts.gnu_stack_flags {
        write_phdr(&mut elf, &mut ph_cursor, 0x6474_e551, flags, 0, 0);
    }

    elf
}

#[test]
fn detects_hardening_properties_across_endianness_and_bind_now_variants() {
    for le in [true, false] {
        // Full hardening via DF_1_PIE + DF_1_NOW + PT_GNU_RELRO + RW PT_GNU_STACK + dynsym canary
        let full = build_synthetic_hardening_elf(SyntheticHardeningOpts {
            le,
            e_type: 3, // ET_DYN
            has_interp: true,
            has_gnu_relro: true,
            gnu_stack_flags: Some(0x6), // PF_R | PF_W (non-executable)
            dt_bind_now: false,
            dt_flags: 0,
            dt_flags_1: 0x0800_0001, // DF_1_PIE | DF_1_NOW
            canary_in_dynsym: true,
            canary_in_symtab: false,
        });
        let report = analyze_bytes(&full).unwrap();
        assert_eq!(report.hardening.pie, PieStatus::Pie);
        assert_eq!(report.hardening.relro, RelroStatus::Full);
        assert_eq!(report.hardening.nx, NxStatus::Enabled);
        assert!(report.hardening.stack_canary);

        let mut policy = Policy::default();
        policy.enable_standard_hardening();
        assert!(policy.evaluate(&report).passed);
    }

    // Full RELRO via legacy DT_BIND_NOW + symtab canary + DSO (shared library)
    let via_dt_bind_now = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: true,
        e_type: 3, // ET_DYN without PT_INTERP or DF_1_PIE -> DSO
        has_interp: false,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x6),
        dt_bind_now: true,
        dt_flags: 0,
        dt_flags_1: 0,
        canary_in_dynsym: false,
        canary_in_symtab: true,
    });
    let dso_report = analyze_bytes(&via_dt_bind_now).unwrap();
    assert_eq!(dso_report.hardening.pie, PieStatus::Dso);
    assert_eq!(dso_report.hardening.relro, RelroStatus::Full);
    assert_eq!(dso_report.hardening.nx, NxStatus::Enabled);
    assert!(dso_report.hardening.stack_canary);

    // Partial RELRO + executable stack + non-PIE + no canary
    let weak = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: true,
        e_type: 2, // ET_EXEC
        has_interp: true,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x7), // PF_R | PF_W | PF_X
        dt_bind_now: false,
        dt_flags: 0,
        dt_flags_1: 0,
        canary_in_dynsym: false,
        canary_in_symtab: false,
    });
    let weak_report = analyze_bytes(&weak).unwrap();
    assert_eq!(weak_report.hardening.pie, PieStatus::NoPie);
    assert_eq!(weak_report.hardening.relro, RelroStatus::Partial);
    assert_eq!(weak_report.hardening.nx, NxStatus::Disabled);
    assert!(!weak_report.hardening.stack_canary);

    let mut strict = Policy::default();
    strict.enable_standard_hardening();
    let eval = strict.evaluate(&weak_report);
    assert!(!eval.passed);
    assert_eq!(eval.violations.len(), 4);
    assert!(eval.violations.contains(&Violation::MissingPie {
        actual: PieStatus::NoPie
    }));
    assert!(eval.violations.contains(&Violation::InsufficientRelro {
        actual: RelroStatus::Partial,
        required: RelroStatus::Full,
    }));
    assert!(eval.violations.contains(&Violation::MissingNx {
        actual: NxStatus::Disabled
    }));
    assert!(eval.violations.contains(&Violation::MissingStackCanary));

    // Partial RELRO satisfies --require-relro partial
    let partial_only = Policy {
        min_relro: Some(RelroStatus::Partial),
        ..Policy::default()
    };
    assert!(partial_only.evaluate(&weak_report).passed);

    // Full RELRO via DT_FLAGS DF_BIND_NOW (0x8) and byte-by-byte truncation safety
    let via_df_bind_now = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: true,
        e_type: 3,
        has_interp: true,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x6),
        dt_bind_now: false,
        dt_flags: 0x8, // DF_BIND_NOW
        dt_flags_1: 0,
        canary_in_dynsym: true,
        canary_in_symtab: false,
    });
    let df_report = analyze_bytes(&via_df_bind_now).unwrap();
    assert_eq!(df_report.hardening.pie, PieStatus::Pie);
    assert_eq!(df_report.hardening.relro, RelroStatus::Full);
    assert_eq!(df_report.hardening.nx, NxStatus::Enabled);
    assert!(df_report.hardening.stack_canary);
    for len in 0..via_df_bind_now.len() {
        assert!(analyze_bytes(&via_df_bind_now[..len]).is_err());
    }
}

#[test]
fn resolves_pn_xnum_program_headers_from_section_zero_sh_info() {
    for le in [true, false] {
        let mut elf = build_synthetic_dynamic_elf(le);
        // Set e_phnum = PN_XNUM (0xffff) and store actual count (1) in section 0 sh_info.
        let pn_xnum = if le {
            0xffffu16.to_le_bytes()
        } else {
            0xffffu16.to_be_bytes()
        };
        elf[56..58].copy_from_slice(&pn_xnum);

        let shoff = if le {
            u64::from_le_bytes(elf[40..48].try_into().unwrap())
        } else {
            u64::from_be_bytes(elf[40..48].try_into().unwrap())
        } as usize;
        let actual_phnum = if le {
            1u32.to_le_bytes()
        } else {
            1u32.to_be_bytes()
        };
        elf[shoff + 44..shoff + 48].copy_from_slice(&actual_phnum);

        let report = analyze_bytes(&elf).expect("PN_XNUM binary should parse via sh0.sh_info");
        assert_eq!(
            report.interpreter.as_deref(),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(report.needed, vec!["libc.so.6", "libstdc++.so.6"]);
    }

    // PN_XNUM without any section header table must fail cleanly.
    let mut no_shdr = Vec::with_capacity(64 + 56);
    no_shdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    no_shdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut no_shdr, 3, true); // ET_DYN
    put_u16(&mut no_shdr, 62, true); // x86-64
    put_u32(&mut no_shdr, 1, true);
    put_u64(&mut no_shdr, 0, true); // e_entry
    put_u64(&mut no_shdr, 64, true); // e_phoff
    put_u64(&mut no_shdr, 0, true); // e_shoff (absent)
    put_u32(&mut no_shdr, 0, true);
    put_u16(&mut no_shdr, 64, true);
    put_u16(&mut no_shdr, 56, true);
    put_u16(&mut no_shdr, 0xffff, true); // PN_XNUM
    put_u16(&mut no_shdr, 64, true);
    put_u16(&mut no_shdr, 0, true); // e_shnum
    put_u16(&mut no_shdr, 0, true);
    no_shdr.resize(64 + 56, 0);

    let err = analyze_bytes(&no_shdr).expect_err("PN_XNUM without section 0 must fail");
    assert!(
        matches!(err, BincompatError::InvalidElf(_)),
        "expected InvalidElf, got {err:?}"
    );
}

#[test]
fn rejects_invalid_dynamic_and_versym_section_headers() {
    let base = build_synthetic_dynamic_elf(true);
    let shoff = u64::from_le_bytes(base[40..48].try_into().unwrap()) as usize;
    let dyn_shdr = shoff + 2 * 64;
    let versym_shdr = shoff + 4 * 64;

    // SHT_DYNAMIC sh_entsize = 0 is allowed, nonzero != 16 is rejected.
    let mut dyn_zero_entsize = base.clone();
    dyn_zero_entsize[dyn_shdr + 56..dyn_shdr + 64].copy_from_slice(&0u64.to_le_bytes());
    analyze_bytes(&dyn_zero_entsize).expect("SHT_DYNAMIC sh_entsize 0 should parse");

    let mut dyn_bad_entsize = base.clone();
    dyn_bad_entsize[dyn_shdr + 56..dyn_shdr + 64].copy_from_slice(&24u64.to_le_bytes());
    let err = analyze_bytes(&dyn_bad_entsize).expect_err("invalid SHT_DYNAMIC sh_entsize");
    assert!(
        matches!(err, BincompatError::CorruptDynamic(_)),
        "expected CorruptDynamic, got {err:?}"
    );

    // SHT_GNU_VERSYM sh_entsize = 0 is allowed, nonzero != 2 is rejected.
    let mut vs_zero_entsize = base.clone();
    vs_zero_entsize[versym_shdr + 56..versym_shdr + 64].copy_from_slice(&0u64.to_le_bytes());
    analyze_bytes(&vs_zero_entsize).expect("SHT_GNU_VERSYM sh_entsize 0 should parse");

    let mut vs_bad_entsize = base.clone();
    vs_bad_entsize[versym_shdr + 56..versym_shdr + 64].copy_from_slice(&4u64.to_le_bytes());
    let err = analyze_bytes(&vs_bad_entsize).expect_err("invalid SHT_GNU_VERSYM sh_entsize");
    assert!(
        matches!(err, BincompatError::CorruptSection(_)),
        "expected CorruptSection, got {err:?}"
    );

    // Odd SHT_GNU_VERSYM byte length (13 bytes, using existing 8-byte alignment padding) is rejected.
    let mut vs_odd_len = base.clone();
    vs_odd_len[versym_shdr + 32..versym_shdr + 40].copy_from_slice(&13u64.to_le_bytes());
    let err = analyze_bytes(&vs_odd_len).expect_err("odd SHT_GNU_VERSYM size must fail");
    assert!(
        matches!(err, BincompatError::CorruptSection(_)),
        "expected CorruptSection, got {err:?}"
    );

    // SHT_GNU_VERSYM sh_link = 0, wrong section type (.dynstr = 1), or out of range (99) is rejected.
    for bad_link in [0u32, 1u32, 99u32] {
        let mut vs_bad_link = base.clone();
        vs_bad_link[versym_shdr + 40..versym_shdr + 44].copy_from_slice(&bad_link.to_le_bytes());
        let err = analyze_bytes(&vs_bad_link)
            .expect_err("invalid SHT_GNU_VERSYM sh_link must be rejected");
        assert!(
            matches!(err, BincompatError::CorruptSection(_)),
            "expected CorruptSection for sh_link {bad_link}, got {err:?}"
        );
    }
}

#[test]
fn rejects_duplicate_verneed_vna_other_indices() {
    let base = build_synthetic_dynamic_elf(true);
    let shdr5_base = base.len() - 64;
    let verneed_off =
        u64::from_le_bytes(base[shdr5_base + 24..shdr5_base + 32].try_into().unwrap()) as usize;

    // Duplicate vna_other within the same Elf64_Verneed (Vernaux 1 changed from 3 to 2).
    let mut dup_same = base.clone();
    dup_same[verneed_off + 32 + 6..verneed_off + 32 + 8].copy_from_slice(&2u16.to_le_bytes());
    let err = analyze_bytes(&dup_same).expect_err("duplicate vna_other must fail");
    assert!(
        matches!(&err, BincompatError::CorruptVerneed(msg) if msg.contains("duplicate")),
        "expected CorruptVerneed mentioning duplicate, got {err:?}"
    );

    // Duplicate vna_other across two Elf64_Verneed entries with hidden bit 0x8000 set.
    let mut dup_cross = base;
    let hidden_dup: u16 = 2 | 0x8000;
    dup_cross[verneed_off + 80 + 6..verneed_off + 80 + 8]
        .copy_from_slice(&hidden_dup.to_le_bytes());
    let err = analyze_bytes(&dup_cross).expect_err("cross-verneed duplicate vna_other must fail");
    assert!(
        matches!(&err, BincompatError::CorruptVerneed(msg) if msg.contains("duplicate")),
        "expected CorruptVerneed mentioning duplicate, got {err:?}"
    );
}

#[test]
fn classifies_static_pie_as_pie_and_preserves_dso_classification() {
    let build_static_et_dyn = |e_entry: u64| -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 2 * 56];
        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, true); // ET_DYN
        put_u16(&mut ehdr, 62, true); // x86-64
        put_u32(&mut ehdr, 1, true);
        put_u64(&mut ehdr, e_entry, true);
        put_u64(&mut ehdr, 64, true); // e_phoff
        put_u64(&mut ehdr, 0, true); // e_shoff (no SHT_DYNAMIC -> !is_dynamic)
        put_u32(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 56, true);
        put_u16(&mut ehdr, 2, true); // PT_GNU_RELRO + PT_GNU_STACK
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 0, true);
        elf[0..64].copy_from_slice(&ehdr);

        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, 0x6474_e552, true); // PT_GNU_RELRO
        put_u32(&mut ph, 4, true);
        for _ in 0..6 {
            put_u64(&mut ph, 0, true);
        }
        elf[64..120].copy_from_slice(&ph);

        ph.clear();
        put_u32(&mut ph, 0x6474_e551, true); // PT_GNU_STACK
        put_u32(&mut ph, 6, true); // PF_R | PF_W (NX enabled)
        for _ in 0..6 {
            put_u64(&mut ph, 0, true);
        }
        elf[120..176].copy_from_slice(&ph);
        elf
    };

    // Static-PIE: ET_DYN, !is_dynamic, e_entry != 0, no PT_INTERP/DT_SONAME/DF_1_PIE -> PieStatus::Pie.
    let static_pie = analyze_bytes(&build_static_et_dyn(0x1040)).unwrap();
    assert_eq!(static_pie.elf_type, "ET_DYN");
    assert!(!static_pie.is_dynamic);
    assert!(static_pie.interpreter.is_none());
    assert_eq!(static_pie.hardening.pie, PieStatus::Pie);
    assert_eq!(static_pie.hardening.nx, NxStatus::Enabled);

    // Static ET_DYN with zero entry point stays DSO.
    let zero_entry = analyze_bytes(&build_static_et_dyn(0)).unwrap();
    assert!(!zero_entry.is_dynamic);
    assert_eq!(zero_entry.hardening.pie, PieStatus::Dso);

    // Dynamic ET_DYN without PT_INTERP or DF_1_PIE stays DSO even with nonzero e_entry.
    let mut dynamic_dso = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: true,
        e_type: 3,
        has_interp: false,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x6),
        dt_bind_now: true,
        dt_flags: 0,
        dt_flags_1: 0,
        canary_in_dynsym: false,
        canary_in_symtab: false,
    });
    dynamic_dso[24..32].copy_from_slice(&0x1040u64.to_le_bytes());
    let dso_report = analyze_bytes(&dynamic_dso).unwrap();
    assert!(dso_report.is_dynamic);
    assert_eq!(dso_report.hardening.pie, PieStatus::Dso);
}

#[test]
fn detects_dt_relr_and_dt_relrsz_in_dynamic_section() {
    let build_with_dyn_entries = |le: bool, extra_tags: &[(i64, u64)]| -> Vec<u8> {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1, le); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_libc), le);
        for &(tag, val) in extra_tags {
            put_i64(&mut dynamic, tag, le);
            put_u64(&mut dynamic, val, le);
        }
        put_i64(&mut dynamic, 0, le); // DT_NULL
        put_u64(&mut dynamic, 0, le);

        let mut elf = vec![0u8; 64];
        let dynstr_off = elf.len() as u64;
        elf.extend_from_slice(&dynstr.bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let dynamic_off = elf.len() as u64;
        elf.extend_from_slice(&dynamic);

        let shoff = elf.len() as u64;
        push_shdr(&mut elf, le, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, le, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
        push_shdr(&mut elf, le, 6, dynamic_off, dynamic.len() as u64, 1, 16);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, le); // ET_DYN
        put_u16(&mut ehdr, if le { 62 } else { 22 }, le);
        put_u32(&mut ehdr, 1, le);
        put_u64(&mut ehdr, 0, le);
        put_u64(&mut ehdr, 0, le);
        put_u64(&mut ehdr, shoff, le);
        put_u32(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 56, le);
        put_u16(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 3, le);
        put_u16(&mut ehdr, 0, le);
        elf[0..64].copy_from_slice(&ehdr);
        elf
    };

    for le in [true, false] {
        let with_dt_relr = analyze_bytes(&build_with_dyn_entries(le, &[(36, 0x400)])).unwrap();
        assert!(with_dt_relr.has_dt_relr);
        assert!(with_dt_relr.abi_tags.is_empty());

        let with_relrsz = analyze_bytes(&build_with_dyn_entries(le, &[(35, 16)])).unwrap();
        assert!(with_relrsz.has_dt_relr);

        let with_zero_relrsz = analyze_bytes(&build_with_dyn_entries(le, &[(35, 0)])).unwrap();
        assert!(!with_zero_relrsz.has_dt_relr);

        let without_relr = analyze_bytes(&build_with_dyn_entries(le, &[])).unwrap();
        assert!(!without_relr.has_dt_relr);

        let mut rhel8 = Policy::default();
        rhel8.apply_distro_target("rhel-8").unwrap();
        let eval_relr = rhel8.evaluate(&with_dt_relr);
        assert!(!eval_relr.passed);
        assert!(eval_relr.violations.iter().any(|v| matches!(
            v,
            Violation::ForbiddenAbiTag { library, tag, .. }
                if library == "SHT_DYNAMIC" && tag == "DT_RELR"
        )));
        assert!(!rhel8.evaluate(&with_relrsz).passed);
        assert!(rhel8.evaluate(&with_zero_relrsz).passed);
        assert!(rhel8.evaluate(&without_relr).passed);

        let mut debian12 = Policy::default();
        debian12.apply_distro_target("debian-12").unwrap();
        assert!(debian12.evaluate(&with_dt_relr).passed);
        assert!(debian12.evaluate(&with_relrsz).passed);
    }
}

#[test]
fn detects_fortified_dynsym_symbols_and_ignores_defined_exports_and_stack_canary() {
    let build_fortify_elf = |le: bool, symbols: &[(&str, u16)]| -> Vec<u8> {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");
        let sym_entries: Vec<(u32, u16)> = symbols
            .iter()
            .map(|&(name, shndx)| (dynstr.push(name), shndx))
            .collect();

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1, le); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_libc), le);
        put_i64(&mut dynamic, 0, le);
        put_u64(&mut dynamic, 0, le);

        let mut dynsym = Vec::new();
        let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
            put_u32(buf, name, le);
            buf.push(info);
            buf.push(0);
            put_u16(buf, shndx, le);
            put_u64(buf, 0, le);
            put_u64(buf, 0, le);
        };
        push_sym(&mut dynsym, 0, 0, 0);
        for &(name_off, shndx) in &sym_entries {
            push_sym(&mut dynsym, name_off, (1 << 4) | 2, shndx);
        }

        let mut elf = vec![0u8; 64];
        let dynstr_off = elf.len() as u64;
        elf.extend_from_slice(&dynstr.bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let dynamic_off = elf.len() as u64;
        elf.extend_from_slice(&dynamic);
        let dynsym_off = elf.len() as u64;
        elf.extend_from_slice(&dynsym);

        let shoff = elf.len() as u64;
        push_shdr(&mut elf, le, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, le, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
        push_shdr(&mut elf, le, 6, dynamic_off, dynamic.len() as u64, 1, 16);
        push_shdr(&mut elf, le, 11, dynsym_off, dynsym.len() as u64, 1, 24);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, le); // ET_DYN
        put_u16(&mut ehdr, if le { 62 } else { 22 }, le);
        put_u32(&mut ehdr, 1, le);
        put_u64(&mut ehdr, 0x1040, le);
        put_u64(&mut ehdr, 0, le);
        put_u64(&mut ehdr, shoff, le);
        put_u32(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 56, le);
        put_u16(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 4, le);
        put_u16(&mut ehdr, 0, le);
        elf[0..64].copy_from_slice(&ehdr);
        elf
    };

    for le in [true, false] {
        let fortified_elf = build_fortify_elf(
            le,
            &[
                ("__snprintf_chk", 0),
                ("__memcpy_chk", 0),
                ("__read_chk", 0),
                ("__memcpy_chk", 0), // duplicate undefined entry
                ("__strcpy_chk", 1), // defined export: must be ignored
                ("__stack_chk_fail", 0),
                ("__stack_chk", 0),
                ("__chk", 0),
                ("___chk", 0),
                ("puts", 0),
            ],
        );
        let analysis = analyze_bytes(&fortified_elf).unwrap();
        assert!(analysis.has_fortify_symbols());
        assert_eq!(
            analysis.fortified_symbols,
            vec!["__memcpy_chk", "__read_chk", "__snprintf_chk"]
        );
        assert!(analysis.hardening.stack_canary);

        let unfortified_elf = build_fortify_elf(
            le,
            &[
                ("puts", 0),
                ("__stack_chk_fail", 0),
                ("__strcpy_chk", 1), // defined only, not imported
            ],
        );
        let unfortified = analyze_bytes(&unfortified_elf).unwrap();
        assert!(!unfortified.has_fortify_symbols());
        assert!(unfortified.fortified_symbols.is_empty());
    }
}

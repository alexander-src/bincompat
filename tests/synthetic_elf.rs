use std::fs;
use std::process::Command;

use bincompat::{
    analyze_bytes, analyze_file, analyze_file_with_options, try_analyze_elf64_file, AnalyzeOptions,
    BincompatError, Endianness, GnuProperties, NxStatus, PieStatus, Policy, RelroStatus, Version,
    VersionTag, Violation,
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

#[test]
fn covers_all_elf_error_variants_without_panicking() {
    use std::error::Error;

    // BincompatError::Io + Display + Error::source()
    let missing_path = std::env::temp_dir().join(format!(
        "bincompat_does_not_exist_{}.elf",
        std::process::id()
    ));
    let io_err = analyze_file(&missing_path).expect_err("missing path must fail");
    assert!(matches!(io_err, BincompatError::Io { .. }));
    assert!(!io_err.to_string().is_empty());
    assert!(io_err.source().is_some());

    // Truncated headers and non-ELF magic -> InvalidElf
    for bad in [&[][..], &[0x7f, b'E', b'L', b'F'][..], &[0u8; 63][..]] {
        let err = analyze_bytes(bad).expect_err("truncated ELF must fail");
        assert!(matches!(err, BincompatError::InvalidElf(_)));
        assert!(!err.to_string().is_empty());
    }

    let mut non_elf = vec![0u8; 64];
    non_elf[0..4].copy_from_slice(b"MZ\x90\x00");
    let err = analyze_bytes(&non_elf).expect_err("non-ELF magic must fail");
    assert!(matches!(err, BincompatError::InvalidElf(_)));

    // UnsupportedClass (ELF32 and invalid class)
    let base = build_synthetic_dynamic_elf(true);
    for bad_class in [1u8, 99u8] {
        let mut elf = base.clone();
        elf[4] = bad_class;
        let err = analyze_bytes(&elf).expect_err("unsupported EI_CLASS must fail");
        assert!(matches!(err, BincompatError::UnsupportedClass(c) if c == bad_class));
        assert!(!err.to_string().is_empty());
    }

    // UnsupportedEndianness (EI_DATA != 1 and != 2)
    for bad_data in [0u8, 3u8] {
        let mut elf = base.clone();
        elf[5] = bad_data;
        let err = analyze_bytes(&elf).expect_err("unsupported EI_DATA must fail");
        assert!(matches!(err, BincompatError::UnsupportedEndianness(d) if d == bad_data));
        assert!(!err.to_string().is_empty());
    }

    // Program header table errors -> InvalidElf
    let mut small_phentsize = base.clone();
    small_phentsize[54..56].copy_from_slice(&32u16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&small_phentsize).unwrap_err(),
        BincompatError::InvalidElf(_)
    ));

    let mut oob_phdrs = base.clone();
    oob_phdrs[56..58].copy_from_slice(&100u16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&oob_phdrs).unwrap_err(),
        BincompatError::InvalidElf(_)
    ));

    let mut overflow_phoff = base.clone();
    overflow_phoff[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&overflow_phoff).unwrap_err(),
        BincompatError::InvalidElf(_)
    ));

    // Corrupt PT_INTERP bounds and overflow -> InvalidElf
    let mut oob_interp = base.clone();
    oob_interp[64 + 32..64 + 40].copy_from_slice(&999_999u64.to_le_bytes()); // p_filesz
    assert!(matches!(
        analyze_bytes(&oob_interp).unwrap_err(),
        BincompatError::InvalidElf(_)
    ));

    let mut overflow_interp = base.clone();
    overflow_interp[64 + 8..64 + 16].copy_from_slice(&u64::MAX.to_le_bytes()); // p_offset
    assert!(matches!(
        analyze_bytes(&overflow_interp).unwrap_err(),
        BincompatError::InvalidElf(_)
    ));

    // Section header table errors -> CorruptSection
    let shoff = u64::from_le_bytes(base[40..48].try_into().unwrap()) as usize;
    let dynstr_shdr = shoff + 64;
    let dyn_shdr = shoff + 2 * 64;
    let dynsym_shdr = shoff + 3 * 64;
    let versym_shdr = shoff + 4 * 64;
    let verneed_shdr = shoff + 5 * 64;

    let mut small_shentsize = base.clone();
    small_shentsize[58..60].copy_from_slice(&32u16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&small_shentsize).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    let mut shn_xindex = base.clone();
    shn_xindex[60..62].copy_from_slice(&0xffffu16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&shn_xindex).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    let mut trunc_sh0 = base.clone();
    trunc_sh0[60..62].copy_from_slice(&0u16.to_le_bytes());
    trunc_sh0[40..48].copy_from_slice(&((base.len() - 16) as u64).to_le_bytes());
    assert!(matches!(
        analyze_bytes(&trunc_sh0).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    let mut oob_shdrs = base.clone();
    oob_shdrs[60..62].copy_from_slice(&50u16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&oob_shdrs).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // SHT_NOBITS for linked .dynstr -> CorruptSection
    let mut nobits_dynstr = base.clone();
    nobits_dynstr[dynstr_shdr + 4..dynstr_shdr + 8].copy_from_slice(&8u32.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&nobits_dynstr).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // Invalid sh_link (out of range and pointing to non-SHT_STRTAB) -> CorruptSection
    for bad_link in [2u32, 99u32] {
        let mut bad_dyn_link = base.clone();
        bad_dyn_link[dyn_shdr + 40..dyn_shdr + 44].copy_from_slice(&bad_link.to_le_bytes());
        assert!(matches!(
            analyze_bytes(&bad_dyn_link).unwrap_err(),
            BincompatError::CorruptSection(_)
        ));
    }

    // Unterminated string table -> CorruptSection
    let dynstr_off =
        u64::from_le_bytes(base[dynstr_shdr + 24..dynstr_shdr + 32].try_into().unwrap()) as usize;
    let dynstr_sz =
        u64::from_le_bytes(base[dynstr_shdr + 32..dynstr_shdr + 40].try_into().unwrap()) as usize;
    let mut unterminated = base.clone();
    for b in &mut unterminated[dynstr_off..dynstr_off + dynstr_sz] {
        if *b == 0 {
            *b = b'A';
        }
    }
    assert!(matches!(
        analyze_bytes(&unterminated).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // Out-of-bounds string offset in DT_NEEDED -> CorruptSection
    let dyn_off =
        u64::from_le_bytes(base[dyn_shdr + 24..dyn_shdr + 32].try_into().unwrap()) as usize;
    let mut bad_str_off = base.clone();
    bad_str_off[dyn_off + 8..dyn_off + 16].copy_from_slice(&99_999u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&bad_str_off).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // SHT_DYNSYM sh_entsize < 24 and non-multiple size -> CorruptSection
    let mut small_sym_entsize = base.clone();
    small_sym_entsize[dynsym_shdr + 56..dynsym_shdr + 64].copy_from_slice(&16u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&small_sym_entsize).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    let mut bad_dynsym_sz = base.clone();
    bad_dynsym_sz[dynsym_shdr + 32..dynsym_shdr + 40].copy_from_slice(&25u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&bad_dynsym_sz).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // SHT_GNU_VERSYM shorter than dynsym_count * 2 -> CorruptSection
    let mut short_versym = base.clone();
    short_versym[versym_shdr + 32..versym_shdr + 40].copy_from_slice(&4u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&short_versym).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // SHT_DYNAMIC size not a multiple of 16 -> CorruptDynamic
    let mut bad_dyn_sz = base.clone();
    bad_dyn_sz[dyn_shdr + 32..dyn_shdr + 40].copy_from_slice(&18u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&bad_dyn_sz).unwrap_err(),
        BincompatError::CorruptDynamic(_)
    ));

    // SHT_GNU_VERNEED errors -> CorruptVerneed
    let verneed_off = u64::from_le_bytes(
        base[verneed_shdr + 24..verneed_shdr + 32]
            .try_into()
            .unwrap(),
    ) as usize;

    let mut bad_vn_ver = base.clone();
    bad_vn_ver[verneed_off..verneed_off + 2].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&bad_vn_ver).unwrap_err(),
        BincompatError::CorruptVerneed(_)
    ));

    let mut trunc_vn_sec = base.clone();
    trunc_vn_sec[verneed_shdr + 32..verneed_shdr + 40].copy_from_slice(&8u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&trunc_vn_sec).unwrap_err(),
        BincompatError::CorruptVerneed(_)
    ));

    let mut oob_vn_aux = base.clone();
    oob_vn_aux[verneed_off + 8..verneed_off + 12].copy_from_slice(&9_999u32.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&oob_vn_aux).unwrap_err(),
        BincompatError::CorruptVerneed(_)
    ));

    let mut early_vna_term = base.clone();
    // Vernaux 0 at verneed_off + 16 has vna_next at +12; set to 0 while vn_cnt = 3
    early_vna_term[verneed_off + 16 + 12..verneed_off + 16 + 16]
        .copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&early_vna_term).unwrap_err(),
        BincompatError::CorruptVerneed(_)
    ));

    // CLI WriteIo failure when writing --out to a nonexistent parent directory returns exit 2
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let bad_out = std::env::temp_dir()
        .join(format!("bincompat_missing_dir_{}", std::process::id()))
        .join("nested")
        .join("out.json");
    let write_fail = Command::new(bin)
        .args(["targets", "--format=json", "--out"])
        .arg(&bad_out)
        .output()
        .unwrap();
    assert_eq!(write_fail.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&write_fail.stderr).contains("failed to write"));
}

#[test]
fn handles_dt_rpath_and_dt_runpath_separately_and_together() {
    let build_search_path_elf = |rpath: Option<&str>, runpath: Option<&str>| -> Vec<u8> {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");
        let s_rpath = rpath.map(|s| dynstr.push(s));
        let s_runpath = runpath.map(|s| dynstr.push(s));

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1, true); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_libc), true);
        if let Some(off) = s_rpath {
            put_i64(&mut dynamic, 15, true); // DT_RPATH
            put_u64(&mut dynamic, u64::from(off), true);
        }
        if let Some(off) = s_runpath {
            put_i64(&mut dynamic, 29, true); // DT_RUNPATH
            put_u64(&mut dynamic, u64::from(off), true);
        }
        put_i64(&mut dynamic, 0, true);
        put_u64(&mut dynamic, 0, true);

        let mut elf = vec![0u8; 64];
        let dynstr_off = elf.len() as u64;
        elf.extend_from_slice(&dynstr.bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let dynamic_off = elf.len() as u64;
        elf.extend_from_slice(&dynamic);

        let shoff = elf.len() as u64;
        push_shdr(&mut elf, true, 0, 0, 0, 0, 0);
        push_shdr(
            &mut elf,
            true,
            3,
            dynstr_off,
            dynstr.bytes.len() as u64,
            0,
            0,
        );
        push_shdr(&mut elf, true, 6, dynamic_off, dynamic.len() as u64, 1, 16);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 62, true);
        put_u32(&mut ehdr, 1, true);
        put_u64(&mut ehdr, 0, true);
        put_u64(&mut ehdr, 0, true);
        put_u64(&mut ehdr, shoff, true);
        put_u32(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 56, true);
        put_u16(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 0, true);
        elf[0..64].copy_from_slice(&ehdr);
        elf
    };

    let forbid_rpath = Policy {
        forbid_rpath: true,
        ..Policy::default()
    };

    let rpath_only = analyze_bytes(&build_search_path_elf(Some("/opt/rpath"), None)).unwrap();
    assert_eq!(rpath_only.rpath.as_deref(), Some("/opt/rpath"));
    assert_eq!(rpath_only.runpath, None);
    let eval_rpath = forbid_rpath.evaluate(&rpath_only);
    assert_eq!(
        eval_rpath.violations,
        vec![Violation::ForbiddenRpath {
            kind: "DT_RPATH".to_string(),
            value: "/opt/rpath".to_string(),
        }]
    );

    let runpath_only = analyze_bytes(&build_search_path_elf(None, Some("$ORIGIN/lib"))).unwrap();
    assert_eq!(runpath_only.rpath, None);
    assert_eq!(runpath_only.runpath.as_deref(), Some("$ORIGIN/lib"));
    let eval_runpath = forbid_rpath.evaluate(&runpath_only);
    assert_eq!(
        eval_runpath.violations,
        vec![Violation::ForbiddenRpath {
            kind: "DT_RUNPATH".to_string(),
            value: "$ORIGIN/lib".to_string(),
        }]
    );

    let both = analyze_bytes(&build_search_path_elf(
        Some("/opt/rpath"),
        Some("$ORIGIN/lib"),
    ))
    .unwrap();
    assert_eq!(both.rpath.as_deref(), Some("/opt/rpath"));
    assert_eq!(both.runpath.as_deref(), Some("$ORIGIN/lib"));
    let eval_both = forbid_rpath.evaluate(&both);
    assert_eq!(
        eval_both.violations,
        vec![
            Violation::ForbiddenRpath {
                kind: "DT_RPATH".to_string(),
                value: "/opt/rpath".to_string(),
            },
            Violation::ForbiddenRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "$ORIGIN/lib".to_string(),
            },
        ]
    );
}

#[test]
fn resolves_extended_e_shnum_from_section_zero_sh_size() {
    for le in [true, false] {
        let mut elf = build_synthetic_dynamic_elf(le);
        let shoff = if le {
            u64::from_le_bytes(elf[40..48].try_into().unwrap())
        } else {
            u64::from_be_bytes(elf[40..48].try_into().unwrap())
        } as usize;

        // Set e_shnum = 0 and store actual section count (6) in section 0 sh_size.
        elf[60..62].copy_from_slice(&0u16.to_le_bytes());
        let ext_shnum = if le {
            6u64.to_le_bytes()
        } else {
            6u64.to_be_bytes()
        };
        elf[shoff + 32..shoff + 40].copy_from_slice(&ext_shnum);

        let report = analyze_bytes(&elf).expect("extended e_shnum via sh0.sh_size should parse");
        assert_eq!(report.needed, vec!["libc.so.6", "libstdc++.so.6"]);
        assert_eq!(
            report.max_versions.get("GLIBC"),
            Some(&Version::parse("2.38").unwrap())
        );
        assert_eq!(report.abi_tags.len(), 1);
    }
}

#[test]
fn detects_dt_textrel_and_df_textrel_and_enforces_forbid_textrel_policy() {
    let build_textrel_elf = |le: bool, with_dt_textrel: bool, dt_flags: u64| -> Vec<u8> {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1, le); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_libc), le);
        if with_dt_textrel {
            put_i64(&mut dynamic, 22, le); // DT_TEXTREL
            put_u64(&mut dynamic, 0, le);
        }
        if dt_flags != 0 {
            put_i64(&mut dynamic, 30, le); // DT_FLAGS
            put_u64(&mut dynamic, dt_flags, le);
        }
        put_i64(&mut dynamic, 0, le); // DT_NULL
        put_u64(&mut dynamic, 0, le);

        let mut elf = vec![0u8; 64 + 56];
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
        put_u16(&mut ehdr, 62, le);
        put_u32(&mut ehdr, 1, le);
        put_u64(&mut ehdr, 0x1000, le);
        put_u64(&mut ehdr, 64, le);
        put_u64(&mut ehdr, shoff, le);
        put_u32(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 56, le);
        put_u16(&mut ehdr, 1, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 3, le);
        put_u16(&mut ehdr, 0, le);
        elf[0..64].copy_from_slice(&ehdr);

        // PT_GNU_RELRO
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, 0x6474_e552, le);
        put_u32(&mut ph, 4, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 0, le);
        put_u64(&mut ph, 8, le);
        elf[64..120].copy_from_slice(&ph);
        elf
    };

    let policy = Policy {
        forbid_textrel: true,
        ..Policy::default()
    };
    assert!(!policy.is_empty());

    for le in [true, false] {
        let clean = analyze_bytes(&build_textrel_elf(le, false, 0)).unwrap();
        assert!(!clean.has_textrel);
        assert!(policy.evaluate(&clean).passed);

        let via_dt_textrel = analyze_bytes(&build_textrel_elf(le, true, 0)).unwrap();
        assert!(via_dt_textrel.has_textrel);
        let eval_tag = policy.evaluate(&via_dt_textrel);
        assert!(!eval_tag.passed);
        assert_eq!(eval_tag.violations, vec![Violation::ForbiddenTextrel]);

        let via_df_textrel = analyze_bytes(&build_textrel_elf(le, false, 0x4)).unwrap();
        assert!(via_df_textrel.has_textrel);
        assert_eq!(via_df_textrel.dt_flags, 0x4);
        let eval_flag = policy.evaluate(&via_df_textrel);
        assert!(!eval_flag.passed);
        assert_eq!(eval_flag.violations, vec![Violation::ForbiddenTextrel]);

        // DF_TEXTREL (0x4) | DF_BIND_NOW (0x8) preserves full RELRO detection too
        let combined = analyze_bytes(&build_textrel_elf(le, false, 0x4 | 0x8)).unwrap();
        assert!(combined.has_textrel);
        assert_eq!(combined.hardening.relro, RelroStatus::Full);
    }
}

#[test]
fn streaming_analyze_file_matches_analyze_bytes_across_valid_corrupt_and_large_padded_elfs() {
    let dir = std::env::temp_dir().join(format!("bincompat_stream_io_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    // 1. Valid fixtures: LE, BE, static, symtab-canary (forces SHT_SYMTAB read), dynsym-canary
    let symtab_canary = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: true,
        e_type: 3,
        has_interp: true,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x6),
        dt_bind_now: true,
        dt_flags: 0,
        dt_flags_1: 0,
        canary_in_dynsym: false,
        canary_in_symtab: true,
    });
    let dynsym_canary = build_synthetic_hardening_elf(SyntheticHardeningOpts {
        le: false,
        e_type: 3,
        has_interp: true,
        has_gnu_relro: true,
        gnu_stack_flags: Some(0x6),
        dt_bind_now: false,
        dt_flags: 0x8,
        dt_flags_1: 0x0800_0000,
        canary_in_dynsym: true,
        canary_in_symtab: false,
    });

    // 2. Multi-MiB padded ELF64 where a 4 MiB SHT_PROGBITS .text payload sits untouched
    let large_padded = {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");
        let s_tag = dynstr.push("GLIBC_2.34");
        let s_sym = dynstr.push("pthread_create");

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1, true); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_libc), true);
        put_i64(&mut dynamic, 0x6fff_fffb, true); // DT_FLAGS_1
        put_u64(&mut dynamic, 0x0800_0001, true); // DF_1_PIE | DF_1_NOW
        put_i64(&mut dynamic, 0, true);
        put_u64(&mut dynamic, 0, true);

        let mut dynsym = Vec::new();
        let mut versym = Vec::new();
        // Null symbol
        dynsym.extend_from_slice(&[0u8; 24]);
        put_u16(&mut versym, 0, true);
        // pthread_create@GLIBC_2.34
        put_u32(&mut dynsym, s_sym, true);
        dynsym.push((1 << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0, true);
        put_u64(&mut dynsym, 0, true);
        put_u64(&mut dynsym, 0, true);
        put_u16(&mut versym, 2, true);

        let mut verneed = Vec::new();
        put_u16(&mut verneed, 1, true);
        put_u16(&mut verneed, 1, true);
        put_u32(&mut verneed, s_libc, true);
        put_u32(&mut verneed, 16, true);
        put_u32(&mut verneed, 0, true);
        put_u32(&mut verneed, 0, true);
        put_u16(&mut verneed, 0, true);
        put_u16(&mut verneed, 2, true);
        put_u32(&mut verneed, s_tag, true);
        put_u32(&mut verneed, 0, true);

        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let payload_len = 4 * 1024 * 1024usize;
        let mut elf = vec![0u8; 64 + 3 * 56];
        let interp_off = elf.len() as u64;
        elf.extend_from_slice(interp);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        // Huge 4 MiB .text payload (SHT_PROGBITS) that streaming I/O skips entirely
        let text_off = elf.len() as u64;
        elf.resize(elf.len() + payload_len, 0x90);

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
        push_shdr(&mut elf, true, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, true, 1, text_off, payload_len as u64, 0, 0); // SHT_PROGBITS .text
        push_shdr(
            &mut elf,
            true,
            3,
            dynstr_off,
            dynstr.bytes.len() as u64,
            0,
            0,
        );
        push_shdr(&mut elf, true, 6, dynamic_off, dynamic.len() as u64, 2, 16);
        push_shdr(&mut elf, true, 11, dynsym_off, dynsym.len() as u64, 2, 24);
        push_shdr(
            &mut elf,
            true,
            0x6fff_ffff,
            versym_off,
            versym.len() as u64,
            4,
            2,
        );
        push_shdr(
            &mut elf,
            true,
            0x6fff_fffe,
            verneed_off,
            verneed.len() as u64,
            2,
            0,
        );

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 62, true);
        put_u32(&mut ehdr, 1, true);
        put_u64(&mut ehdr, 0x1000, true);
        put_u64(&mut ehdr, 64, true);
        put_u64(&mut ehdr, shoff, true);
        put_u32(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 56, true);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 7, true);
        put_u16(&mut ehdr, 0, true);
        elf[0..64].copy_from_slice(&ehdr);

        let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, off: u64, filesz: u64| {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, p_type, true);
            put_u32(&mut ph, p_flags, true);
            put_u64(&mut ph, off, true);
            put_u64(&mut ph, 0, true);
            put_u64(&mut ph, 0, true);
            put_u64(&mut ph, filesz, true);
            put_u64(&mut ph, filesz, true);
            put_u64(&mut ph, 8, true);
            let start = 64 + slot * 56;
            elf[start..start + 56].copy_from_slice(&ph);
        };
        write_phdr(0, 3, 4, interp_off, interp.len() as u64);
        write_phdr(1, 0x6474_e552, 4, 0, 0);
        write_phdr(2, 0x6474_e551, 6, 0, 0);
        elf
    };
    assert!(large_padded.len() >= 4 * 1024 * 1024);

    let valid_cases: [(&str, Vec<u8>); 5] = [
        ("dyn_le.elf", build_synthetic_dynamic_elf(true)),
        ("dyn_be.elf", build_synthetic_dynamic_elf(false)),
        ("symtab_canary.elf", symtab_canary),
        ("dynsym_canary.elf", dynsym_canary),
        ("large_4mib.elf", large_padded),
    ];
    for (name, bytes) in &valid_cases {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let from_bytes = analyze_bytes(bytes).unwrap();
        let from_file = analyze_file(&path).unwrap();
        assert_eq!(
            from_file, from_bytes,
            "analyze_file diverged from analyze_bytes on {name}"
        );
    }

    // 3. Corrupt fixtures (including huge u64::MAX section/phdr sizes that must reject before allocating)
    let base = build_synthetic_dynamic_elf(true);
    let shoff = u64::from_le_bytes(base[40..48].try_into().unwrap()) as usize;

    let mut huge_dyn_size = base.clone();
    // Section 2 is SHT_DYNAMIC; set sh_size to u64::MAX - 16
    huge_dyn_size[shoff + 2 * 64 + 32..shoff + 2 * 64 + 40]
        .copy_from_slice(&(u64::MAX - 16).to_le_bytes());

    let mut huge_shnum = base.clone();
    huge_shnum[60..62].copy_from_slice(&0u16.to_le_bytes());
    huge_shnum[shoff + 32..shoff + 40].copy_from_slice(&1_000_000_000u64.to_le_bytes());

    let mut huge_interp = base.clone();
    // Phdr 0 is PT_INTERP at offset 64; p_filesz is at +32
    huge_interp[64 + 32..64 + 40].copy_from_slice(&(1u64 << 50).to_le_bytes());

    let mut bad_magic = base.clone();
    bad_magic[0] = 0;

    let mut elf32 = base.clone();
    elf32[4] = 1;

    let mut bad_endian = base.clone();
    bad_endian[5] = 9;

    let mut bad_dyn_entsize = base.clone();
    bad_dyn_entsize[shoff + 2 * 64 + 56..shoff + 2 * 64 + 64].copy_from_slice(&24u64.to_le_bytes());

    let corrupt_cases: [(&str, Vec<u8>); 9] = [
        ("empty.elf", Vec::new()),
        ("short.elf", base[..32].to_vec()),
        ("bad_magic.elf", bad_magic),
        ("elf32.elf", elf32),
        ("bad_endian.elf", bad_endian),
        ("huge_dyn_size.elf", huge_dyn_size),
        ("huge_shnum.elf", huge_shnum),
        ("huge_interp.elf", huge_interp),
        ("bad_dyn_entsize.elf", bad_dyn_entsize),
    ];
    for (name, bytes) in &corrupt_cases {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let err_bytes = analyze_bytes(bytes).unwrap_err();
        let err_file = analyze_file(&path).unwrap_err();
        assert_eq!(
            std::mem::discriminant(&err_file),
            std::mem::discriminant(&err_bytes),
            "error variant mismatch on {name}: file={err_file:?} vs bytes={err_bytes:?}"
        );
        assert_eq!(
            err_file.to_string(),
            err_bytes.to_string(),
            "error message mismatch on {name}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[derive(Clone, Copy)]
enum HashKind {
    SysV,
    GnuWithExports,
    GnuEmptyBuckets,
}

fn build_stripped_pt_dynamic_elf(le: bool, hash_kind: HashKind) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_libz = dynstr.push("libz.so.1");
    let s_rp1 = dynstr.push("$ORIGIN/lib");
    let s_rp2 = dynstr.push("/opt/vendor/lib");
    let s_glibc_238 = dynstr.push("GLIBC_2.38");
    let s_relr_tag = dynstr.push("GLIBC_ABI_DT_RELR");
    let s_zlib_12 = dynstr.push("ZLIB_1.2.0");
    let s_sym_strtol = dynstr.push("__isoc23_strtol");
    let s_sym_canary = dynstr.push("__stack_chk_fail");
    let s_sym_memcpy = dynstr.push("__memcpy_chk");
    let s_sym_deflate = dynstr.push("deflateInit_");
    let s_sym_export = dynstr.push("app_exported_entry");

    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name, le);
        buf.push(info);
        buf.push(0);
        put_u16(buf, shndx, le);
        put_u64(buf, 0, le);
        put_u64(buf, 0, le);
    };

    // 0: null, 1..=4: undefined imports, optional 5: defined export (for GnuWithExports)
    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    push_sym(&mut dynsym, 0, 0, 0);
    put_u16(&mut versym, 0, le);
    push_sym(&mut dynsym, s_sym_strtol, (1 << 4) | 2, 0);
    put_u16(&mut versym, 2, le);
    push_sym(&mut dynsym, s_sym_canary, (1 << 4) | 2, 0);
    put_u16(&mut versym, 2, le);
    push_sym(&mut dynsym, s_sym_memcpy, (1 << 4) | 2, 0);
    put_u16(&mut versym, 2, le);
    push_sym(&mut dynsym, s_sym_deflate, (1 << 4) | 2, 0);
    put_u16(&mut versym, 4, le);
    if matches!(hash_kind, HashKind::GnuWithExports) {
        push_sym(&mut dynsym, s_sym_export, (1 << 4) | 2, 1); // defined
        put_u16(&mut versym, 1, le);
    }
    let sym_count = (dynsym.len() / 24) as u32;

    // Verneed: 2 libraries (libc.so.6 with GLIBC_2.38 [2] + GLIBC_ABI_DT_RELR [3], libz.so.1 with ZLIB_1.2.0 [4])
    let mut verneed = Vec::new();
    // Verneed 0: libc.so.6 (16 + 2*16 = 48 bytes total, vn_next = 48)
    put_u16(&mut verneed, 1, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_libc, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 48, le);
    // Vernaux 0: GLIBC_2.38 (idx 2)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_glibc_238, le);
    put_u32(&mut verneed, 16, le);
    // Vernaux 1: GLIBC_ABI_DT_RELR (idx 3)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 3, le);
    put_u32(&mut verneed, s_relr_tag, le);
    put_u32(&mut verneed, 0, le);
    // Verneed 1: libz.so.1
    put_u16(&mut verneed, 1, le);
    put_u16(&mut verneed, 1, le);
    put_u32(&mut verneed, s_libz, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 0, le);
    // Vernaux 0: ZLIB_1.2.0 (idx 4)
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 4, le);
    put_u32(&mut verneed, s_zlib_12, le);
    put_u32(&mut verneed, 0, le);

    let mut hash_bytes = Vec::new();
    match hash_kind {
        HashKind::SysV => {
            put_u32(&mut hash_bytes, 1, le); // nbucket
            put_u32(&mut hash_bytes, sym_count, le); // nchain == dynsym count
            put_u32(&mut hash_bytes, 0, le); // bucket[0]
            for _ in 0..sym_count {
                put_u32(&mut hash_bytes, 0, le);
            }
        }
        HashKind::GnuWithExports => {
            // nbuckets=2, symoffset=5, bloom_size=1, bloom_shift=6
            put_u32(&mut hash_bytes, 2, le);
            put_u32(&mut hash_bytes, 5, le);
            put_u32(&mut hash_bytes, 1, le);
            put_u32(&mut hash_bytes, 6, le);
            put_u64(&mut hash_bytes, 0, le); // bloom[0]
            put_u32(&mut hash_bytes, 0, le); // bucket[0] empty
            put_u32(&mut hash_bytes, 5, le); // bucket[1] -> sym 5
            put_u32(&mut hash_bytes, 0xabcd_0001, le); // chain[0] LSB=1 (terminates at sym 5 -> count 6)
        }
        HashKind::GnuEmptyBuckets => {
            // nbuckets=1, symoffset=5 (all 5 entries unhashed), bloom_size=1, bloom_shift=6
            put_u32(&mut hash_bytes, 1, le);
            put_u32(&mut hash_bytes, sym_count, le);
            put_u32(&mut hash_bytes, 1, le);
            put_u32(&mut hash_bytes, 6, le);
            put_u64(&mut hash_bytes, 0, le); // bloom[0]
            put_u32(&mut hash_bytes, 0, le); // bucket[0] empty -> count = symoffset
        }
    }

    // Layout: 64-byte Ehdr + 6 Phdrs (2 PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_RELRO, PT_GNU_STACK)
    // Load 0: p_vaddr = 0x40_0000, p_offset = 0 (contains Ehdr, Phdrs, interp, dynstr, dynsym, versym, verneed, hash)
    // Load 1: p_vaddr = 0x60_0000, p_offset = dyn_off (contains PT_DYNAMIC in a separate load segment)
    const BASE_VADDR: u64 = 0x40_0000;
    const DATA_VADDR: u64 = 0x60_0000;
    let phdr_count = 6u16;
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";

    let mut elf = vec![0u8; 64 + usize::from(phdr_count) * 56];
    let interp_off = elf.len() as u64;
    elf.extend_from_slice(interp);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynsym_off = elf.len() as u64;
    elf.extend_from_slice(&dynsym);
    let versym_off = elf.len() as u64;
    elf.extend_from_slice(&versym);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let verneed_off = elf.len() as u64;
    elf.extend_from_slice(&verneed);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let hash_off = elf.len() as u64;
    elf.extend_from_slice(&hash_bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let load0_filesz = elf.len() as u64;

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, le); // DT_NEEDED libc
    put_u64(&mut dynamic, u64::from(s_libc), le);
    put_i64(&mut dynamic, 1, le); // DT_NEEDED libz
    put_u64(&mut dynamic, u64::from(s_libz), le);
    put_i64(&mut dynamic, 29, le); // DT_RUNPATH #1
    put_u64(&mut dynamic, u64::from(s_rp1), le);
    put_i64(&mut dynamic, 29, le); // DT_RUNPATH #2 (concatenated with ':')
    put_u64(&mut dynamic, u64::from(s_rp2), le);
    put_i64(&mut dynamic, 5, le); // DT_STRTAB
    put_u64(&mut dynamic, BASE_VADDR + dynstr_off, le);
    put_i64(&mut dynamic, 10, le); // DT_STRSZ
    put_u64(&mut dynamic, dynstr.bytes.len() as u64, le);
    put_i64(&mut dynamic, 6, le); // DT_SYMTAB
    put_u64(&mut dynamic, BASE_VADDR + dynsym_off, le);
    put_i64(&mut dynamic, 11, le); // DT_SYMENT
    put_u64(&mut dynamic, 24, le);
    match hash_kind {
        HashKind::SysV => {
            put_i64(&mut dynamic, 4, le); // DT_HASH
            put_u64(&mut dynamic, BASE_VADDR + hash_off, le);
        }
        HashKind::GnuWithExports | HashKind::GnuEmptyBuckets => {
            put_i64(&mut dynamic, 0x6fff_fef5, le); // DT_GNU_HASH
            put_u64(&mut dynamic, BASE_VADDR + hash_off, le);
        }
    }
    put_i64(&mut dynamic, 0x6fff_fff0, le); // DT_VERSYM
    put_u64(&mut dynamic, BASE_VADDR + versym_off, le);
    put_i64(&mut dynamic, 0x6fff_fffe, le); // DT_VERNEED
    put_u64(&mut dynamic, BASE_VADDR + verneed_off, le);
    put_i64(&mut dynamic, 0x6fff_ffff, le); // DT_VERNEEDNUM
    put_u64(&mut dynamic, 2, le);
    put_i64(&mut dynamic, 22, le); // DT_TEXTREL
    put_u64(&mut dynamic, 0, le);
    put_i64(&mut dynamic, 36, le); // DT_RELR
    put_u64(&mut dynamic, BASE_VADDR + 0x100, le);
    put_i64(&mut dynamic, 0x6fff_fffb, le); // DT_FLAGS_1 = DF_1_PIE | DF_1_NOW
    put_u64(&mut dynamic, 0x0800_0001, le);
    put_i64(&mut dynamic, 0, le); // DT_NULL
    put_u64(&mut dynamic, 0, le);

    let dyn_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);
    let dyn_filesz = dynamic.len() as u64;

    // Ehdr with e_shoff = 0, e_shnum = 0 (section headers completely stripped!)
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le); // ET_DYN
    put_u16(&mut ehdr, 62, le); // x86-64
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, BASE_VADDR + 0x200, le);
    put_u64(&mut ehdr, 64, le); // e_phoff
    put_u64(&mut ehdr, 0, le); // e_shoff == 0
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, phdr_count, le);
    put_u16(&mut ehdr, 0, le); // e_shentsize == 0
    put_u16(&mut ehdr, 0, le); // e_shnum == 0
    put_u16(&mut ehdr, 0, le);
    elf[0..64].copy_from_slice(&ehdr);

    let mut write_phdr =
        |slot: usize, p_type: u32, p_flags: u32, off: u64, vaddr: u64, filesz: u64| {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, p_type, le);
            put_u32(&mut ph, p_flags, le);
            put_u64(&mut ph, off, le);
            put_u64(&mut ph, vaddr, le);
            put_u64(&mut ph, vaddr, le);
            put_u64(&mut ph, filesz, le);
            put_u64(&mut ph, filesz, le);
            put_u64(&mut ph, 8, le);
            let start = 64 + slot * 56;
            elf[start..start + 56].copy_from_slice(&ph);
        };
    write_phdr(0, 1, 5, 0, BASE_VADDR, load0_filesz); // PT_LOAD 0
    write_phdr(1, 1, 6, dyn_off, DATA_VADDR, dyn_filesz); // PT_LOAD 1
    write_phdr(2, 2, 6, dyn_off, DATA_VADDR, dyn_filesz); // PT_DYNAMIC
    write_phdr(
        3,
        3,
        4,
        interp_off,
        BASE_VADDR + interp_off,
        interp.len() as u64,
    ); // PT_INTERP
    write_phdr(4, 0x6474_e552, 4, dyn_off, DATA_VADDR, dyn_filesz); // PT_GNU_RELRO
    write_phdr(5, 0x6474_e551, 6, 0, 0, 0); // PT_GNU_STACK (RW, NX enabled)

    elf
}

#[test]
fn parses_section_header_stripped_elf_via_pt_dynamic_with_sysv_and_gnu_hash() {
    let dir = std::env::temp_dir().join(format!("bincompat_pt_dyn_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    for le in [true, false] {
        for (tag, kind, expected_syms) in [
            ("sysv", HashKind::SysV, 5usize),
            ("gnu_exports", HashKind::GnuWithExports, 6usize),
            ("gnu_empty", HashKind::GnuEmptyBuckets, 5usize),
        ] {
            let bytes = build_stripped_pt_dynamic_elf(le, kind);
            let from_bytes = analyze_bytes(&bytes).expect("stripped PT_DYNAMIC ELF should parse");

            let path = dir.join(format!(
                "stripped_{tag}_{}.elf",
                if le { "le" } else { "be" }
            ));
            fs::write(&path, &bytes).unwrap();
            let from_file = analyze_file(&path).unwrap();
            assert_eq!(
                from_file, from_bytes,
                "streaming analyze_file must match analyze_bytes for stripped {tag}"
            );

            assert!(from_bytes.is_dynamic);
            assert_eq!(
                from_bytes.interpreter.as_deref(),
                Some("/lib64/ld-linux-x86-64.so.2")
            );
            assert_eq!(from_bytes.needed, vec!["libc.so.6", "libz.so.1"]);
            assert_eq!(
                from_bytes.runpath.as_deref(),
                Some("$ORIGIN/lib:/opt/vendor/lib")
            );
            assert_eq!(from_bytes.hardening.pie, PieStatus::Pie);
            assert_eq!(from_bytes.hardening.relro, RelroStatus::Full);
            assert_eq!(from_bytes.hardening.nx, NxStatus::Enabled);
            assert!(from_bytes.hardening.stack_canary);
            assert!(from_bytes.has_textrel);
            assert!(from_bytes.has_dt_relr);
            assert_eq!(from_bytes.fortified_symbols, vec!["__memcpy_chk"]);
            assert_eq!(from_bytes.dynsym_count, expected_syms);
            assert_eq!(
                from_bytes.max_versions.get("GLIBC"),
                Some(&Version::parse("2.38").unwrap())
            );
            assert_eq!(
                from_bytes.max_versions.get("ZLIB"),
                Some(&Version::parse("1.2.0").unwrap())
            );
            assert_eq!(from_bytes.abi_tags.len(), 1);
            assert_eq!(from_bytes.abi_tags[0].tag, "GLIBC_ABI_DT_RELR");

            let glibc_req = from_bytes
                .requirements
                .iter()
                .find(|r| r.raw_tag == "GLIBC_2.38")
                .expect("GLIBC_2.38 requirement");
            let sym_names: Vec<&str> = glibc_req.symbols.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(
                sym_names,
                vec!["__isoc23_strtol", "__memcpy_chk", "__stack_chk_fail"]
            );
        }
    }

    // Malformed/truncated PT_DYNAMIC inputs never panic, hang, or OOM
    let valid_gnu = build_stripped_pt_dynamic_elf(true, HashKind::GnuWithExports);
    for len in 0..valid_gnu.len() {
        let _ = analyze_bytes(&valid_gnu[..len]);
    }

    // Unterminated DT_GNU_HASH chain (clear LSB on chain[0]) returns CorruptSection instead of looping
    let mut unterminated_gnu = valid_gnu.clone();
    let needle = 0xabcd_0001u32.to_le_bytes();
    let pos = unterminated_gnu
        .windows(4)
        .position(|w| w == needle)
        .expect("find DT_GNU_HASH chain word");
    unterminated_gnu[pos..pos + 4].copy_from_slice(&0xabcd_0000u32.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&unterminated_gnu).unwrap_err(),
        BincompatError::CorruptSection(_)
    ));

    // Huge PT_DYNAMIC p_filesz returns CorruptDynamic cleanly
    let mut huge_pt_dyn = valid_gnu.clone();
    let pt_dyn_phdr = 64 + 2 * 56;
    huge_pt_dyn[pt_dyn_phdr + 32..pt_dyn_phdr + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&huge_pt_dyn).unwrap_err(),
        BincompatError::CorruptDynamic(_)
    ));

    // Out-of-bounds DT_STRTAB vaddr returns CorruptDynamic cleanly
    let mut bad_strtab = valid_gnu.clone();
    let dyn_off = u64::from_le_bytes(
        bad_strtab[pt_dyn_phdr + 8..pt_dyn_phdr + 16]
            .try_into()
            .unwrap(),
    ) as usize;
    let dyn_len = u64::from_le_bytes(
        bad_strtab[pt_dyn_phdr + 32..pt_dyn_phdr + 40]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut off = dyn_off;
    while off < dyn_off + dyn_len {
        let tag = i64::from_le_bytes(bad_strtab[off..off + 8].try_into().unwrap());
        if tag == 5 {
            bad_strtab[off + 8..off + 16].copy_from_slice(&0xdead_beef_0000u64.to_le_bytes());
        }
        off += 16;
    }
    assert!(matches!(
        analyze_bytes(&bad_strtab).unwrap_err(),
        BincompatError::CorruptDynamic(_)
    ));

    // Huge DT_VERNEEDNUM returns CorruptVerneed without hanging or OOM
    let mut huge_vn = valid_gnu.clone();
    let mut off = dyn_off;
    while off < dyn_off + dyn_len {
        let tag = i64::from_le_bytes(huge_vn[off..off + 8].try_into().unwrap());
        if tag == 0x6fff_ffff {
            huge_vn[off + 8..off + 16].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        }
        off += 16;
    }
    assert!(matches!(
        analyze_bytes(&huge_vn).unwrap_err(),
        BincompatError::CorruptVerneed(_)
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concatenates_multiple_dt_rpath_and_dt_runpath_entries_in_order() {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_r1 = dynstr.push("/opt/r1");
    let s_empty = dynstr.push("");
    let s_r2 = dynstr.push("/opt/r2");
    let s_rp1 = dynstr.push("$ORIGIN/lib");
    let s_rp2 = dynstr.push("/opt/a");
    let s_rp3 = dynstr.push("/opt/b");

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, true);
    put_u64(&mut dynamic, u64::from(s_libc), true);
    for r in [s_r1, s_empty, s_r2] {
        put_i64(&mut dynamic, 15, true); // DT_RPATH
        put_u64(&mut dynamic, u64::from(r), true);
    }
    for rp in [s_rp1, s_rp2, s_rp3] {
        put_i64(&mut dynamic, 29, true); // DT_RUNPATH
        put_u64(&mut dynamic, u64::from(rp), true);
    }
    put_i64(&mut dynamic, 0, true);
    put_u64(&mut dynamic, 0, true);

    let mut elf = vec![0u8; 64];
    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynamic_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);

    let shoff = elf.len() as u64;
    push_shdr(&mut elf, true, 0, 0, 0, 0, 0);
    push_shdr(
        &mut elf,
        true,
        3,
        dynstr_off,
        dynstr.bytes.len() as u64,
        0,
        0,
    );
    push_shdr(&mut elf, true, 6, dynamic_off, dynamic.len() as u64, 1, 16);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, true);
    put_u16(&mut ehdr, 62, true);
    put_u32(&mut ehdr, 1, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, shoff, true);
    put_u32(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 56, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 3, true);
    put_u16(&mut ehdr, 0, true);
    elf[0..64].copy_from_slice(&ehdr);

    let report = analyze_bytes(&elf).unwrap();
    assert_eq!(report.rpath.as_deref(), Some("/opt/r1:/opt/r2"));
    assert_eq!(report.runpath.as_deref(), Some("$ORIGIN/lib:/opt/a:/opt/b"));
}

fn build_gnu_property_note_bytes(le: bool, items: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut desc = Vec::new();
    for (pr_type, data) in items {
        put_u32(&mut desc, *pr_type, le);
        put_u32(&mut desc, u32::try_from(data.len()).unwrap(), le);
        desc.extend_from_slice(data);
        while desc.len() % 8 != 0 {
            desc.push(0);
        }
    }
    let mut note = Vec::new();
    put_u32(&mut note, 4, le); // n_namesz = "GNU\0"
    put_u32(&mut note, u32::try_from(desc.len()).unwrap(), le);
    put_u32(&mut note, 5, le); // NT_GNU_PROPERTY_TYPE_0
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&desc);
    note
}

fn u32_bytes(v: u32, le: bool) -> Vec<u8> {
    if le {
        v.to_le_bytes().to_vec()
    } else {
        v.to_be_bytes().to_vec()
    }
}

fn build_pt_gnu_property_elf(le: bool, e_machine: u16, note_bytes: &[u8], p_align: u64) -> Vec<u8> {
    let mut elf = vec![0u8; 64 + 56];
    let note_off = elf.len() as u64;
    elf.extend_from_slice(note_bytes);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le); // ET_DYN
    put_u16(&mut ehdr, e_machine, le);
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0x1000, le);
    put_u64(&mut ehdr, 64, le); // e_phoff
    put_u64(&mut ehdr, 0, le); // e_shoff (stripped sections; PT_GNU_PROPERTY works without shdrs)
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 1, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 0, le);
    elf[0..64].copy_from_slice(&ehdr);

    let mut ph = Vec::with_capacity(56);
    put_u32(&mut ph, 0x6474_e553, le); // PT_GNU_PROPERTY
    put_u32(&mut ph, 4, le); // PF_R
    put_u64(&mut ph, note_off, le);
    put_u64(&mut ph, note_off, le);
    put_u64(&mut ph, note_off, le);
    put_u64(&mut ph, note_bytes.len() as u64, le);
    put_u64(&mut ph, note_bytes.len() as u64, le);
    put_u64(&mut ph, p_align, le);
    elf[64..120].copy_from_slice(&ph);
    elf
}

fn push_named_shdr(
    buf: &mut Vec<u8>,
    le: bool,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    put_u32(buf, sh_name, le);
    put_u32(buf, sh_type, le);
    put_u64(buf, 0, le);
    put_u64(buf, 0, le);
    put_u64(buf, sh_offset, le);
    put_u64(buf, sh_size, le);
    put_u32(buf, 0, le);
    put_u32(buf, 0, le);
    put_u64(buf, sh_addralign, le);
    put_u64(buf, 0, le);
}

#[test]
fn parses_gnu_property_notes_across_endianness_pt_and_sht_note_fallback() {
    let dir = std::env::temp_dir().join(format!("bincompat_gnu_prop_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    for le in [true, false] {
        // 1. x86-64 PT_GNU_PROPERTY with CET (IBT + SHSTK), x86-64-v3 ISA note, plus
        //    zero-byte and 8-byte unknown GNU properties interleaved to test alignment.
        let x86_note = build_gnu_property_note_bytes(
            le,
            &[
                (2, vec![]),                       // GNU_PROPERTY_NO_COPY_ON_PROTECTED (0 bytes)
                (0xc000_0002, u32_bytes(0x3, le)), // X86_FEATURE_1_AND: IBT | SHSTK
                (1, vec![0x10; 8]),                // GNU_PROPERTY_STACK_SIZE (8 bytes)
                (0xc000_8002, u32_bytes(0x7, le)), // X86_ISA_1_NEEDED: v1 | v2 | v3
            ],
        );
        let x86_elf = build_pt_gnu_property_elf(le, 62, &x86_note, 8);
        let x86_report = analyze_bytes(&x86_elf).unwrap();
        assert_eq!(x86_report.machine, "x86-64");
        assert_eq!(
            x86_report.gnu_properties,
            GnuProperties {
                cet_ibt: true,
                cet_shstk: true,
                aarch64_bti: false,
                aarch64_pac: false,
                x86_isa_needed: Some(0x7),
            }
        );
        assert!(x86_report.gnu_properties.has_cet());
        assert_eq!(x86_report.gnu_properties.x86_isa_level(), Some(3));
        assert!(!x86_report.gnu_properties.is_empty());

        // Verify streaming analyze_file produces identical GnuProperties.
        let x86_path = dir.join(format!("x86_pt_{le}.elf"));
        fs::write(&x86_path, &x86_elf).unwrap();
        assert_eq!(analyze_file(&x86_path).unwrap(), x86_report);

        // 2. AArch64 PT_GNU_PROPERTY with BTI + PAC.
        let arm_note = build_gnu_property_note_bytes(le, &[(0xc000_0000, u32_bytes(0x3, le))]);
        let arm_elf = build_pt_gnu_property_elf(le, 183, &arm_note, 8);
        let arm_report = analyze_bytes(&arm_elf).unwrap();
        assert_eq!(arm_report.machine, "aarch64");
        assert_eq!(
            arm_report.gnu_properties,
            GnuProperties {
                cet_ibt: false,
                cet_shstk: false,
                aarch64_bti: true,
                aarch64_pac: true,
                x86_isa_needed: None,
            }
        );
        assert_eq!(arm_report.gnu_properties.x86_isa_level(), None);

        // 3. ET_REL object file without program headers: fallback to SHT_NOTE (.note.gnu.property)
        //    alongside an unrelated .note.ABI-tag SHT_NOTE section.
        let mut abi_note = Vec::new();
        put_u32(&mut abi_note, 4, le);
        put_u32(&mut abi_note, 16, le);
        put_u32(&mut abi_note, 1, le); // NT_GNU_ABI_TAG
        abi_note.extend_from_slice(b"GNU\0");
        abi_note.extend_from_slice(&[0u8; 16]);

        let rel_prop_note = build_gnu_property_note_bytes(
            le,
            &[
                (0xc000_0002, u32_bytes(0x1, le)), // IBT only (no SHSTK)
                (0xc000_8002, u32_bytes(0xf, le)), // x86-64-v4
            ],
        );

        let mut shstr = StrTab::new();
        let n_shstrtab = shstr.push(".shstrtab");
        let n_abi = shstr.push(".note.ABI-tag");
        let n_prop = shstr.push(".note.gnu.property");

        let mut rel_elf = vec![0u8; 64];
        let shstr_off = rel_elf.len() as u64;
        rel_elf.extend_from_slice(&shstr.bytes);
        while rel_elf.len() % 8 != 0 {
            rel_elf.push(0);
        }
        let abi_off = rel_elf.len() as u64;
        rel_elf.extend_from_slice(&abi_note);
        while rel_elf.len() % 8 != 0 {
            rel_elf.push(0);
        }
        let prop_off = rel_elf.len() as u64;
        rel_elf.extend_from_slice(&rel_prop_note);

        let shoff = rel_elf.len() as u64;
        push_named_shdr(&mut rel_elf, le, 0, 0, 0, 0, 0);
        push_named_shdr(
            &mut rel_elf,
            le,
            n_shstrtab,
            3,
            shstr_off,
            shstr.bytes.len() as u64,
            1,
        );
        push_named_shdr(
            &mut rel_elf,
            le,
            n_abi,
            7,
            abi_off,
            abi_note.len() as u64,
            4,
        );
        push_named_shdr(
            &mut rel_elf,
            le,
            n_prop,
            7,
            prop_off,
            rel_prop_note.len() as u64,
            8,
        );

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 1, le); // ET_REL
        put_u16(&mut ehdr, 62, le);
        put_u32(&mut ehdr, 1, le);
        put_u64(&mut ehdr, 0, le);
        put_u64(&mut ehdr, 0, le); // no phdrs
        put_u64(&mut ehdr, shoff, le);
        put_u32(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 56, le);
        put_u16(&mut ehdr, 0, le);
        put_u16(&mut ehdr, 64, le);
        put_u16(&mut ehdr, 4, le);
        put_u16(&mut ehdr, 1, le); // e_shstrndx = 1 (.shstrtab)
        rel_elf[0..64].copy_from_slice(&ehdr);

        let rel_report = analyze_bytes(&rel_elf).unwrap();
        assert_eq!(rel_report.elf_type, "ET_REL");
        assert!(rel_report.gnu_properties.cet_ibt);
        assert!(!rel_report.gnu_properties.cet_shstk);
        assert!(!rel_report.gnu_properties.has_cet());
        assert_eq!(rel_report.gnu_properties.x86_isa_needed, Some(0xf));
        assert_eq!(rel_report.gnu_properties.x86_isa_level(), Some(4));

        // 4. SHT_NOTE fallback without .shstrtab (e_shstrndx == 0): matches GNU\0 + type 5.
        let mut no_shstr_rel = rel_elf.clone();
        no_shstr_rel[62..64].copy_from_slice(&0u16.to_le_bytes());
        let no_shstr_report = analyze_bytes(&no_shstr_rel).unwrap();
        assert_eq!(no_shstr_report.gnu_properties, rel_report.gnu_properties);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_malformed_truncated_and_misaligned_gnu_property_notes_without_panicking() {
    // 1. Truncated note header (<12 bytes) in PT_GNU_PROPERTY
    let short_hdr = build_pt_gnu_property_elf(true, 62, &[1, 2, 3, 4], 8);
    assert!(matches!(
        analyze_bytes(&short_hdr),
        Err(BincompatError::CorruptSection(_))
    ));

    // 2. PT_GNU_PROPERTY p_filesz extending past EOF
    let mut oob = build_pt_gnu_property_elf(true, 62, &[0u8; 16], 8);
    oob[64 + 32..64 + 40].copy_from_slice(&4096u64.to_le_bytes());
    assert!(matches!(
        analyze_bytes(&oob),
        Err(BincompatError::CorruptSection(_))
    ));

    // 3. Malicious huge n_namesz / n_descsz (overflow/bounds check)
    let mut huge_namesz = Vec::new();
    put_u32(&mut huge_namesz, u32::MAX, true);
    put_u32(&mut huge_namesz, 16, true);
    put_u32(&mut huge_namesz, 5, true);
    let huge_name_elf = build_pt_gnu_property_elf(true, 62, &huge_namesz, 8);
    assert!(matches!(
        analyze_bytes(&huge_name_elf),
        Err(BincompatError::CorruptSection(_))
    ));

    let mut huge_descsz = Vec::new();
    put_u32(&mut huge_descsz, 4, true);
    put_u32(&mut huge_descsz, u32::MAX, true);
    put_u32(&mut huge_descsz, 5, true);
    huge_descsz.extend_from_slice(b"GNU\0");
    let huge_desc_elf = build_pt_gnu_property_elf(true, 62, &huge_descsz, 8);
    assert!(matches!(
        analyze_bytes(&huge_desc_elf),
        Err(BincompatError::CorruptSection(_))
    ));

    // 4. Truncated property item header (<8 bytes) inside descriptor
    let mut trunc_item = Vec::new();
    put_u32(&mut trunc_item, 4, true);
    put_u32(&mut trunc_item, 4, true);
    put_u32(&mut trunc_item, 5, true);
    trunc_item.extend_from_slice(b"GNU\0");
    trunc_item.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    let trunc_item_elf = build_pt_gnu_property_elf(true, 62, &trunc_item, 8);
    assert!(matches!(
        analyze_bytes(&trunc_item_elf),
        Err(BincompatError::CorruptSection(_))
    ));

    // 5. pr_datasz exceeding descriptor bounds
    let mut oob_prop = Vec::new();
    put_u32(&mut oob_prop, 4, true);
    put_u32(&mut oob_prop, 16, true);
    put_u32(&mut oob_prop, 5, true);
    oob_prop.extend_from_slice(b"GNU\0");
    put_u32(&mut oob_prop, 0xc000_0002, true);
    put_u32(&mut oob_prop, 64, true); // exceeds 16-byte descriptor
    oob_prop.extend_from_slice(&[0u8; 8]);
    let oob_prop_elf = build_pt_gnu_property_elf(true, 62, &oob_prop, 8);
    assert!(matches!(
        analyze_bytes(&oob_prop_elf),
        Err(BincompatError::CorruptSection(_))
    ));

    // 6. Misaligned property item end (pr_datasz = 4 needs 16 aligned bytes, only 12 present)
    let mut misaligned = Vec::new();
    put_u32(&mut misaligned, 4, true);
    put_u32(&mut misaligned, 12, true);
    put_u32(&mut misaligned, 5, true);
    misaligned.extend_from_slice(b"GNU\0");
    put_u32(&mut misaligned, 0xc000_0002, true);
    put_u32(&mut misaligned, 4, true);
    put_u32(&mut misaligned, 3, true);
    let misaligned_elf = build_pt_gnu_property_elf(true, 62, &misaligned, 8);
    assert!(matches!(
        analyze_bytes(&misaligned_elf),
        Err(BincompatError::CorruptSection(_))
    ));

    // 7. Corrupt .note.gnu.property SHT_NOTE section (no PT_GNU_PROPERTY) returns CorruptSection
    let mut shstr = StrTab::new();
    let n_shstrtab = shstr.push(".shstrtab");
    let n_prop = shstr.push(".note.gnu.property");
    let mut bad_rel = vec![0u8; 64];
    let shstr_off = bad_rel.len() as u64;
    bad_rel.extend_from_slice(&shstr.bytes);
    while bad_rel.len() % 8 != 0 {
        bad_rel.push(0);
    }
    let prop_off = bad_rel.len() as u64;
    bad_rel.extend_from_slice(&[0xff; 6]); // truncated note header
    while bad_rel.len() % 8 != 0 {
        bad_rel.push(0);
    }
    let shoff = bad_rel.len() as u64;
    push_named_shdr(&mut bad_rel, true, 0, 0, 0, 0, 0);
    push_named_shdr(
        &mut bad_rel,
        true,
        n_shstrtab,
        3,
        shstr_off,
        shstr.bytes.len() as u64,
        1,
    );
    push_named_shdr(&mut bad_rel, true, n_prop, 7, prop_off, 6, 8);
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 1, true);
    put_u16(&mut ehdr, 62, true);
    put_u32(&mut ehdr, 1, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, shoff, true);
    put_u32(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 56, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 3, true);
    put_u16(&mut ehdr, 1, true);
    bad_rel[0..64].copy_from_slice(&ehdr);
    assert!(matches!(
        analyze_bytes(&bad_rel),
        Err(BincompatError::CorruptSection(_))
    ));

    // 8. Byte-by-byte truncation of a valid PT_GNU_PROPERTY binary never panics
    let valid_note = build_gnu_property_note_bytes(
        true,
        &[
            (0xc000_0002, u32_bytes(0x3, true)),
            (0xc000_8002, u32_bytes(0x7, true)),
        ],
    );
    let valid_elf = build_pt_gnu_property_elf(true, 62, &valid_note, 8);
    for len in 0..valid_elf.len() {
        let _ = analyze_bytes(&valid_elf[..len]);
    }
}

#[test]
fn analyze_options_and_try_analyze_match_across_large_dynstr_and_stripped_elfs() {
    let dir = std::env::temp_dir().join(format!("bincompat_perf_equiv_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Build a large ELF64 (>24 KiB, spanning past the 16 KiB head cache) with
    //    200 undefined versioned symbols, fortified imports, and a stack canary.
    let large_dynsym_elf = {
        let mut strtab = StrTab::new();
        let s_libc = strtab.push("libc.so.6");
        let s_glibc_234 = strtab.push("GLIBC_2.34");
        let s_glibc_228 = strtab.push("GLIBC_2.28");
        let s_relr = strtab.push("GLIBC_ABI_DT_RELR");
        let s_canary = strtab.push("__stack_chk_fail");
        let s_fortify = strtab.push("__memcpy_chk");
        let mut sym_name_offs = Vec::new();
        for i in 0..200usize {
            sym_name_offs.push(strtab.push(&format!("sym_import_very_long_name_{i:04}")));
        }

        let mut dyn_sec = Vec::new();
        put_i64(&mut dyn_sec, 1, true);
        put_u64(&mut dyn_sec, u64::from(s_libc), true);
        put_i64(&mut dyn_sec, 30, true);
        put_u64(&mut dyn_sec, 0x8, true);
        put_i64(&mut dyn_sec, 0, true);
        put_u64(&mut dyn_sec, 0, true);

        let mut verneed = Vec::new();
        put_u16(&mut verneed, 1, true);
        put_u16(&mut verneed, 3, true);
        put_u32(&mut verneed, s_libc, true);
        put_u32(&mut verneed, 16, true);
        put_u32(&mut verneed, 0, true);
        for (idx, &(tag_off, vna_other, next)) in [
            (s_glibc_234, 2u16, 16u32),
            (s_glibc_228, 3u16, 16u32),
            (s_relr, 4u16, 0u32),
        ]
        .iter()
        .enumerate()
        {
            let _ = idx;
            put_u32(&mut verneed, 0, true);
            put_u16(&mut verneed, 0, true);
            put_u16(&mut verneed, vna_other, true);
            put_u32(&mut verneed, tag_off, true);
            put_u32(&mut verneed, next, true);
        }

        let mut dynsym = vec![0u8; 24];
        let mut versym = Vec::new();
        put_u16(&mut versym, 0, true);

        // Push canary + fortify + 200 symbols (alternating weak/hidden and versions)
        let mut push_sym = |name_off: u32, bind: u8, shndx: u16, vs: u16| {
            put_u32(&mut dynsym, name_off, true);
            dynsym.push((bind << 4) | 2);
            dynsym.push(0);
            put_u16(&mut dynsym, shndx, true);
            put_u64(&mut dynsym, 0, true);
            put_u64(&mut dynsym, 0, true);
            put_u16(&mut versym, vs, true);
        };
        push_sym(s_canary, 1, 0, 2);
        push_sym(s_fortify, 1, 0, 3);
        for (i, &name_off) in sym_name_offs.iter().enumerate() {
            let bind = if i % 5 == 0 { 2 } else { 1 };
            let vs = match i % 3 {
                0 => 2,
                1 => 3 | 0x8000,
                _ => 2,
            };
            push_sym(name_off, bind, 0, vs);
        }

        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let mut elf = vec![0u8; 64 + 3 * 56];
        let interp_off = elf.len() as u64;
        elf.extend_from_slice(interp);
        // Pad past 24 KiB so sections live well beyond the 16 KiB head cache
        elf.resize(28 * 1024, 0x90);
        let strtab_off = elf.len() as u64;
        elf.extend_from_slice(&strtab.bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let dyn_off = elf.len() as u64;
        elf.extend_from_slice(&dyn_sec);
        let dynsym_off = elf.len() as u64;
        elf.extend_from_slice(&dynsym);
        let versym_off = elf.len() as u64;
        elf.extend_from_slice(&versym);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let verneed_off = elf.len() as u64;
        elf.extend_from_slice(&verneed);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let shoff = elf.len() as u64;

        push_shdr(&mut elf, true, 0, 0, 0, 0, 0);
        push_shdr(
            &mut elf,
            true,
            3,
            strtab_off,
            strtab.bytes.len() as u64,
            0,
            0,
        );
        push_shdr(&mut elf, true, 6, dyn_off, dyn_sec.len() as u64, 1, 16);
        push_shdr(&mut elf, true, 11, dynsym_off, dynsym.len() as u64, 1, 24);
        push_shdr(
            &mut elf,
            true,
            0x6fff_ffff,
            versym_off,
            versym.len() as u64,
            3,
            2,
        );
        push_shdr(
            &mut elf,
            true,
            0x6fff_fffe,
            verneed_off,
            verneed.len() as u64,
            1,
            0,
        );

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 62, true);
        put_u32(&mut ehdr, 1, true);
        put_u64(&mut ehdr, 0x1000, true);
        put_u64(&mut ehdr, 64, true);
        put_u64(&mut ehdr, shoff, true);
        put_u32(&mut ehdr, 0, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 56, true);
        put_u16(&mut ehdr, 3, true);
        put_u16(&mut ehdr, 64, true);
        put_u16(&mut ehdr, 6, true);
        put_u16(&mut ehdr, 0, true);
        elf[0..64].copy_from_slice(&ehdr);

        let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, off: u64, filesz: u64| {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, p_type, true);
            put_u32(&mut ph, p_flags, true);
            put_u64(&mut ph, off, true);
            put_u64(&mut ph, 0, true);
            put_u64(&mut ph, 0, true);
            put_u64(&mut ph, filesz, true);
            put_u64(&mut ph, filesz, true);
            put_u64(&mut ph, 8, true);
            let start = 64 + slot * 56;
            elf[start..start + 56].copy_from_slice(&ph);
        };
        write_phdr(0, 3, 4, interp_off, interp.len() as u64);
        write_phdr(1, 0x6474_e552, 4, 0, 0);
        write_phdr(2, 0x6474_e551, 6, 0, 0);
        elf
    };

    let stripped_gnu = build_stripped_pt_dynamic_elf(true, HashKind::GnuWithExports);
    let stripped_sysv = build_stripped_pt_dynamic_elf(false, HashKind::SysV);

    for (name, bytes) in [
        ("large_dynsym.elf", large_dynsym_elf),
        ("stripped_gnu.elf", stripped_gnu),
        ("stripped_sysv_be.elf", stripped_sysv),
    ] {
        let path = dir.join(name);
        fs::write(&path, &bytes).unwrap();
        let from_bytes = analyze_bytes(&bytes).unwrap();
        let from_file = analyze_file(&path).unwrap();
        let from_try = try_analyze_elf64_file(&path, AnalyzeOptions::default())
            .unwrap()
            .expect("valid ELF64 must return Some");
        assert_eq!(from_file, from_bytes, "analyze_file mismatch on {name}");
        assert_eq!(from_try, from_bytes, "try_analyze mismatch on {name}");

        let no_syms = analyze_file_with_options(
            &path,
            AnalyzeOptions {
                include_attributed_symbols: false,
                include_exports: false,
            },
        )
        .unwrap();
        assert_eq!(no_syms.elf_type, from_bytes.elf_type);
        assert_eq!(no_syms.machine, from_bytes.machine);
        assert_eq!(no_syms.endianness, from_bytes.endianness);
        assert_eq!(no_syms.is_dynamic, from_bytes.is_dynamic);
        assert_eq!(no_syms.interpreter, from_bytes.interpreter);
        assert_eq!(no_syms.soname, from_bytes.soname);
        assert_eq!(no_syms.needed, from_bytes.needed);
        assert_eq!(no_syms.rpath, from_bytes.rpath);
        assert_eq!(no_syms.runpath, from_bytes.runpath);
        assert_eq!(no_syms.has_dt_relr, from_bytes.has_dt_relr);
        assert_eq!(no_syms.has_textrel, from_bytes.has_textrel);
        assert_eq!(no_syms.hardening, from_bytes.hardening);
        assert_eq!(no_syms.gnu_properties, from_bytes.gnu_properties);
        assert_eq!(no_syms.fortified_symbols, from_bytes.fortified_symbols);
        assert_eq!(no_syms.dynsym_count, from_bytes.dynsym_count);
        assert_eq!(no_syms.max_versions, from_bytes.max_versions);
        let full_tags: Vec<(&str, &str)> = from_bytes
            .abi_tags
            .iter()
            .map(|t| (t.library.as_str(), t.tag.as_str()))
            .collect();
        let nosym_tags: Vec<(&str, &str)> = no_syms
            .abi_tags
            .iter()
            .map(|t| (t.library.as_str(), t.tag.as_str()))
            .collect();
        assert_eq!(nosym_tags, full_tags);
        assert!(no_syms.requirements.iter().all(|r| r.symbols.is_empty()));
    }

    // 2. Non-ELF, ELF32, tiny, and truncated ELF64 files in try_analyze_elf64_file
    let script_path = dir.join("script.sh");
    fs::write(&script_path, b"#!/bin/sh\necho hi\n").unwrap();
    assert_eq!(
        try_analyze_elf64_file(&script_path, AnalyzeOptions::default()).unwrap(),
        None
    );

    let tiny_path = dir.join("tiny");
    fs::write(&tiny_path, b"ab").unwrap();
    assert_eq!(
        try_analyze_elf64_file(&tiny_path, AnalyzeOptions::default()).unwrap(),
        None
    );

    let elf32_path = dir.join("elf32.bin");
    fs::write(&elf32_path, [0x7f, b'E', b'L', b'F', 1, 1, 1, 0]).unwrap();
    assert_eq!(
        try_analyze_elf64_file(&elf32_path, AnalyzeOptions::default()).unwrap(),
        None
    );

    let trunc_elf64 = dir.join("trunc64.elf");
    fs::write(&trunc_elf64, [0x7f, b'E', b'L', b'F', 2, 1, 1, 0]).unwrap();
    assert!(matches!(
        try_analyze_elf64_file(&trunc_elf64, AnalyzeOptions::default()),
        Err(BincompatError::InvalidElf(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

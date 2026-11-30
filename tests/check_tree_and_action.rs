use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use bincompat::{
    all_rule_ids, check_dependency_tree, render_tree_check, supported_target_ids, OutputFormat,
    Policy, TreeOptions,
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

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

struct ElfSpec<'a> {
    is_pie_exec: bool,
    soname: Option<&'a str>,
    needed: &'a [&'a str],
    rpath: Option<&'a str>,
    runpath: Option<&'a str>,
    glibc_tag: Option<&'a str>,
    glibc_sym: Option<&'a str>,
    full_relro: bool,
    nx: bool,
    canary: bool,
}

impl<'a> ElfSpec<'a> {
    fn hardened_dso() -> Self {
        Self {
            is_pie_exec: false,
            soname: None,
            needed: &[],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            full_relro: true,
            nx: true,
            canary: true,
        }
    }
}

fn build_elf(spec: &ElfSpec<'_>) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let rpath_off = spec.rpath.map(|s| dynstr.push(s));
    let runpath_off = spec.runpath.map(|s| dynstr.push(s));

    let mut verneed_bytes = Vec::new();
    let mut dynsym_bytes = Vec::new();
    let mut versym_bytes = Vec::new();
    dynsym_bytes.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym_bytes, 0);

    if let Some(tag) = spec.glibc_tag {
        let lib_off = dynstr.push("libc.so.6");
        let tag_off = dynstr.push(tag);
        put_u16(&mut verneed_bytes, 1); // vn_version
        put_u16(&mut verneed_bytes, 1); // vn_cnt
        put_u32(&mut verneed_bytes, lib_off); // vn_file
        put_u32(&mut verneed_bytes, 16); // vn_aux
        put_u32(&mut verneed_bytes, 0); // vn_next
        put_u32(&mut verneed_bytes, 0x1234_5678); // vna_hash
        put_u16(&mut verneed_bytes, 0); // vna_flags
        put_u16(&mut verneed_bytes, 2); // vna_other
        put_u32(&mut verneed_bytes, tag_off); // vna_name
        put_u32(&mut verneed_bytes, 0); // vna_next

        let sym_name = spec.glibc_sym.unwrap_or("puts");
        let sym_off = dynstr.push(sym_name);
        put_u32(&mut dynsym_bytes, sym_off);
        dynsym_bytes.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        dynsym_bytes.push(0); // STV_DEFAULT
        put_u16(&mut dynsym_bytes, 0); // SHN_UNDEF
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, 2);
    }

    if spec.canary {
        let canary_off = dynstr.push("__stack_chk_fail");
        put_u32(&mut dynsym_bytes, canary_off);
        dynsym_bytes.push((1 << 4) | 2);
        dynsym_bytes.push(0);
        put_u16(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, 1);
    }

    let mut dynamic_bytes = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic_bytes, 1); // DT_NEEDED
        put_u64(&mut dynamic_bytes, u64::from(*off));
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic_bytes, 14); // DT_SONAME
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic_bytes, 15); // DT_RPATH
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic_bytes, 29); // DT_RUNPATH
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    let mut flags_1: u64 = 0;
    if spec.is_pie_exec {
        flags_1 |= 0x0800_0000; // DF_1_PIE
    }
    if spec.full_relro {
        flags_1 |= 0x0000_0001; // DF_1_NOW
    }
    if flags_1 != 0 {
        put_i64(&mut dynamic_bytes, 0x6fff_fffb); // DT_FLAGS_1
        put_u64(&mut dynamic_bytes, flags_1);
    }
    put_i64(&mut dynamic_bytes, 0); // DT_NULL
    put_u64(&mut dynamic_bytes, 0);

    let mut shstrtab = StrTab::new();
    let sh_dynstr = shstrtab.push(".dynstr");
    let sh_dynsym = shstrtab.push(".dynsym");
    let sh_versym = shstrtab.push(".gnu.version");
    let sh_verneed = shstrtab.push(".gnu.version_r");
    let sh_dynamic = shstrtab.push(".dynamic");
    let sh_shstrtab = shstrtab.push(".shstrtab");

    let phnum: u16 = 3 + u16::from(spec.is_pie_exec) + u16::from(spec.full_relro);
    let phoff = 64usize;
    let payload_start = phoff + usize::from(phnum) * 56;
    let mut body = vec![0u8; payload_start];
    pad_to(&mut body, 16);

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

    let verneed_off = body.len();
    body.extend_from_slice(&verneed_bytes);
    pad_to(&mut body, 8);

    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic_bytes);
    pad_to(&mut body, 8);

    let load_end = body.len();

    let shstrtab_off = body.len();
    body.extend_from_slice(&shstrtab.bytes);
    pad_to(&mut body, 8);

    let shoff = body.len() as u64;
    struct Sh {
        name: u32,
        ty: u32,
        off: u64,
        sz: u64,
        link: u32,
        align: u64,
        entsize: u64,
    }
    let mut shdrs = vec![
        Sh {
            name: 0,
            ty: 0,
            off: 0,
            sz: 0,
            link: 0,
            align: 0,
            entsize: 0,
        },
        Sh {
            name: sh_dynstr,
            ty: 3,
            off: dynstr_off as u64,
            sz: dynstr.bytes.len() as u64,
            link: 0,
            align: 1,
            entsize: 0,
        },
        Sh {
            name: sh_dynsym,
            ty: 11,
            off: dynsym_off as u64,
            sz: dynsym_bytes.len() as u64,
            link: 1,
            align: 8,
            entsize: 24,
        },
        Sh {
            name: sh_versym,
            ty: 0x6fff_ffff,
            off: versym_off as u64,
            sz: versym_bytes.len() as u64,
            link: 2,
            align: 2,
            entsize: 2,
        },
        Sh {
            name: sh_dynamic,
            ty: 6,
            off: dynamic_off as u64,
            sz: dynamic_bytes.len() as u64,
            link: 1,
            align: 8,
            entsize: 16,
        },
    ];
    if !verneed_bytes.is_empty() {
        shdrs.push(Sh {
            name: sh_verneed,
            ty: 0x6fff_fffe,
            off: verneed_off as u64,
            sz: verneed_bytes.len() as u64,
            link: 1,
            align: 8,
            entsize: 0,
        });
    }
    let shstrndx = u16::try_from(shdrs.len()).unwrap();
    shdrs.push(Sh {
        name: sh_shstrtab,
        ty: 3,
        off: shstrtab_off as u64,
        sz: shstrtab.bytes.len() as u64,
        link: 0,
        align: 1,
        entsize: 0,
    });
    for sh in &shdrs {
        put_u32(&mut body, sh.name);
        put_u32(&mut body, sh.ty);
        put_u64(&mut body, 0);
        put_u64(&mut body, sh.off);
        put_u64(&mut body, sh.off);
        put_u64(&mut body, sh.sz);
        put_u32(&mut body, sh.link);
        put_u32(&mut body, 0);
        put_u64(&mut body, sh.align);
        put_u64(&mut body, sh.entsize);
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, if spec.is_pie_exec { 0x1000 } else { 0 });
    put_u64(&mut ehdr, phoff as u64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phnum);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, shstrndx);
    body[0..64].copy_from_slice(&ehdr);

    let mut phdrs = Vec::new();
    let push_phdr = |buf: &mut Vec<u8>, ty: u32, flags: u32, off: u64, sz: u64| {
        put_u32(buf, ty);
        put_u32(buf, flags);
        put_u64(buf, off);
        put_u64(buf, off);
        put_u64(buf, off);
        put_u64(buf, sz);
        put_u64(buf, sz);
        put_u64(buf, 0x1000);
    };
    push_phdr(&mut phdrs, 1, 5, 0, load_end as u64); // PT_LOAD
    push_phdr(
        &mut phdrs,
        2,
        6,
        dynamic_off as u64,
        dynamic_bytes.len() as u64,
    ); // PT_DYNAMIC
    push_phdr(&mut phdrs, 0x6474_e551, if spec.nx { 6 } else { 7 }, 0, 0); // PT_GNU_STACK
    if spec.full_relro {
        push_phdr(&mut phdrs, 0x6474_e552, 4, 0, 64); // PT_GNU_RELRO
    }
    if spec.is_pie_exec {
        push_phdr(&mut phdrs, 3, 4, interp_off as u64, interp_len as u64); // PT_INTERP
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);
    body
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_r5p2_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn check_tree_catches_transitive_glibc_and_hardening_violations_across_all_six_formats() {
    let dir = temp_dir("transitive_formats");
    let bin_dir = dir.join("bin");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    // Main executable looks clean for rhel-8 + hardening, but bundles libplugin.so -> libhelper.so
    let app_path = bin_dir.join("app");
    let plugin_path = lib_dir.join("libplugin.so");
    let helper_path = lib_dir.join("libhelper.so");

    fs::write(
        &app_path,
        build_elf(&ElfSpec {
            is_pie_exec: true,
            soname: None,
            needed: &["libplugin.so"],
            rpath: None,
            runpath: Some("$ORIGIN/../lib"),
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();
    fs::write(
        &plugin_path,
        build_elf(&ElfSpec {
            is_pie_exec: false,
            soname: Some("libplugin.so"),
            needed: &["libhelper.so"],
            rpath: None,
            runpath: Some("$ORIGIN"),
            glibc_tag: Some("GLIBC_2.36"),
            glibc_sym: Some("arc4random"),
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();
    fs::write(
        &helper_path,
        build_elf(&ElfSpec {
            is_pie_exec: false,
            soname: Some("libhelper.so"),
            needed: &[],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            full_relro: false,
            nx: false,
            canary: false,
        }),
    )
    .unwrap();

    // 1. Without --tree, checking only the main executable PASSES (exit 0)
    let root_only = Command::new(BINCOMPAT)
        .args(["check", "--target=rhel-8", "--require-hardening"])
        .arg(&app_path)
        .output()
        .unwrap();
    assert_eq!(
        root_only.status.code(),
        Some(0),
        "root-only check should pass:\n{}",
        String::from_utf8_lossy(&root_only.stdout)
    );

    // 2. With --tree, transitive violations on libplugin.so (BC001) and libhelper.so (BC005/BC006/BC007)
    //    are caught across ALL 6 output formats!
    for fmt in ["text", "json", "markdown", "sarif", "github", "html"] {
        let out = Command::new(BINCOMPAT)
            .args([
                "check",
                "--tree",
                "--no-default-paths",
                "--target=rhel-8",
                "--require-hardening",
                "--format",
                fmt,
            ])
            .arg(&app_path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "check --tree ({fmt}) should fail with exit 1"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("libplugin.so"),
            "missing libplugin.so in {fmt}:\n{stdout}"
        );
        assert!(
            stdout.contains("libhelper.so"),
            "missing libhelper.so in {fmt}:\n{stdout}"
        );
        assert!(
            stdout.contains("arc4random"),
            "missing offending symbol arc4random in {fmt}:\n{stdout}"
        );
        assert!(
            stdout.contains("GLIBC_2.36"),
            "missing GLIBC_2.36 in {fmt}:\n{stdout}"
        );
        if fmt == "json" {
            assert!(stdout.contains("\"tree\": true"));
            assert!(stdout.contains("\"passed\": false"));
        } else if fmt == "sarif" {
            assert!(stdout.contains("\"ruleId\": \"BC001\""));
            assert!(stdout.contains("\"ruleId\": \"BC005\""));
            assert!(stdout.contains("\"ruleId\": \"BC006\""));
            assert!(stdout.contains("\"ruleId\": \"BC007\""));
        } else if fmt == "github" {
            assert!(stdout.contains("::error file="));
            assert!(stdout.contains("bincompat BC001"));
        } else if fmt == "html" {
            assert!(stdout.contains("<!DOCTYPE html>"));
            assert!(!stdout.contains("<script>"));
            assert!(stdout.contains("BC001"));
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_tree_supports_search_path_short_l_sysroot_cycles_max_depth_fail_fast_and_fail_on_missing()
{
    let dir = temp_dir("tree_knobs");
    let sysroot = dir.join("sysroot");
    let sys_lib = sysroot.join("usr").join("lib");
    let extra_lib = dir.join("extra_lib");
    let app_dir = dir.join("apps");
    fs::create_dir_all(&sys_lib).unwrap();
    fs::create_dir_all(&extra_lib).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    // liba.so <-> libb.so cycle, plus libb.so needs libsys.so (in sysroot) and libmissing.so.9
    fs::write(
        extra_lib.join("liba.so"),
        build_elf(&ElfSpec {
            soname: Some("liba.so"),
            needed: &["libb.so"],
            ..ElfSpec::hardened_dso()
        }),
    )
    .unwrap();
    fs::write(
        extra_lib.join("libb.so"),
        build_elf(&ElfSpec {
            soname: Some("libb.so"),
            needed: &["liba.so", "libsys.so", "libmissing.so.9"],
            ..ElfSpec::hardened_dso()
        }),
    )
    .unwrap();
    fs::write(
        sys_lib.join("libsys.so"),
        build_elf(&ElfSpec {
            soname: Some("libsys.so"),
            needed: &[],
            glibc_tag: Some("GLIBC_2.38"),
            glibc_sym: Some("strlcpy"),
            ..ElfSpec::hardened_dso()
        }),
    )
    .unwrap();

    let app1 = app_dir.join("app1");
    let app2 = app_dir.join("app2");
    let app_bytes = build_elf(&ElfSpec {
        is_pie_exec: true,
        soname: None,
        needed: &["liba.so"],
        rpath: None,
        runpath: None,
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        full_relro: true,
        nx: true,
        canary: true,
    });
    fs::write(&app1, &app_bytes).unwrap();
    fs::write(&app2, &app_bytes).unwrap();

    // 1. -L + --sysroot resolves liba -> libb -> libsys (breaking cycle cleanly) and catches GLIBC_2.38 on libsys.so
    let out_sysroot = Command::new(BINCOMPAT)
        .args(["check", "--tree", "--target=rhel-8", "-L"])
        .arg(&extra_lib)
        .arg("--sysroot")
        .arg(&sysroot)
        .arg(&app1)
        .output()
        .unwrap();
    assert_eq!(out_sysroot.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out_sysroot.stdout);
    assert!(s.contains("libsys.so"));
    assert!(s.contains("strlcpy"));
    assert!(s.contains("libmissing.so.9"));

    // 2. --max-depth=1 stops after liba.so (never descends into libb.so/libsys.so) -> PASSES rhel-8!
    let out_depth1 = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--target=rhel-8",
            "--max-depth=1",
            "--no-default-paths",
            &format!("-L{}", extra_lib.display()),
        ])
        .arg(&app1)
        .output()
        .unwrap();
    assert_eq!(
        out_depth1.status.code(),
        Some(0),
        "max-depth=1 should pass:\n{}",
        String::from_utf8_lossy(&out_depth1.stdout)
    );

    // 3. --fail-on-missing fails across ALL 6 formats even when all resolved binaries pass policy!
    for fmt in ["text", "json", "markdown", "sarif", "github", "html"] {
        let out_miss = Command::new(BINCOMPAT)
            .args([
                "check",
                "--tree",
                "--target=ubuntu-24.04",
                "--fail-on-missing",
                "--format",
                fmt,
                "-L",
            ])
            .arg(&extra_lib)
            .arg("--sysroot")
            .arg(&sysroot)
            .arg(&app1)
            .output()
            .unwrap();
        assert_eq!(
            out_miss.status.code(),
            Some(1),
            "--fail-on-missing ({fmt}) must exit 1"
        );
        let body = String::from_utf8_lossy(&out_miss.stdout);
        assert!(
            body.contains("libmissing.so.9"),
            "missing libmissing.so.9 in {fmt}:\n{body}"
        );
        if fmt == "json" {
            assert!(body.contains("\"passed\": false"));
            assert!(body.contains("\"missing_dependencies\": [\"libmissing.so.9\"]"));
        } else if fmt == "sarif" {
            assert!(body.contains("\"executionSuccessful\": false"));
            assert!(body.contains("\"toolExecutionNotifications\""));
        } else if fmt == "github" {
            assert!(body.contains("::error title=bincompat missing dependency::"));
        } else if fmt == "html" {
            assert!(body.contains("Missing Dependencies"));
            assert!(body.contains("badge-fail"));
        } else if fmt == "text" {
            assert!(body.contains("Policy Status: FAIL"));
        }
    }

    // 4. Standalone `check --tree --fail-on-missing` without extra policy flags is allowed
    let standalone_miss = Command::new(BINCOMPAT)
        .args(["check", "--tree", "--fail-on-missing", "-L"])
        .arg(&extra_lib)
        .arg("--sysroot")
        .arg(&sysroot)
        .arg(&app1)
        .output()
        .unwrap();
    assert_eq!(standalone_miss.status.code(), Some(1));

    // 5. Multi-root directory check --tree deduplicates shared libraries across app1 & app2
    let multi = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "-r",
            "--target=ubuntu-24.04",
            "--format=json",
            "-L",
        ])
        .arg(&extra_lib)
        .arg("--sysroot")
        .arg(&sysroot)
        .arg(&app_dir)
        .output()
        .unwrap();
    assert_eq!(multi.status.code(), Some(0));
    let multi_json = String::from_utf8_lossy(&multi.stdout);
    // 2 roots (app1, app2) + 3 unique libs (liba, libb, libsys) = 5 scanned total
    assert!(
        multi_json.contains("\"scanned\": 5"),
        "expected 5 deduplicated entries in multi-root tree check:\n{multi_json}"
    );

    // 6. Direct library API check_dependency_tree + render_tree_check
    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    let tree_opts = TreeOptions {
        search_paths: vec![extra_lib.clone()],
        sysroot: Some(sysroot.clone()),
        use_env: false,
        no_default_paths: false,
        max_depth: 16,
    };
    let report = check_dependency_tree(&app1, &policy, &tree_opts, true).unwrap();
    assert!(!report.passed);
    assert_eq!(report.cycle_count, 1);
    assert_eq!(report.missing_libraries, vec!["libmissing.so.9"]);
    let rendered = render_tree_check(OutputFormat::Json, &report, &policy);
    assert!(rendered.contains("\"tree\": true"));

    // 7. Reject tree-only options on check without --tree (exit code 2)
    for bad_args in [
        vec!["check", "--sysroot=/tmp", "--target=rhel-8"],
        vec!["check", "-L", "/tmp", "--target=rhel-8"],
        vec!["check", "--fail-on-missing", "--target=rhel-8"],
    ] {
        let bad = Command::new(BINCOMPAT)
            .args(&bad_args)
            .arg(&app1)
            .output()
            .unwrap();
        assert_eq!(
            bad.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_completions_powershell_supports_aliases_out_flag_and_all_rules_and_targets() {
    let dir = temp_dir("ps_completions");
    let out_file = dir.join("bincompat.ps1");

    for alias in ["powershell", "pwsh", "ps", "ps1"] {
        let out = Command::new(BINCOMPAT)
            .args(["completions", alias])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "alias {alias} failed");
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(script.contains("Register-ArgumentCompleter"));
        assert!(script.contains("--tree"));
        assert!(script.contains("-L"));
        for rule in all_rule_ids() {
            assert!(script.contains(rule), "missing rule {rule} for {alias}");
        }
        for target in supported_target_ids() {
            assert!(
                script.contains(target),
                "missing target {target} for {alias}"
            );
        }
    }

    let out_written = Command::new(BINCOMPAT)
        .args(["completions", "powershell", "-o"])
        .arg(&out_file)
        .output()
        .unwrap();
    assert_eq!(out_written.status.code(), Some(0));
    let file_text = fs::read_to_string(&out_file).unwrap();
    assert!(file_text.contains("Register-ArgumentCompleter"));

    let bad = Command::new(BINCOMPAT)
        .args(["completions", "invalid-shell"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

struct ActionRunBlock {
    step_name: String,
    script: String,
}

fn extract_action_run_blocks(yaml: &str) -> Vec<ActionRunBlock> {
    let lines: Vec<&str> = yaml.lines().collect();
    let mut blocks = Vec::new();
    let mut current_step = String::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            current_step = rest.trim().trim_matches('\'').to_string();
        } else if trimmed == "run: |" {
            let run_indent = line.len() - trimmed.len();
            i += 1;
            let mut body_indent: Option<usize> = None;
            let mut script_lines = Vec::new();
            while i < lines.len() {
                let l = lines[i];
                if l.trim().is_empty() {
                    script_lines.push(String::new());
                    i += 1;
                    continue;
                }
                let ind = l.len() - l.trim_start().len();
                if ind <= run_indent {
                    break;
                }
                let bi = *body_indent.get_or_insert(ind);
                let cut = bi.min(l.len());
                script_lines.push(l[cut..].to_string());
                i += 1;
            }
            blocks.push(ActionRunBlock {
                step_name: current_step.clone(),
                script: script_lines.join("\n") + "\n",
            });
            continue;
        }
        i += 1;
    }
    blocks
}

#[test]
fn composite_action_yml_has_zero_expression_injection_valid_bash_and_sha256_verification() {
    let action_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("action.yml");
    let yaml = fs::read_to_string(&action_path).expect("action.yml must exist at repo root");

    assert!(yaml.contains("using: 'composite'"));
    for required_output in [
        "exit-code:",
        "status:",
        "sarif-file:",
        "html-file:",
        "json-file:",
        "binary-path:",
    ] {
        assert!(
            yaml.contains(required_output),
            "action.yml missing output {required_output}"
        );
    }
    for target_triple in [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ] {
        assert!(
            yaml.contains(target_triple),
            "action.yml missing release target {target_triple}"
        );
    }

    let blocks = extract_action_run_blocks(&yaml);
    assert_eq!(blocks.len(), 2, "expected 2 run blocks in action.yml");

    // Strict zero-injection guarantee: NEVER interpolate GitHub expressions inside any run: block!
    for block in &blocks {
        assert!(
            !block.script.contains("${{"),
            "command injection risk: '${{{{' found inside run block '{}'",
            block.step_name
        );
        assert!(
            !block.script.contains("eval "),
            "avoid eval in run block '{}'",
            block.step_name
        );
    }

    // Install step verifies SHA-256 against SHA256SUMS.txt
    let install_script = &blocks[0].script;
    assert!(install_script.contains("SHA256SUMS.txt"));
    assert!(install_script.contains("sha256sum"));
    assert!(install_script.contains("shasum -a 256"));
    assert!(install_script.contains("GITHUB_OUTPUT"));

    // Run step emits all declared outputs
    let run_script = &blocks[1].script;
    for out_key in [
        "exit-code=",
        "status=",
        "sarif-file=",
        "html-file=",
        "json-file=",
    ] {
        assert!(
            run_script.contains(out_key),
            "Run step missing GITHUB_OUTPUT key {out_key}"
        );
    }

    // Validate bash syntax on every run block when bash is available
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::process::Stdio;

        for block in &blocks {
            let Ok(mut child) = Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            else {
                continue;
            };
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(block.script.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "bash -n failed on '{}': {}",
                block.step_name,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn composite_action_steps_execute_end_to_end_with_check_tree_and_report_outputs() {
    let action_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("action.yml");
    let yaml = fs::read_to_string(&action_path).unwrap();
    let blocks = extract_action_run_blocks(&yaml);
    assert_eq!(blocks.len(), 2);

    let dir = temp_dir("action_exec");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();

    let app_path = dir.join("app");
    let bad_lib = lib_dir.join("libbad.so");
    fs::write(
        &app_path,
        build_elf(&ElfSpec {
            is_pie_exec: true,
            soname: None,
            needed: &["libbad.so"],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();
    fs::write(
        &bad_lib,
        build_elf(&ElfSpec {
            soname: Some("libbad.so"),
            needed: &[],
            glibc_tag: Some("GLIBC_2.36"),
            glibc_sym: Some("arc4random"),
            ..ElfSpec::hardened_dso()
        }),
    )
    .unwrap();

    // 1. Execute Step 1 (Install/locate with binary-path)
    let install_out_file = dir.join("install_outputs.txt");
    fs::write(&install_out_file, "").unwrap();
    let install_status = Command::new("bash")
        .arg("-c")
        .arg(&blocks[0].script)
        .env("GITHUB_OUTPUT", &install_out_file)
        .env("INPUT_BINARY_PATH", BINCOMPAT)
        .env("INPUT_VERSION", "latest")
        .env("INPUT_REPOSITORY", "alexander-src/bincompat")
        .env("GH_TOKEN", "")
        .env("RUNNER_OS_NAME", "Linux")
        .env("RUNNER_ARCH_NAME", "X64")
        .status()
        .unwrap();
    assert!(install_status.success());
    let install_outputs = fs::read_to_string(&install_out_file).unwrap();
    assert!(install_outputs.contains(&format!("binary-path={BINCOMPAT}")));

    // 2. Execute Step 2 (Run bincompat check --tree with SARIF/HTML/JSON outputs and fail-on-error=false)
    let run_out_file = dir.join("run_outputs.txt");
    let sarif_file = dir.join("out.sarif");
    let html_file = dir.join("out.html");
    let json_file = dir.join("out.json");
    fs::write(&run_out_file, "").unwrap();

    let run_res = Command::new("bash")
        .arg("-c")
        .arg(&blocks[1].script)
        .env("GITHUB_OUTPUT", &run_out_file)
        .env("BINCOMPAT_BIN", BINCOMPAT)
        .env("INPUT_COMMAND", "check")
        .env("INPUT_PATHS", app_path.to_str().unwrap())
        .env("INPUT_BASELINE", "")
        .env("INPUT_CANDIDATE", "")
        .env("INPUT_TARGET", "rhel-8")
        .env("INPUT_CONFIG", "")
        .env("INPUT_FORMAT", "github")
        .env("INPUT_TREE", "true")
        .env("INPUT_SYSROOT", "")
        .env("INPUT_SEARCH_PATH", lib_dir.to_str().unwrap())
        .env("INPUT_MAX_DEPTH", "8")
        .env("INPUT_FAIL_ON_MISSING", "false")
        .env("INPUT_RECURSIVE", "false")
        .env("INPUT_EXCLUDE", "")
        .env("INPUT_REQUIRE_HARDENING", "true")
        .env("INPUT_EXTRA_ARGS", "--no-default-paths")
        .env("INPUT_SARIF_FILE", sarif_file.to_str().unwrap())
        .env("INPUT_HTML_FILE", html_file.to_str().unwrap())
        .env("INPUT_JSON_FILE", json_file.to_str().unwrap())
        .env("INPUT_FAIL_ON_ERROR", "false")
        .output()
        .unwrap();
    assert!(
        run_res.status.success(),
        "step 2 with fail-on-error=false should exit 0, stderr:\n{}",
        String::from_utf8_lossy(&run_res.stderr)
    );
    let run_outputs = fs::read_to_string(&run_out_file).unwrap();
    assert!(
        run_outputs.contains("exit-code=1"),
        "outputs:\n{run_outputs}"
    );
    assert!(
        run_outputs.contains("status=fail"),
        "outputs:\n{run_outputs}"
    );
    assert!(run_outputs.contains(&format!("sarif-file={}", sarif_file.display())));
    assert!(run_outputs.contains(&format!("html-file={}", html_file.display())));
    assert!(run_outputs.contains(&format!("json-file={}", json_file.display())));

    let sarif_body = fs::read_to_string(&sarif_file).unwrap();
    assert!(sarif_body.contains("BC001"));
    assert!(sarif_body.contains("arc4random"));
    let html_body = fs::read_to_string(&html_file).unwrap();
    assert!(html_body.contains("<!DOCTYPE html>"));
    assert!(html_body.contains("libbad.so"));
    let json_body = fs::read_to_string(&json_file).unwrap();
    assert!(json_body.contains("\"tree\": true"));
    assert!(json_body.contains("\"passed\": false"));

    let _ = fs::remove_dir_all(&dir);
}

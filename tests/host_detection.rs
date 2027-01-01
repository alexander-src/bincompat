use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use bincompat::{
    analyze_bytes, apply_host_abi_to_policy, detect_host_from_sysroot, evaluate_matrix_with_host,
    extract_verdef_abi, parse_matrix_targets_with_host, parse_policy_config, render_completions,
    render_host, render_matrix, render_starter_config, supported_target_ids, MatrixMetadata,
    MatrixRenderOptions, MatrixTarget, OutputFormat, Policy, Shell, TargetLibc, Version,
    VersionDefinition, VER_FLG_BASE,
};

const BINCOMPAT: &str = env!("CARGO_BIN_EXE_bincompat");

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bincompat_host_test_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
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
        let off = u32::try_from(self.bytes.len()).expect("strtab fits u32");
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

struct Shdr {
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}

fn push_shdr(buf: &mut Vec<u8>, sh: &Shdr) {
    put_u32(buf, sh.name);
    put_u32(buf, sh.sh_type);
    put_u64(buf, sh.flags);
    put_u64(buf, sh.addr);
    put_u64(buf, sh.offset);
    put_u64(buf, sh.size);
    put_u32(buf, sh.link);
    put_u32(buf, sh.info);
    put_u64(buf, sh.align);
    put_u64(buf, sh.entsize);
}

/// Builds a minimal little-endian ELF64 shared library with `SHT_GNU_VERDEF`.
fn build_verdef_dso(machine: u16, soname: &str, tags: &[&str]) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let soname_off = dynstr.push(soname);
    let mut def_entries: Vec<(u16, u16, u32)> = Vec::with_capacity(tags.len() + 1);
    def_entries.push((1, VER_FLG_BASE, soname_off));
    for (idx, tag) in tags.iter().enumerate() {
        let ndx = u16::try_from(idx + 2).expect("ndx fits u16");
        def_entries.push((ndx, 0, dynstr.push(tag)));
    }

    let mut verdef = Vec::new();
    for (i, (ndx, flags, name_off)) in def_entries.iter().enumerate() {
        let next = if i + 1 < def_entries.len() { 28u32 } else { 0 };
        put_u16(&mut verdef, 1); // vd_version
        put_u16(&mut verdef, *flags); // vd_flags
        put_u16(&mut verdef, *ndx); // vd_ndx
        put_u16(&mut verdef, 1); // vd_cnt
        put_u32(&mut verdef, 0x1000 + u32::from(*ndx)); // vd_hash
        put_u32(&mut verdef, 20); // vd_aux
        put_u32(&mut verdef, next); // vd_next
        put_u32(&mut verdef, *name_off); // vda_name
        put_u32(&mut verdef, 0); // vda_next
    }

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 14); // DT_SONAME
    put_u64(&mut dynamic, u64::from(soname_off));
    put_i64(&mut dynamic, 0); // DT_NULL
    put_u64(&mut dynamic, 0);

    let mut shstrtab = StrTab::new();
    let s_dynstr = shstrtab.push(".dynstr");
    let s_dynamic = shstrtab.push(".dynamic");
    let s_verdef = shstrtab.push(".gnu.version_d");
    let s_shstrtab = shstrtab.push(".shstrtab");

    let mut buf = vec![0u8; 64];
    pad_to(&mut buf, 8);
    let dynstr_off = buf.len() as u64;
    buf.extend_from_slice(&dynstr.bytes);

    pad_to(&mut buf, 8);
    let dynamic_off = buf.len() as u64;
    buf.extend_from_slice(&dynamic);

    pad_to(&mut buf, 8);
    let verdef_off = buf.len() as u64;
    buf.extend_from_slice(&verdef);

    pad_to(&mut buf, 8);
    let shstr_off = buf.len() as u64;
    buf.extend_from_slice(&shstrtab.bytes);

    pad_to(&mut buf, 8);
    let shoff = buf.len() as u64;

    let shdrs = [
        Shdr {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 0,
            entsize: 0,
        },
        Shdr {
            name: s_dynstr,
            sh_type: 3,
            flags: 2,
            addr: dynstr_off,
            offset: dynstr_off,
            size: dynstr.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        Shdr {
            name: s_dynamic,
            sh_type: 6,
            flags: 3,
            addr: dynamic_off,
            offset: dynamic_off,
            size: dynamic.len() as u64,
            link: 1,
            info: 0,
            align: 8,
            entsize: 16,
        },
        Shdr {
            name: s_verdef,
            sh_type: 0x6fff_fffd, // SHT_GNU_VERDEF
            flags: 2,
            addr: verdef_off,
            offset: verdef_off,
            size: verdef.len() as u64,
            link: 1,
            info: u32::try_from(def_entries.len()).expect("count fits u32"),
            align: 8,
            entsize: 0,
        },
        Shdr {
            name: s_shstrtab,
            sh_type: 3,
            flags: 0,
            addr: 0,
            offset: shstr_off,
            size: shstrtab.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
    ];

    for sh in &shdrs {
        push_shdr(&mut buf, sh);
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.resize(16, 0);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, machine);
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, 4);
    buf[..64].copy_from_slice(&ehdr);
    buf
}

fn build_glibc_req_elf(sym_name: &str, glibc_tag: &str) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let libc_off = dynstr.push("libc.so.6");
    let sym_off = dynstr.push(sym_name);
    let tag_off = dynstr.push(glibc_tag);

    let mut dynsym = vec![0u8; 24];
    put_u32(&mut dynsym, sym_off);
    dynsym.push((1u8 << 4) | 2u8); // STB_GLOBAL | STT_FUNC
    dynsym.push(0);
    put_u16(&mut dynsym, 0); // SHN_UNDEF
    put_u64(&mut dynsym, 0);
    put_u64(&mut dynsym, 0);

    let mut versym = Vec::new();
    put_u16(&mut versym, 0);
    put_u16(&mut versym, 2);

    let mut verneed = Vec::new();
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, 1);
    put_u32(&mut verneed, libc_off);
    put_u32(&mut verneed, 16);
    put_u32(&mut verneed, 0);
    put_u32(&mut verneed, 0x1234);
    put_u16(&mut verneed, 0);
    put_u16(&mut verneed, 2);
    put_u32(&mut verneed, tag_off);
    put_u32(&mut verneed, 0);

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(libc_off));
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut shstrtab = StrTab::new();
    let s_dynstr = shstrtab.push(".dynstr");
    let s_dynsym = shstrtab.push(".dynsym");
    let s_dynamic = shstrtab.push(".dynamic");
    let s_versym = shstrtab.push(".gnu.version");
    let s_verneed = shstrtab.push(".gnu.version_r");
    let s_shstrtab = shstrtab.push(".shstrtab");

    let mut buf = vec![0u8; 64];
    pad_to(&mut buf, 8);
    let dynstr_off = buf.len() as u64;
    buf.extend_from_slice(&dynstr.bytes);

    pad_to(&mut buf, 8);
    let dynsym_off = buf.len() as u64;
    buf.extend_from_slice(&dynsym);

    pad_to(&mut buf, 8);
    let dynamic_off = buf.len() as u64;
    buf.extend_from_slice(&dynamic);

    pad_to(&mut buf, 8);
    let versym_off = buf.len() as u64;
    buf.extend_from_slice(&versym);

    pad_to(&mut buf, 8);
    let verneed_off = buf.len() as u64;
    buf.extend_from_slice(&verneed);

    pad_to(&mut buf, 8);
    let shstr_off = buf.len() as u64;
    buf.extend_from_slice(&shstrtab.bytes);

    pad_to(&mut buf, 8);
    let shoff = buf.len() as u64;

    let shdrs = [
        Shdr {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 0,
            entsize: 0,
        },
        Shdr {
            name: s_dynstr,
            sh_type: 3,
            flags: 2,
            addr: dynstr_off,
            offset: dynstr_off,
            size: dynstr.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        Shdr {
            name: s_dynsym,
            sh_type: 11,
            flags: 2,
            addr: dynsym_off,
            offset: dynsym_off,
            size: dynsym.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 24,
        },
        Shdr {
            name: s_dynamic,
            sh_type: 6,
            flags: 3,
            addr: dynamic_off,
            offset: dynamic_off,
            size: dynamic.len() as u64,
            link: 1,
            info: 0,
            align: 8,
            entsize: 16,
        },
        Shdr {
            name: s_versym,
            sh_type: 0x6fff_ffff,
            flags: 2,
            addr: versym_off,
            offset: versym_off,
            size: versym.len() as u64,
            link: 2,
            info: 0,
            align: 2,
            entsize: 2,
        },
        Shdr {
            name: s_verneed,
            sh_type: 0x6fff_fffe,
            flags: 2,
            addr: verneed_off,
            offset: verneed_off,
            size: verneed.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 0,
        },
        Shdr {
            name: s_shstrtab,
            sh_type: 3,
            flags: 0,
            addr: 0,
            offset: shstr_off,
            size: shstrtab.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
    ];

    for sh in &shdrs {
        push_shdr(&mut buf, sh);
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.resize(16, 0);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, 6);
    buf[..64].copy_from_slice(&ehdr);
    buf
}

#[test]
fn extract_verdef_abi_tracks_max_versions_and_skips_base_and_private() {
    let verdefs = vec![
        VersionDefinition {
            index: 1,
            name: "libc.so.6".to_string(),
            parents: Vec::new(),
            is_base: true,
            is_weak: false,
            hash: 1,
        },
        VersionDefinition {
            index: 2,
            name: "GLIBC_2.4".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 2,
        },
        VersionDefinition {
            index: 3,
            name: "GLIBC_2.39".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 3,
        },
        VersionDefinition {
            index: 4,
            name: "GLIBC_2.17".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 4,
        },
        VersionDefinition {
            index: 5,
            name: "GLIBC_ABI_DT_RELR".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 5,
        },
        VersionDefinition {
            index: 6,
            name: "GLIBC_PRIVATE".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 6,
        },
    ];
    let (versions, tags) = extract_verdef_abi(&verdefs);
    assert_eq!(versions.get("GLIBC"), Version::parse("2.39").as_ref());
    assert!(tags.contains("GLIBC_ABI_DT_RELR"));
    assert!(!tags.contains("GLIBC_PRIVATE"));
    assert!(!tags.contains("libc.so.6"));
}

#[test]
fn detects_synthetic_glibc_sysroots_and_applies_policy_tightening() {
    let tmp = TempDir::new("glibc_235");
    let root = tmp.path();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
    fs::create_dir_all(root.join("lib/x86_64-linux-gnu")).unwrap();
    fs::create_dir_all(root.join("usr/lib/x86_64-linux-gnu")).unwrap();

    fs::write(
        root.join("etc/os-release"),
        "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n",
    )
    .unwrap();
    fs::write(
        root.join("proc/sys/kernel/osrelease"),
        "5.15.0-100-generic\n",
    )
    .unwrap();
    // Non-ELF linker script in an earlier directory should be skipped cleanly.
    fs::write(
        root.join("lib/x86_64-linux-gnu/libc.so.6"),
        "/* GNU ld script */\nGROUP ( /usr/lib/x86_64-linux-gnu/libc.so.6 )\n",
    )
    .unwrap();
    fs::write(
        root.join("usr/lib/x86_64-linux-gnu/libc.so.6"),
        build_verdef_dso(
            62,
            "libc.so.6",
            &["GLIBC_2.2.5", "GLIBC_2.35", "GLIBC_PRIVATE"],
        ),
    )
    .unwrap();
    fs::write(
        root.join("usr/lib/x86_64-linux-gnu/libstdc++.so.6"),
        build_verdef_dso(62, "libstdc++.so.6", &["GLIBCXX_3.4.30", "CXXABI_1.3.13"]),
    )
    .unwrap();
    fs::write(
        root.join("usr/lib/x86_64-linux-gnu/libgcc_s.so.1"),
        build_verdef_dso(62, "libgcc_s.so.1", &["GCC_7.0.0"]),
    )
    .unwrap();

    let host = detect_host_from_sysroot(root, "x86_64").unwrap();
    assert_eq!(host.os, "linux");
    assert_eq!(host.arch, "x86_64");
    assert_eq!(host.libc, TargetLibc::Glibc);
    assert_eq!(host.kernel_release.as_deref(), Some("5.15.0-100-generic"));
    assert_eq!(host.glibc, Version::parse("2.35"));
    assert_eq!(host.glibcxx, Version::parse("3.4.30"));
    assert_eq!(
        host.max_versions.get("CXXABI"),
        Version::parse("1.3.13").as_ref()
    );
    assert_eq!(
        host.max_versions.get("GCC"),
        Version::parse("7.0.0").as_ref()
    );
    assert!(!host.supports_dt_relr);
    assert_eq!(host.matched_target, Some("ubuntu-22.04"));
    assert_eq!(host.highest_compatible_target, Some("ubuntu-22.04"));
    assert!(host.compatible_targets.contains(&"rhel-8"));
    assert!(!host.compatible_targets.contains(&"debian-12"));

    let mut policy = Policy::default();
    policy.set_max_version("GLIBC", Version::parse("2.28").unwrap());
    apply_host_abi_to_policy(&host, &mut policy);
    assert_eq!(
        policy.max_versions.get("GLIBC"),
        Version::parse("2.28").as_ref()
    );
    assert_eq!(
        policy.max_versions.get("GLIBCXX"),
        Version::parse("3.4.30").as_ref()
    );
    assert!(policy.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR"));
    assert_eq!(policy.target_libc, Some(TargetLibc::Glibc));

    // Newer glibc with GLIBC_ABI_DT_RELR on AArch64 cross-sysroot.
    let tmp_arm = TempDir::new("glibc_arm64");
    fs::create_dir_all(tmp_arm.path().join("lib/aarch64-linux-gnu")).unwrap();
    fs::write(
        tmp_arm.path().join("lib/aarch64-linux-gnu/libc.so.6"),
        build_verdef_dso(
            183, // EM_AARCH64
            "libc.so.6",
            &["GLIBC_2.17", "GLIBC_2.39", "GLIBC_ABI_DT_RELR"],
        ),
    )
    .unwrap();
    let arm_host = detect_host_from_sysroot(tmp_arm.path(), "x86_64").unwrap();
    assert_eq!(arm_host.arch, "aarch64");
    assert!(arm_host.supports_dt_relr);
    assert!(arm_host.abi_tags.contains("GLIBC_ABI_DT_RELR"));
    assert_eq!(arm_host.glibcxx, None);
    let mut arm_policy = Policy::default();
    apply_host_abi_to_policy(&arm_host, &mut arm_policy);
    assert!(!arm_policy.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR"));
    assert_eq!(
        arm_policy.max_versions.get("GLIBC"),
        Version::parse("2.39").as_ref()
    );
}

#[test]
fn detects_synthetic_musl_sysroot_and_cli_renders_all_formats() {
    let tmp = TempDir::new("musl");
    let root = tmp.path();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::write(
        root.join("etc/os-release"),
        "ID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME=\"Alpine Linux v3.21\"\n",
    )
    .unwrap();
    fs::write(root.join("lib/ld-musl-x86_64.so.1"), b"musl").unwrap();

    let host = detect_host_from_sysroot(root, "x86_64").unwrap();
    assert_eq!(host.libc, TargetLibc::Musl);
    assert_eq!(host.matched_target, Some("alpine"));
    assert_eq!(host.highest_compatible_target, Some("alpine"));
    assert_eq!(host.compatible_targets, vec!["alpine"]);
    assert!(!host.supports_dt_relr);

    let json_text = render_host(OutputFormat::Json, &host).unwrap();
    assert!(json_text.contains("\"tool\": \"bincompat\""));
    assert!(json_text.contains("\"libc\": \"musl\""));
    assert!(json_text.contains("\"matched_target\": \"alpine\""));
    assert!(json_text.contains("\"pretty_name\": \"Alpine Linux v3.21\""));
    assert!(!json_text.contains("\"\"musl\"\""));

    let md_text = render_host(OutputFormat::Markdown, &host).unwrap();
    assert!(md_text.contains("## Detected Linux Host ABI"));
    assert!(md_text.contains("Alpine Linux v3.21"));

    let toml_text = render_host(OutputFormat::Toml, &host).unwrap();
    assert!(toml_text.contains("target = \"alpine\""));
    let parsed_musl = parse_policy_config(&toml_text).unwrap();
    assert_eq!(parsed_musl.target.as_deref(), Some("alpine"));
    let mut musl_policy = Policy::default();
    parsed_musl.apply_to_policy(&mut musl_policy, true).unwrap();
    assert_eq!(musl_policy.effective_target_libc(), Some(TargetLibc::Musl));

    let csv_text = render_host(OutputFormat::Csv, &host).unwrap();
    assert!(csv_text.contains(",linux,x86_64,musl,alpine,3.21.0,"));
    assert!(render_host(OutputFormat::Sarif, &host).is_err());

    let out_file = tmp.path().join("host.json");
    let status = Command::new(BINCOMPAT)
        .args(["host", "--sysroot"])
        .arg(root)
        .args(["--format=json", "-o"])
        .arg(&out_file)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let written = fs::read_to_string(&out_file).unwrap();
    assert!(written.contains("\"libc\": \"musl\""));

    let bad_fmt = Command::new(BINCOMPAT)
        .args(["host", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(bad_fmt.status.code(), Some(2));

    let extra_pos = Command::new(BINCOMPAT)
        .args(["host", "unexpected"])
        .output()
        .unwrap();
    assert_eq!(extra_pos.status.code(), Some(2));

    let help = Command::new(BINCOMPAT)
        .args(["help", "host"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--sysroot"));

    let empty = TempDir::new("empty");
    assert!(detect_host_from_sysroot(empty.path(), "x86_64").is_err());
    assert!(detect_host_from_sysroot(&empty.path().join("missing"), "x86_64").is_err());
}

#[test]
fn config_init_and_completions_accept_host_and_keep_static_targets() {
    assert_eq!(supported_target_ids().len(), 15);
    let cfg_host = parse_policy_config("target = \"host\"\n").unwrap();
    assert_eq!(cfg_host.target.as_deref(), Some("host"));
    let cfg_native = parse_policy_config("target = \"native\"\n").unwrap();
    assert_eq!(cfg_native.target.as_deref(), Some("native"));

    let starter = render_starter_config(Some("native")).unwrap();
    assert!(starter.contains("target = \"host\""));

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let script = render_completions(shell);
        assert!(script.contains("host"));
        assert!(script.contains("native"));
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn detect_host_reports_clear_error_on_non_linux() {
    let err = bincompat::detect_host().unwrap_err().to_string();
    assert!(err.contains("Linux"), "unexpected error: {err}");
    assert!(err.contains("--sysroot"), "unexpected error: {err}");
}

#[cfg(target_os = "linux")]
#[test]
fn detects_live_linux_host_and_gates_check_with_host_target() {
    let host = bincompat::detect_host().expect("detect live Linux host");
    assert_eq!(host.os, "linux");
    assert!(host.libc_path.is_some());

    let cli = Command::new(BINCOMPAT)
        .args(["host", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let stdout = String::from_utf8_lossy(&cli.stdout);
    assert!(stdout.contains("\"tool\": \"bincompat\""));

    let tmp = TempDir::new("live_check");
    let old_bin = tmp.path().join("old_app");
    let future_bin = tmp.path().join("future_app");
    fs::write(&old_bin, build_glibc_req_elf("strlen", "GLIBC_2.2.5")).unwrap();
    fs::write(&future_bin, build_glibc_req_elf("future_fn", "GLIBC_99.0")).unwrap();

    if host.libc == TargetLibc::Glibc {
        for target in ["host", "native"] {
            let pass = Command::new(BINCOMPAT)
                .args(["check", "--target", target])
                .arg(&old_bin)
                .output()
                .unwrap();
            assert_eq!(
                pass.status.code(),
                Some(0),
                "expected pass for --target {target}, stderr: {}",
                String::from_utf8_lossy(&pass.stderr)
            );
        }

        let fail = Command::new(BINCOMPAT)
            .args(["check", "--target", "host"])
            .arg(&future_bin)
            .output()
            .unwrap();
        assert_eq!(fail.status.code(), Some(1));
        let fail_out = String::from_utf8_lossy(&fail.stdout);
        assert!(fail_out.contains("GLIBC_99.0"), "stdout: {fail_out}");

        let cfg = tmp.path().join("bincompat.toml");
        fs::write(&cfg, "target = \"host\"\n").unwrap();
        let cfg_fail = Command::new(BINCOMPAT)
            .args(["check", "--config"])
            .arg(&cfg)
            .arg(&future_bin)
            .output()
            .unwrap();
        assert_eq!(cfg_fail.status.code(), Some(1));

        let exported_cfg = tmp.path().join("host_exported.toml");
        let export_out = Command::new(BINCOMPAT)
            .args(["host", "--format", "toml", "-o"])
            .arg(&exported_cfg)
            .output()
            .unwrap();
        assert!(
            export_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&export_out.stderr)
        );
        let parsed = parse_policy_config(&fs::read_to_string(&exported_cfg).unwrap()).unwrap();
        let mut exported_policy = Policy::default();
        parsed.apply_to_policy(&mut exported_policy, true).unwrap();
        assert_eq!(
            exported_policy.effective_target_libc(),
            Some(TargetLibc::Glibc)
        );

        let exp_pass = Command::new(BINCOMPAT)
            .args(["check", "--config"])
            .arg(&exported_cfg)
            .arg(&old_bin)
            .output()
            .unwrap();
        assert_eq!(exp_pass.status.code(), Some(0));

        let exp_fail = Command::new(BINCOMPAT)
            .args(["check", "--config"])
            .arg(&exported_cfg)
            .arg(&future_bin)
            .output()
            .unwrap();
        assert_eq!(exp_fail.status.code(), Some(1));
    } else {
        let musl_fail = Command::new(BINCOMPAT)
            .args(["check", "--target", "host"])
            .arg(&old_bin)
            .output()
            .unwrap();
        assert_eq!(musl_fail.status.code(), Some(1));
    }
}

#[test]
fn host_toml_round_trips_glibc_without_relr_and_extra_families() {
    let tmp = TempDir::new("glibc_toml");
    let root = tmp.path();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("lib/x86_64-linux-gnu")).unwrap();
    fs::write(
        root.join("etc/os-release"),
        "ID=debian\nVERSION_ID=\"11\"\nPRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/x86_64-linux-gnu/libc.so.6"),
        build_verdef_dso(62, "libc.so.6", &["GLIBC_2.2.5", "GLIBC_2.31"]),
    )
    .unwrap();
    fs::write(
        root.join("lib/x86_64-linux-gnu/libstdc++.so.6"),
        build_verdef_dso(62, "libstdc++.so.6", &["GLIBCXX_3.4.28", "CXXABI_1.3.12"]),
    )
    .unwrap();
    fs::write(
        root.join("lib/x86_64-linux-gnu/libgcc_s.so.1"),
        build_verdef_dso(62, "libgcc_s.so.1", &["GCC_3.0", "GCC_7.0.0"]),
    )
    .unwrap();

    let host = detect_host_from_sysroot(root, "x86_64").unwrap();
    let toml = render_host(OutputFormat::Toml, &host).unwrap();
    assert!(toml.contains("max_glibc = \"2.31\""));
    assert!(toml.contains("max_glibcxx = \"3.4.28\""));
    assert!(toml.contains("max_cxxabi = \"1.3.12\""));
    assert!(toml.contains("forbid_abi_tags = [\"GLIBC_ABI_DT_RELR\"]"));
    assert!(toml.contains("[max_versions]\nGCC = \"7.0.0\""));

    let cfg = parse_policy_config(&toml).unwrap();
    let mut from_toml = Policy::default();
    cfg.apply_to_policy(&mut from_toml, true).unwrap();

    let mut direct = Policy::default();
    apply_host_abi_to_policy(&host, &mut direct);
    assert_eq!(from_toml, direct);
}

#[test]
fn matrix_supports_host_target_and_include_host_across_sysroots_and_cli() {
    let tmp = TempDir::new("matrix_host");
    let glibc_root = tmp.path().join("glibc_root");
    fs::create_dir_all(glibc_root.join("etc")).unwrap();
    fs::create_dir_all(glibc_root.join("lib/x86_64-linux-gnu")).unwrap();
    fs::write(
        glibc_root.join("etc/os-release"),
        "ID=debian\nVERSION_ID=\"11\"\nPRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\n",
    )
    .unwrap();
    fs::write(
        glibc_root.join("lib/x86_64-linux-gnu/libc.so.6"),
        build_verdef_dso(62, "libc.so.6", &["GLIBC_2.2.5", "GLIBC_2.31"]),
    )
    .unwrap();

    let musl_root = tmp.path().join("musl_root");
    fs::create_dir_all(musl_root.join("etc")).unwrap();
    fs::create_dir_all(musl_root.join("lib")).unwrap();
    fs::write(
        musl_root.join("etc/os-release"),
        "ID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME=\"Alpine Linux v3.21\"\n",
    )
    .unwrap();
    fs::write(musl_root.join("lib/ld-musl-x86_64.so.1"), b"musl").unwrap();

    let bin_231 = tmp.path().join("app_231");
    let bin_234 = tmp.path().join("app_234");
    let bytes_231 = build_glibc_req_elf("close_range", "GLIBC_2.31");
    let bytes_234 = build_glibc_req_elf("posix_spawn_file_actions_addchdir_np", "GLIBC_2.34");
    fs::write(&bin_231, &bytes_231).unwrap();
    fs::write(&bin_234, &bytes_234).unwrap();

    // Library API: parse_matrix_targets_with_host + evaluate_matrix_with_host
    let host_abi = detect_host_from_sysroot(&glibc_root, "x86_64").unwrap();
    let targets =
        parse_matrix_targets_with_host(&["rhel-8,native,host".to_string()], Some(&host_abi))
            .unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].id.as_ref(), "rhel-8");
    assert_eq!(targets[1].id.as_ref(), "host");
    assert!(targets[1]
        .display_name
        .contains("Debian GNU/Linux 11 (bullseye)"));

    let inputs = vec![
        ("app_231".to_string(), analyze_bytes(&bytes_231).unwrap()),
        ("app_234".to_string(), analyze_bytes(&bytes_234).unwrap()),
    ];
    let report = evaluate_matrix_with_host(
        &inputs,
        &Policy::default(),
        &targets,
        Some(&host_abi),
        MatrixMetadata::default(),
    );
    // app_231 fails rhel-8 (2.28) but passes host (2.31)
    assert!(!report.entries[0].results[0].passed);
    assert!(report.entries[0].results[1].passed);
    // app_234 fails both rhel-8 and host
    assert!(!report.entries[1].results[0].passed);
    assert!(!report.entries[1].results[1].passed);

    let csv = render_matrix(OutputFormat::Csv, &report, MatrixRenderOptions::default()).unwrap();
    assert!(csv.contains("path,arch,oldest_glibc_target,rhel-8,host\n"));
    assert!(
        csv.contains("app_231,x86-64,,FAIL:BC001,PASS\n"),
        "csv: {csv}"
    );
    assert!(
        csv.contains("app_234,x86-64,,FAIL:BC001,FAIL:BC001\n"),
        "csv: {csv}"
    );

    let md = render_matrix(
        OutputFormat::Markdown,
        &report,
        MatrixRenderOptions::default(),
    )
    .unwrap();
    assert!(md.contains("`host`"));

    // CLI: --targets rhel-8,host --sysroot <glibc_root> without --tree
    let cli_out = Command::new(BINCOMPAT)
        .args(["matrix", "--targets", "rhel-8,host", "--sysroot"])
        .arg(&glibc_root)
        .args(["--format", "json"])
        .arg(&bin_231)
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json = String::from_utf8_lossy(&cli_out.stdout);
    assert!(cli_json.contains("\"id\": \"host\""));
    assert!(cli_json.contains("\"supported_targets\": [\"host\"]"));

    // CLI: --include-host against musl sysroot appends 16th target column
    let musl_out = Command::new(BINCOMPAT)
        .args(["matrix", "--include-host", "--sysroot"])
        .arg(&musl_root)
        .args(["--format", "json"])
        .arg(&bin_231)
        .output()
        .unwrap();
    assert!(
        musl_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&musl_out.stderr)
    );
    let musl_json = String::from_utf8_lossy(&musl_out.stdout);
    assert!(musl_json.contains("\"target_count\": 16"));
    assert!(musl_json.contains("\"id\": \"host\""));
    assert!(musl_json.contains("\"libc\": \"musl\""));
    assert!(musl_json.contains("\"blocking_rules\": [\"BC008\"]"));

    // CLI: --sysroot without --tree, --include-host, or host target is rejected cleanly
    let bad_sysroot = Command::new(BINCOMPAT)
        .args(["matrix", "--targets", "rhel-8", "--sysroot"])
        .arg(&glibc_root)
        .arg(&bin_231)
        .output()
        .unwrap();
    assert_eq!(bad_sysroot.status.code(), Some(2));

    // Completions expose --include-host and host target for matrix
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let comp = render_completions(shell);
        assert!(comp.contains("include-host"), "missing in {shell:?}");
    }
    let _ = MatrixTarget::alpine();
}

#[test]
fn host_csv_exports_rfc4180_row_for_glibc_and_musl_sysroots() {
    let dir = TempDir::new("host-csv");
    let root = dir.path().join("ubuntu_sysroot");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("lib/x86_64-linux-gnu")).unwrap();
    fs::write(
        root.join("etc/os-release"),
        "ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu, 22.04 \\\"Jammy\\\"\"\n",
    )
    .unwrap();
    let libc_bytes = build_verdef_dso(
        62,
        "libc.so.6",
        &["GLIBC_2.2.5", "GLIBC_2.35", "GLIBC_ABI_DT_RELR"],
    );
    fs::write(root.join("lib/x86_64-linux-gnu/libc.so.6"), libc_bytes).unwrap();

    let host = detect_host_from_sysroot(&root, "x86_64").unwrap();
    let api_csv = render_host(OutputFormat::Csv, &host).unwrap();

    let out = Command::new(BINCOMPAT)
        .args(["host", "--sysroot"])
        .arg(&root)
        .args(["--format", "csv"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let cli_csv = String::from_utf8(out.stdout).unwrap();
    assert_eq!(cli_csv, api_csv);

    let lines: Vec<&str> = cli_csv.lines().collect();
    assert_eq!(lines.len(), 2, "expected header + 1 data row:\n{cli_csv}");
    assert_eq!(
        lines[0],
        "sysroot,os,arch,libc,distro_id,version_id,pretty_name,kernel_release,matched_target,highest_compatible_target,glibc,glibcxx,supports_dt_relr,abi_tags,compatible_targets"
    );
    assert!(cli_csv.contains(",linux,x86_64,glibc,ubuntu,22.04,"));
    assert!(cli_csv.contains(",2.35,,true,GLIBC_ABI_DT_RELR,"));

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let comp = render_completions(shell);
        assert!(
            comp.contains("toml csv") || comp.contains("'toml', 'csv'"),
            "missing host csv in {shell:?}"
        );
    }
}

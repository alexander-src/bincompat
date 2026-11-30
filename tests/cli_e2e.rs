use std::fs;
use std::process::Command;

use bincompat::supported_target_ids;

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

fn push_shdr(
    buf: &mut Vec<u8>,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
) {
    put_u32(buf, 0);
    put_u32(buf, sh_type);
    put_u64(buf, 0);
    put_u64(buf, 0);
    put_u64(buf, sh_offset);
    put_u64(buf, sh_size);
    put_u32(buf, sh_link);
    put_u32(buf, 0);
    put_u64(buf, 8);
    put_u64(buf, sh_entsize);
}

fn build_glibc_elf(glibc_tag: &str, sym_name: &str) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = dynstr.push(glibc_tag);
    let s_sym = dynstr.push(sym_name);
    let s_canary = dynstr.push("__stack_chk_fail");

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc));
    put_i64(&mut dynamic, 0x6fff_fffb); // DT_FLAGS_1
    put_u64(&mut dynamic, 0x0800_0001); // DF_1_PIE | DF_1_NOW
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);
    for name in [s_sym, s_canary] {
        put_u32(&mut dynsym, name);
        dynsym.push((1 << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, 2);
    }

    let mut verneed = Vec::new();
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, 1);
    put_u32(&mut verneed, s_libc);
    put_u32(&mut verneed, 16);
    put_u32(&mut verneed, 0);
    put_u32(&mut verneed, 0);
    put_u16(&mut verneed, 0);
    put_u16(&mut verneed, 2);
    put_u32(&mut verneed, s_tag);
    put_u32(&mut verneed, 0);

    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    let mut elf = vec![0u8; 64 + 3 * 56];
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
    push_shdr(&mut elf, 0, 0, 0, 0, 0);
    push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
    push_shdr(&mut elf, 6, dynamic_off, dynamic.len() as u64, 1, 16);
    push_shdr(&mut elf, 11, dynsym_off, dynsym.len() as u64, 1, 24);
    push_shdr(&mut elf, 0x6fff_ffff, versym_off, versym.len() as u64, 3, 2);
    push_shdr(
        &mut elf,
        0x6fff_fffe,
        verneed_off,
        verneed.len() as u64,
        1,
        0,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3);
    put_u16(&mut ehdr, 62);
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1000);
    put_u64(&mut ehdr, 64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, 3);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 6);
    put_u16(&mut ehdr, 0);
    elf[0..64].copy_from_slice(&ehdr);

    let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, off: u64, filesz: u64| {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, p_type);
        put_u32(&mut ph, p_flags);
        put_u64(&mut ph, off);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, filesz);
        put_u64(&mut ph, filesz);
        put_u64(&mut ph, 8);
        let start = 64 + slot * 56;
        elf[start..start + 56].copy_from_slice(&ph);
    };
    write_phdr(0, 3, 4, interp_off, interp.len() as u64);
    write_phdr(1, 0x6474_e552, 4, 0, 0);
    write_phdr(2, 0x6474_e551, 6, 0, 0);
    elf
}

#[test]
fn cli_completions_help_and_version_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let dir = std::env::temp_dir().join(format!("bincompat_e2e_comp_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. --version and -V
    for flag in ["--version", "-V"] {
        let out = Command::new(bin).arg(flag).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            text.trim(),
            format!("bincompat {}", env!("CARGO_PKG_VERSION"))
        );
    }

    // 2. help <subcommand> and <subcommand> --help for every subcommand
    for (sub, header) in [
        ("scan", "bincompat scan -"),
        ("check", "bincompat check -"),
        ("diff", "bincompat diff -"),
        ("targets", "bincompat targets -"),
        ("completions", "bincompat completions -"),
        ("man", "bincompat man -"),
    ] {
        let via_help = Command::new(bin).args(["help", sub]).output().unwrap();
        assert_eq!(via_help.status.code(), Some(0));
        assert!(std::str::from_utf8(&via_help.stdout)
            .unwrap()
            .contains(header));

        let via_flag = Command::new(bin).args([sub, "--help"]).output().unwrap();
        assert_eq!(via_flag.status.code(), Some(0));
        assert_eq!(via_flag.stdout, via_help.stdout);
    }

    // 3. completions bash|zsh|fish stdout, -o/--out, determinism, and dynamic target IDs
    let targets = supported_target_ids();
    for shell in ["bash", "zsh", "fish"] {
        let first = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(first.status.code(), Some(0));
        let second = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(second.status.code(), Some(0));
        assert_eq!(
            first.stdout, second.stdout,
            "non-deterministic {shell} completions"
        );

        let script = String::from_utf8(first.stdout.clone()).unwrap();
        for target_id in &targets {
            assert!(
                script.contains(target_id),
                "{shell} completion missing {target_id}"
            );
        }

        let out_file = dir.join(format!("bincompat.{shell}"));
        let to_file = Command::new(bin)
            .args([
                "completions",
                shell,
                &format!("--out={}", out_file.display()),
            ])
            .output()
            .unwrap();
        assert_eq!(to_file.status.code(), Some(0));
        assert!(to_file.stdout.is_empty());
        assert_eq!(fs::read(&out_file).unwrap(), first.stdout);
    }

    // Invalid shell returns exit code 2
    let bad_shell = Command::new(bin)
        .args(["completions", "tcsh"])
        .output()
        .unwrap();
    assert_eq!(bad_shell.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_shell.stderr).contains("unknown shell"));

    // 4. bincompat man stdout, -o/--out, determinism, and rule coverage
    let man_1 = Command::new(bin).args(["man"]).output().unwrap();
    let man_2 = Command::new(bin).args(["man"]).output().unwrap();
    assert_eq!(man_1.status.code(), Some(0));
    assert_eq!(man_1.stdout, man_2.stdout);
    let man_str = String::from_utf8(man_1.stdout.clone()).unwrap();
    assert!(man_str.starts_with(".TH BINCOMPAT 1 "));
    assert!(man_str.contains("BC016"));
    assert!(man_str.contains("BC107"));

    let man_file = dir.join("bincompat.1");
    let man_to_file = Command::new(bin)
        .args(["man", &format!("--out={}", man_file.display())])
        .output()
        .unwrap();
    assert_eq!(man_to_file.status.code(), Some(0));
    assert!(man_to_file.stdout.is_empty());
    assert_eq!(fs::read(&man_file).unwrap(), man_1.stdout);

    let man_extra = Command::new(bin)
        .args(["man", "unexpected"])
        .output()
        .unwrap();
    assert_eq!(man_extra.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_quiet_out_determinism_and_exit_codes_zero_one_two() {
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let dir = std::env::temp_dir().join(format!("bincompat_e2e_codes_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let v228 = dir.join("v228.elf");
    let v238 = dir.join("v238.elf");
    fs::write(&v228, build_glibc_elf("GLIBC_2.28", "fcntl64")).unwrap();
    fs::write(&v238, build_glibc_elf("GLIBC_2.38", "__isoc23_strtol")).unwrap();

    // 1. Deterministic repeated output for scan, check, diff, and targets
    let scan_1 = Command::new(bin)
        .args(["scan"])
        .arg(&v228)
        .output()
        .unwrap();
    let scan_2 = Command::new(bin)
        .args(["scan"])
        .arg(&v228)
        .output()
        .unwrap();
    assert_eq!(scan_1.status.code(), Some(0));
    assert_eq!(scan_1.stdout, scan_2.stdout);

    let targets_1 = Command::new(bin).args(["targets"]).output().unwrap();
    let targets_2 = Command::new(bin).args(["targets"]).output().unwrap();
    assert_eq!(targets_1.status.code(), Some(0));
    assert_eq!(targets_1.stdout, targets_2.stdout);

    // 2. Exit 0 on pass, --quiet suppresses stdout, --quiet + --out still writes report
    let check_quiet = Command::new(bin)
        .args(["check", "--target=rhel-8", "--quiet"])
        .arg(&v228)
        .output()
        .unwrap();
    assert_eq!(check_quiet.status.code(), Some(0));
    assert!(check_quiet.stdout.is_empty());

    let check_out = dir.join("check.json");
    let check_quiet_out = Command::new(bin)
        .args([
            "check",
            "--target=rhel-8",
            "--quiet",
            "--format=json",
            "-o",
            check_out.to_str().unwrap(),
        ])
        .arg(&v228)
        .output()
        .unwrap();
    assert_eq!(check_quiet_out.status.code(), Some(0));
    assert!(check_quiet_out.stdout.is_empty());
    assert!(fs::read_to_string(&check_out)
        .unwrap()
        .contains("\"passed\": true"));

    let diff_out = dir.join("diff.json");
    let diff_quiet_out = Command::new(bin)
        .args([
            "diff",
            "--quiet",
            "--format=json",
            "-o",
            diff_out.to_str().unwrap(),
        ])
        .arg(&v228)
        .arg(&v228)
        .output()
        .unwrap();
    assert_eq!(diff_quiet_out.status.code(), Some(0));
    assert!(diff_quiet_out.stdout.is_empty());
    assert!(fs::read_to_string(&diff_out)
        .unwrap()
        .contains("\"passed\": true"));

    // 3. Exit 1 on failure (even with --quiet, failure report is printed to stdout)
    let check_fail_1 = Command::new(bin)
        .args(["check", "--target=rhel-8", "--quiet"])
        .arg(&v238)
        .output()
        .unwrap();
    let check_fail_2 = Command::new(bin)
        .args(["check", "--target=rhel-8", "--quiet"])
        .arg(&v238)
        .output()
        .unwrap();
    assert_eq!(check_fail_1.status.code(), Some(1));
    assert_eq!(check_fail_1.stdout, check_fail_2.stdout);
    assert!(String::from_utf8(check_fail_1.stdout)
        .unwrap()
        .contains("Policy Status: FAIL"));

    let diff_fail_1 = Command::new(bin)
        .args(["diff", "--quiet"])
        .arg(&v228)
        .arg(&v238)
        .output()
        .unwrap();
    let diff_fail_2 = Command::new(bin)
        .args(["diff", "--quiet"])
        .arg(&v228)
        .arg(&v238)
        .output()
        .unwrap();
    assert_eq!(diff_fail_1.status.code(), Some(1));
    assert_eq!(diff_fail_1.stdout, diff_fail_2.stdout);
    assert!(String::from_utf8(diff_fail_1.stdout)
        .unwrap()
        .contains("Diff Status: FAIL"));

    // 4. Exit 2 on usage/missing file errors
    let missing = Command::new(bin)
        .args(["scan"])
        .arg(dir.join("does_not_exist.elf"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let no_args = Command::new(bin).output().unwrap();
    assert_eq!(no_args.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_target_override_to_alpine_completions_relro_and_batch_all_symbols() {
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let dir = std::env::temp_dir().join(format!("bincompat_e2e_r3p1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Dynamic musl binary with DT_RELR passes `--target=rhel-8 --target=alpine`
    //    (stale GLIBC_ABI_DT_RELR from rhel-8 must NOT leak into alpine target)
    let musl_relr_bytes = {
        let mut dynstr = StrTab::new();
        let s_musl = dynstr.push("libc.musl-x86_64.so.1");
        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(s_musl));
        put_i64(&mut dynamic, 36); // DT_RELR
        put_u64(&mut dynamic, 0x2000);
        put_i64(&mut dynamic, 0);
        put_u64(&mut dynamic, 0);

        let interp = b"/lib/ld-musl-x86_64.so.1\0";
        let mut elf = vec![0u8; 64 + 56];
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
        let dyn_off = elf.len() as u64;
        elf.extend_from_slice(&dynamic);
        let shoff = elf.len() as u64;
        push_shdr(&mut elf, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
        push_shdr(&mut elf, 6, dyn_off, dynamic.len() as u64, 1, 16);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, 62);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, 64);
        put_u64(&mut ehdr, shoff);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, 1);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, 0);
        elf[0..64].copy_from_slice(&ehdr);

        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, 3); // PT_INTERP
        put_u32(&mut ph, 4);
        put_u64(&mut ph, interp_off);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, interp.len() as u64);
        put_u64(&mut ph, interp.len() as u64);
        put_u64(&mut ph, 8);
        elf[64..120].copy_from_slice(&ph);
        elf
    };
    let musl_path = dir.join("musl_relr.elf");
    fs::write(&musl_path, &musl_relr_bytes).unwrap();

    let override_alpine = Command::new(bin)
        .args(["check", "--target=rhel-8", "--target=alpine"])
        .arg(&musl_path)
        .output()
        .unwrap();
    assert_eq!(
        override_alpine.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&override_alpine.stdout),
        String::from_utf8_lossy(&override_alpine.stderr)
    );

    let override_rhel = Command::new(bin)
        .args(["check", "--target=alpine", "--target=rhel-8"])
        .arg(&musl_path)
        .output()
        .unwrap();
    assert_eq!(override_rhel.status.code(), Some(1));

    // 2. Completions do not offer invalid `none` for --require-relro
    for shell in ["bash", "zsh", "fish"] {
        let out = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.contains("partial full"));
        assert!(!script.contains("none partial full"));
    }

    // 3. Batch Markdown scan & batch text check honor --all-symbols consistently
    let batch_dir = dir.join("batch");
    fs::create_dir_all(&batch_dir).unwrap();
    let many_bytes = {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");
        let s_tag = dynstr.push("GLIBC_2.36");
        let names = [
            "__fort01_chk",
            "__fort02_chk",
            "__fort03_chk",
            "__fort04_chk",
            "__fort05_chk",
            "__fort06_chk",
            "__fort07_chk",
            "__fort08_chk",
            "sym_01",
            "sym_02",
            "sym_03",
            "sym_04",
            "sym_05",
            "sym_06",
            "sym_07",
            "sym_08",
        ];
        let sym_offs: Vec<u32> = names.iter().map(|n| dynstr.push(n)).collect();

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1);
        put_u64(&mut dynamic, u64::from(s_libc));
        put_i64(&mut dynamic, 0);
        put_u64(&mut dynamic, 0);

        let mut dynsym = Vec::new();
        let mut versym = Vec::new();
        dynsym.extend_from_slice(&[0u8; 24]);
        put_u16(&mut versym, 0);
        for off in sym_offs {
            put_u32(&mut dynsym, off);
            dynsym.push((1 << 4) | 2);
            dynsym.push(0);
            put_u16(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u16(&mut versym, 2);
        }

        let mut verneed = Vec::new();
        put_u16(&mut verneed, 1);
        put_u16(&mut verneed, 1);
        put_u32(&mut verneed, s_libc);
        put_u32(&mut verneed, 16);
        put_u32(&mut verneed, 0);
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, 2);
        put_u32(&mut verneed, s_tag);
        put_u32(&mut verneed, 0);

        let mut elf = vec![0u8; 64];
        let dynstr_off = elf.len() as u64;
        elf.extend_from_slice(&dynstr.bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let dyn_off = elf.len() as u64;
        elf.extend_from_slice(&dynamic);
        let dynsym_off = elf.len() as u64;
        elf.extend_from_slice(&dynsym);
        let versym_off = elf.len() as u64;
        elf.extend_from_slice(&versym);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let vn_off = elf.len() as u64;
        elf.extend_from_slice(&verneed);

        let shoff = elf.len() as u64;
        push_shdr(&mut elf, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
        push_shdr(&mut elf, 6, dyn_off, dynamic.len() as u64, 1, 16);
        push_shdr(&mut elf, 11, dynsym_off, dynsym.len() as u64, 1, 24);
        push_shdr(&mut elf, 0x6fff_ffff, versym_off, versym.len() as u64, 3, 2);
        push_shdr(&mut elf, 0x6fff_fffe, vn_off, verneed.len() as u64, 1, 0);

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, 62);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, 0);
        put_u64(&mut ehdr, shoff);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 6);
        put_u16(&mut ehdr, 0);
        elf[0..64].copy_from_slice(&ehdr);
        elf
    };
    fs::write(batch_dir.join("many.elf"), &many_bytes).unwrap();
    fs::write(
        batch_dir.join("ok.elf"),
        build_glibc_elf("GLIBC_2.28", "fcntl64"),
    )
    .unwrap();

    // Batch scan Markdown: without --all-symbols has no Symbols section; with --all-symbols lists all
    let scan_md_default = Command::new(bin)
        .args(["scan", "--format=markdown"])
        .arg(&batch_dir)
        .output()
        .unwrap();
    assert_eq!(scan_md_default.status.code(), Some(0));
    let scan_md_default_str = String::from_utf8(scan_md_default.stdout).unwrap();
    assert!(!scan_md_default_str.contains("### Symbols:"));

    let scan_md_all = Command::new(bin)
        .args(["scan", "--format=markdown", "--all-symbols"])
        .arg(&batch_dir)
        .output()
        .unwrap();
    assert_eq!(scan_md_all.status.code(), Some(0));
    let scan_md_all_str = String::from_utf8(scan_md_all.stdout).unwrap();
    assert!(scan_md_all_str.contains("### Symbols:"));
    assert!(scan_md_all_str.contains("__fort08_chk"));
    assert!(scan_md_all_str.contains("sym_08"));

    // Batch check text: default truncates after 6 symbols (+10 more); --all-symbols lists every symbol
    let check_txt_default = Command::new(bin)
        .args(["check", "--target=rhel-8"])
        .arg(&batch_dir)
        .output()
        .unwrap();
    assert_eq!(check_txt_default.status.code(), Some(1));
    let check_txt_default_str = String::from_utf8(check_txt_default.stdout).unwrap();
    assert!(check_txt_default_str.contains("+10 more"));
    assert!(!check_txt_default_str.contains("sym_08@GLIBC_2.36"));

    let check_txt_all = Command::new(bin)
        .args(["check", "--target=rhel-8", "--all-symbols"])
        .arg(&batch_dir)
        .output()
        .unwrap();
    assert_eq!(check_txt_all.status.code(), Some(1));
    let check_txt_all_str = String::from_utf8(check_txt_all.stdout).unwrap();
    assert!(!check_txt_all_str.contains(" more"));
    assert!(check_txt_all_str.contains("__fort08_chk@GLIBC_2.36"));
    assert!(check_txt_all_str.contains("sym_08@GLIBC_2.36"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_gnu_property_flags_config_and_diff_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let dir = std::env::temp_dir().join(format!("bincompat_e2e_gnu_prop_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let build_prop_elf = |e_machine: u16, props: &[(u32, u32)]| -> Vec<u8> {
        let mut desc = Vec::new();
        for (pr_type, bits) in props {
            put_u32(&mut desc, *pr_type);
            put_u32(&mut desc, 4);
            put_u32(&mut desc, *bits);
            put_u32(&mut desc, 0);
        }
        let has_note = !desc.is_empty();
        let phnum = if has_note { 1u16 } else { 0u16 };
        let mut elf = vec![0u8; 64 + usize::from(phnum) * 56];
        let mut note_off = 0u64;
        let mut note_len = 0u64;
        if has_note {
            note_off = elf.len() as u64;
            put_u32(&mut elf, 4);
            put_u32(&mut elf, u32::try_from(desc.len()).unwrap());
            put_u32(&mut elf, 5);
            elf.extend_from_slice(b"GNU\0");
            elf.extend_from_slice(&desc);
            note_len = elf.len() as u64 - note_off;
        }
        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, e_machine);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, if has_note { 64 } else { 0 });
        put_u64(&mut ehdr, 0);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, phnum);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 0);
        elf[0..64].copy_from_slice(&ehdr);
        if has_note {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, 0x6474_e553);
            put_u32(&mut ph, 4);
            put_u64(&mut ph, note_off);
            put_u64(&mut ph, note_off);
            put_u64(&mut ph, note_off);
            put_u64(&mut ph, note_len);
            put_u64(&mut ph, note_len);
            put_u64(&mut ph, 8);
            elf[64..120].copy_from_slice(&ph);
        }
        elf
    };

    let x86_good = dir.join("x86_cet_v2.elf");
    let x86_bad = dir.join("x86_nocet_v3.elf");
    let arm_good = dir.join("arm_bti_pac.elf");
    let arm_bad = dir.join("arm_plain.elf");
    fs::write(
        &x86_good,
        build_prop_elf(62, &[(0xc000_0002, 0x3), (0xc000_8002, 0x3)]),
    )
    .unwrap();
    fs::write(&x86_bad, build_prop_elf(62, &[(0xc000_8002, 0x7)])).unwrap();
    fs::write(&arm_good, build_prop_elf(183, &[(0xc000_0000, 0x3)])).unwrap();
    fs::write(&arm_bad, build_prop_elf(183, &[])).unwrap();

    // 1. CLI --require-cet + --max-x86-isa (both space-separated and = syntax)
    let ok = Command::new(bin)
        .args(["check", "--require-cet", "--max-x86-isa", "v2"])
        .arg(&x86_good)
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    let fail = Command::new(bin)
        .args([
            "check",
            "--require-cet",
            "--max-x86-isa=v2",
            "--format=sarif",
        ])
        .arg(&x86_bad)
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));
    let fail_sarif = String::from_utf8(fail.stdout).unwrap();
    assert!(fail_sarif.contains("\"ruleId\": \"BC013\""));
    assert!(fail_sarif.contains("\"ruleId\": \"BC016\""));

    // 2. CLI --require-bti and --require-pac on AArch64
    let arm_ok = Command::new(bin)
        .args(["check", "--require-bti", "--require-pac"])
        .arg(&arm_good)
        .output()
        .unwrap();
    assert_eq!(arm_ok.status.code(), Some(0));

    let arm_fail = Command::new(bin)
        .args(["check", "--require-bti", "--require-pac", "--format=github"])
        .arg(&arm_bad)
        .output()
        .unwrap();
    assert_eq!(arm_fail.status.code(), Some(1));
    let arm_gh = String::from_utf8(arm_fail.stdout).unwrap();
    assert!(arm_gh.contains("title=bincompat BC014"));
    assert!(arm_gh.contains("title=bincompat BC015"));

    // 3. TOML config with CLI override (--max-x86-isa=v3 overrides config max_x86_isa = "v2")
    let cfg_path = dir.join("policy.toml");
    fs::write(&cfg_path, "require_cet = false\nmax_x86_isa = \"v2\"\n").unwrap();
    let cfg_fail = Command::new(bin)
        .args(["check", "-c", cfg_path.to_str().unwrap()])
        .arg(&x86_bad)
        .output()
        .unwrap();
    assert_eq!(cfg_fail.status.code(), Some(1));

    let cfg_override_pass = Command::new(bin)
        .args([
            "check",
            "-c",
            cfg_path.to_str().unwrap(),
            "--max-x86-isa=v3",
        ])
        .arg(&x86_bad)
        .output()
        .unwrap();
    assert_eq!(cfg_override_pass.status.code(), Some(0));

    // 4. Diff detects CET loss (BC105) + ISA bump (BC107) end-to-end
    let diff = Command::new(bin)
        .args(["diff", "--format=sarif"])
        .arg(&x86_good)
        .arg(&x86_bad)
        .output()
        .unwrap();
    assert_eq!(diff.status.code(), Some(1));
    let diff_sarif = String::from_utf8(diff.stdout).unwrap();
    assert!(diff_sarif.contains("\"ruleId\": \"BC105\""));
    assert!(diff_sarif.contains("\"ruleId\": \"BC107\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_symbol_suppressions_toml_config_and_exclude_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let dir = std::env::temp_dir().join(format!("bincompat_e2e_supp_excl_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tree = dir.join("dist");
    let build_dir = tree.join("sub").join("build");
    fs::create_dir_all(&build_dir).unwrap();

    // Build a binary with a strong GLIBC_2.36 symbol (pidfd_open) and a weak GLIBC_2.36 symbol
    // (arc4random), plus a failing binary in sub/build/ and a .debug binary at top level.
    let mixed_elf = {
        let mut dynstr = StrTab::new();
        let s_libc = dynstr.push("libc.so.6");
        let s_tag = dynstr.push("GLIBC_2.36");
        let s_weak = dynstr.push("arc4random");
        let s_strong = dynstr.push("pidfd_open");

        let mut dynamic = Vec::new();
        put_i64(&mut dynamic, 1);
        put_u64(&mut dynamic, u64::from(s_libc));
        put_i64(&mut dynamic, 0x6fff_fffb);
        put_u64(&mut dynamic, 0x0800_0001);
        put_i64(&mut dynamic, 0);
        put_u64(&mut dynamic, 0);

        let mut dynsym = Vec::new();
        let mut versym = Vec::new();
        dynsym.extend_from_slice(&[0u8; 24]);
        put_u16(&mut versym, 0);
        for (name, bind) in [(s_weak, 2u8), (s_strong, 1u8)] {
            put_u32(&mut dynsym, name);
            dynsym.push((bind << 4) | 2);
            dynsym.push(0);
            put_u16(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u16(&mut versym, 2);
        }

        let mut verneed = Vec::new();
        put_u16(&mut verneed, 1);
        put_u16(&mut verneed, 1);
        put_u32(&mut verneed, s_libc);
        put_u32(&mut verneed, 16);
        put_u32(&mut verneed, 0);
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, 2);
        put_u32(&mut verneed, s_tag);
        put_u32(&mut verneed, 0);

        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let mut elf = vec![0u8; 64 + 3 * 56];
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
        push_shdr(&mut elf, 0, 0, 0, 0, 0);
        push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
        push_shdr(&mut elf, 6, dynamic_off, dynamic.len() as u64, 1, 16);
        push_shdr(&mut elf, 11, dynsym_off, dynsym.len() as u64, 1, 24);
        push_shdr(&mut elf, 0x6fff_ffff, versym_off, versym.len() as u64, 3, 2);
        push_shdr(
            &mut elf,
            0x6fff_fffe,
            verneed_off,
            verneed.len() as u64,
            1,
            0,
        );

        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, 62);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, 64);
        put_u64(&mut ehdr, shoff);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, 3);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 6);
        put_u16(&mut ehdr, 0);
        elf[0..64].copy_from_slice(&ehdr);

        let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, off: u64, filesz: u64| {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, p_type);
            put_u32(&mut ph, p_flags);
            put_u64(&mut ph, off);
            put_u64(&mut ph, 0);
            put_u64(&mut ph, 0);
            put_u64(&mut ph, filesz);
            put_u64(&mut ph, filesz);
            put_u64(&mut ph, 8);
            let start = 64 + slot * 56;
            elf[start..start + 56].copy_from_slice(&ph);
        };
        write_phdr(0, 3, 4, interp_off, interp.len() as u64);
        write_phdr(1, 0x6474_e552, 4, 0, 0);
        write_phdr(2, 0x6474_e551, 6, 0, 0);
        elf
    };
    let bad_elf = build_glibc_elf("GLIBC_2.38", "__isoc23_strtol");

    fs::write(tree.join("app.elf"), &mixed_elf).unwrap();
    fs::write(tree.join("app.debug"), &bad_elf).unwrap();
    fs::write(build_dir.join("tmp.elf"), &bad_elf).unwrap();

    // Config supplies target, ignore_weak_symbols, and exclude for **/build/**;
    // CLI supplies --allow-symbol=pidfd_open@GLIBC_2.36 and --exclude *.debug!
    let cfg_path = dir.join("bincompat.toml");
    fs::write(
        &cfg_path,
        "target = \"rhel-8\"\nignore_weak_symbols = true\nexclude = [\"**/build/**\"]\n",
    )
    .unwrap();

    let fail_without_cli = Command::new(bin)
        .args(["check", "-r", "-c", cfg_path.to_str().unwrap()])
        .arg(&tree)
        .output()
        .unwrap();
    assert_eq!(fail_without_cli.status.code(), Some(1));

    let pass_merged = Command::new(bin)
        .args([
            "check",
            "-r",
            "-c",
            cfg_path.to_str().unwrap(),
            "--allow-symbol=pidfd_open@GLIBC_2.36",
            "--exclude",
            "*.debug",
            "--format=json",
        ])
        .arg(&tree)
        .output()
        .unwrap();
    assert_eq!(pass_merged.status.code(), Some(0));
    let pass_json = String::from_utf8(pass_merged.stdout).unwrap();
    assert!(pass_json.contains("\"passed\": true"));
    assert!(pass_json.contains("\"excluded\": 2"));
    assert!(pass_json.contains("\"suppressed_symbols\": 2"));
    assert!(pass_json.contains("\"arc4random@GLIBC_2.36\", \"pidfd_open@GLIBC_2.36\""));

    // Modifier alone without a policy constraint exits with code 2
    let mod_only = Command::new(bin)
        .args(["check", "--ignore-weak-symbols"])
        .arg(tree.join("app.elf"))
        .output()
        .unwrap();
    assert_eq!(mod_only.status.code(), Some(2));

    // Completions include the new flags across bash, zsh, fish
    for shell in ["bash", "zsh", "fish"] {
        let comp = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(comp.status.code(), Some(0));
        let script = String::from_utf8(comp.stdout).unwrap();
        for flag in [
            "allow-symbol",
            "ignore-weak-symbols",
            "ignore-needed",
            "ignore-rpath",
            "ignore-interp",
            "ignore-hardening",
            "exclude",
        ] {
            assert!(script.contains(flag), "{shell} completion missing {flag}");
        }
    }

    // diff --help documents all directory diff and ignore options
    let diff_help = Command::new(bin).args(["diff", "--help"]).output().unwrap();
    assert_eq!(diff_help.status.code(), Some(0));
    let diff_help_str = String::from_utf8(diff_help.stdout).unwrap();
    for flag in [
        "--recursive",
        "--exclude",
        "--ignore-needed",
        "--ignore-rpath",
        "--ignore-interp",
        "--ignore-hardening",
    ] {
        assert!(
            diff_help_str.contains(flag),
            "diff --help missing {flag}:\n{diff_help_str}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

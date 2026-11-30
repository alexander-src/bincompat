use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    all_matrix_targets, analyze_bytes, evaluate_matrix, load_policy_config, parse_matrix_targets,
    render_matrix, MatrixMetadata, MatrixRenderOptions, OutputFormat, Policy,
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

fn build_glibc_elf(glibc_tag: &str, hardened: bool) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let libc_off = dynstr.push("libc.so.6");
    let tag_off = dynstr.push(glibc_tag);
    let sym_off = dynstr.push("demo_call");
    let canary_off = hardened.then(|| dynstr.push("__stack_chk_fail"));

    let mut verneed_bytes = Vec::new();
    put_u16(&mut verneed_bytes, 1); // vn_version
    put_u16(&mut verneed_bytes, 1); // vn_cnt
    put_u32(&mut verneed_bytes, libc_off); // vn_file
    put_u32(&mut verneed_bytes, 16); // vn_aux
    put_u32(&mut verneed_bytes, 0); // vn_next
    put_u32(&mut verneed_bytes, 0); // vna_hash
    put_u16(&mut verneed_bytes, 0); // vna_flags
    put_u16(&mut verneed_bytes, 2); // vna_other
    put_u32(&mut verneed_bytes, tag_off); // vna_name
    put_u32(&mut verneed_bytes, 0); // vna_next

    let mut dynsym_bytes = Vec::new();
    let mut versym_bytes = Vec::new();
    dynsym_bytes.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    put_u16(&mut versym_bytes, 0);

    put_u32(&mut dynsym_bytes, sym_off);
    dynsym_bytes.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
    dynsym_bytes.push(0);
    put_u16(&mut dynsym_bytes, 0); // SHN_UNDEF
    put_u64(&mut dynsym_bytes, 0);
    put_u64(&mut dynsym_bytes, 0);
    put_u16(&mut versym_bytes, 2);

    if let Some(c_off) = canary_off {
        put_u32(&mut dynsym_bytes, c_off);
        dynsym_bytes.push((1 << 4) | 2);
        dynsym_bytes.push(0);
        put_u16(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, 1);
    }

    let mut shstrtab = StrTab::new();
    let sh_dynstr = shstrtab.push(".dynstr");
    let sh_dynsym = shstrtab.push(".dynsym");
    let sh_versym = shstrtab.push(".gnu.version");
    let sh_verneed = shstrtab.push(".gnu.version_r");
    let sh_dynamic = shstrtab.push(".dynamic");
    let sh_shstrtab = shstrtab.push(".shstrtab");

    let phnum: u16 = if hardened { 5 } else { 4 }; // PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_INTERP [, PT_GNU_RELRO]
    let phoff = 64usize;
    let payload_start = align_up(phoff + usize::from(phnum) * 56, 16);
    let mut body = vec![0u8; payload_start];

    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    let interp_off = body.len();
    body.extend_from_slice(interp);
    pad_to(&mut body, 8);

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

    let mut dynamic_bytes = Vec::new();
    put_i64(&mut dynamic_bytes, 1); // DT_NEEDED
    put_u64(&mut dynamic_bytes, u64::from(libc_off));
    if hardened {
        put_i64(&mut dynamic_bytes, 24); // DT_BIND_NOW
        put_u64(&mut dynamic_bytes, 0);
        put_i64(&mut dynamic_bytes, 0x6fff_fffb); // DT_FLAGS_1
        put_u64(&mut dynamic_bytes, 0x0800_0001); // DF_1_PIE | DF_1_NOW
    }
    put_i64(&mut dynamic_bytes, 0); // DT_NULL
    put_u64(&mut dynamic_bytes, 0);

    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic_bytes);
    pad_to(&mut body, 8);
    let load_end = body.len();

    let shstrtab_off = body.len();
    body.extend_from_slice(&shstrtab.bytes);
    pad_to(&mut body, 8);
    let shoff = body.len() as u64;

    let shdrs = [
        (0u32, 0u32, 0u64, 0u64, 0u32, 0u32, 0u64, 0u64),
        (
            sh_dynstr,
            3,
            dynstr_off as u64,
            dynstr.bytes.len() as u64,
            0,
            0,
            1,
            0,
        ),
        (
            sh_dynsym,
            11,
            dynsym_off as u64,
            dynsym_bytes.len() as u64,
            1,
            1,
            8,
            24,
        ),
        (
            sh_versym,
            0x6fff_ffff,
            versym_off as u64,
            versym_bytes.len() as u64,
            2,
            0,
            2,
            2,
        ),
        (
            sh_dynamic,
            6,
            dynamic_off as u64,
            dynamic_bytes.len() as u64,
            1,
            0,
            8,
            16,
        ),
        (
            sh_verneed,
            0x6fff_fffe,
            verneed_off as u64,
            verneed_bytes.len() as u64,
            1,
            1,
            8,
            0,
        ),
        (
            sh_shstrtab,
            3,
            shstrtab_off as u64,
            shstrtab.bytes.len() as u64,
            0,
            0,
            1,
            0,
        ),
    ];
    for (name, ty, off, sz, link, info, align, entsize) in shdrs {
        put_u32(&mut body, name);
        put_u32(&mut body, ty);
        put_u64(&mut body, 0);
        put_u64(&mut body, off);
        put_u64(&mut body, off);
        put_u64(&mut body, sz);
        put_u32(&mut body, link);
        put_u32(&mut body, info);
        put_u64(&mut body, align);
        put_u64(&mut body, entsize);
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, if hardened { 3 } else { 2 }); // ET_DYN vs ET_EXEC
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1000);
    put_u64(&mut ehdr, phoff as u64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phnum);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, 6);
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
    push_phdr(&mut phdrs, 0x6474_e551, if hardened { 6 } else { 7 }, 0, 0); // PT_GNU_STACK
    push_phdr(&mut phdrs, 3, 4, interp_off as u64, interp.len() as u64); // PT_INTERP
    if hardened {
        push_phdr(&mut phdrs, 0x6474_e552, 4, dynamic_off as u64, 64); // PT_GNU_RELRO
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    body
}

/// Strict RFC 4180 CSV parser used to verify round-trip parsing of `matrix --format csv`.
fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                other => field.push(other),
            }
        }
    }
    assert!(!in_quotes, "unterminated RFC 4180 quoted CSV field");
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_r7p1_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_init_writes_starter_config_guards_overwrite_supports_stdout_and_round_trips_check_and_matrix(
) {
    let dir = temp_test_dir("init");

    // 1. Default path in CWD writes ./bincompat.toml with rhel-8 preset
    let out_default = Command::new(BINCOMPAT)
        .args(["init"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(
        out_default.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let default_cfg_path = dir.join("bincompat.toml");
    assert!(default_cfg_path.is_file());
    let default_contents = fs::read_to_string(&default_cfg_path).unwrap();
    assert!(default_contents.contains("target = \"rhel-8\""));
    assert!(default_contents.contains("require_hardening = true"));
    assert!(default_contents.contains("forbid_rpath = true"));
    assert!(default_contents.contains("forbid_textrel = true"));
    assert!(default_contents.contains("ignore_weak_symbols = false"));
    assert!(default_contents.contains("allow_symbols = []"));
    assert!(default_contents.contains("exclude = ["));
    assert!(default_contents.contains("# exports_baseline ="));
    let parsed_cfg = load_policy_config(&default_cfg_path).unwrap();
    assert_eq!(parsed_cfg.target.as_deref(), Some("rhel-8"));

    // 2. Refuses to overwrite existing file without --force (exit 2)
    let out_refuse = Command::new(BINCOMPAT)
        .args(["init", "--target=ubuntu-22.04"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out_refuse.status.code(), Some(2));
    let refuse_err = String::from_utf8(out_refuse.stderr).unwrap();
    assert!(refuse_err.contains("refusing to overwrite"));
    assert_eq!(
        fs::read_to_string(&default_cfg_path).unwrap(),
        default_contents
    );

    // 3. Overwrites when --force is passed and canonicalizes alias (--target=rocky-8 -> rhel-8)
    let out_force = Command::new(BINCOMPAT)
        .args(["init", "--target=ubuntu-22.04", "--force"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out_force.status.code(), Some(0));
    let overwritten = fs::read_to_string(&default_cfg_path).unwrap();
    assert!(overwritten.contains("target = \"ubuntu-22.04\""));
    assert_eq!(
        load_policy_config(&default_cfg_path)
            .unwrap()
            .target
            .as_deref(),
        Some("ubuntu-22.04")
    );

    // 4. --stdout prints to stdout without touching disk
    let stdout_only_dir = dir.join("empty_sub");
    fs::create_dir_all(&stdout_only_dir).unwrap();
    let out_stdout = Command::new(BINCOMPAT)
        .args(["init", "--target=musl", "--stdout"])
        .current_dir(&stdout_only_dir)
        .output()
        .unwrap();
    assert_eq!(out_stdout.status.code(), Some(0));
    let stdout_toml = String::from_utf8(out_stdout.stdout).unwrap();
    assert!(stdout_toml.contains("target = \"alpine\""));
    assert!(!stdout_only_dir.join("bincompat.toml").exists());

    // 5. Custom path + round-trip directly with `bincompat check -c` and `bincompat matrix -c`
    let custom_cfg = dir.join("ci_policy.toml");
    let out_custom = Command::new(BINCOMPAT)
        .args(["init", "--target=rocky-8"])
        .arg(&custom_cfg)
        .output()
        .unwrap();
    assert_eq!(out_custom.status.code(), Some(0));
    assert!(String::from_utf8(out_custom.stdout)
        .unwrap()
        .contains("target = \"rhel-8\""));

    let good_elf = dir.join("good_228.elf");
    fs::write(&good_elf, build_glibc_elf("GLIBC_2.28", true)).unwrap();
    let newer_elf = dir.join("newer_234.elf");
    fs::write(&newer_elf, build_glibc_elf("GLIBC_2.34", true)).unwrap();

    let check_pass = Command::new(BINCOMPAT)
        .args(["check", "-c"])
        .arg(&custom_cfg)
        .arg(&good_elf)
        .output()
        .unwrap();
    assert_eq!(
        check_pass.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&check_pass.stderr)
    );

    let check_fail = Command::new(BINCOMPAT)
        .args(["check", "-c"])
        .arg(&custom_cfg)
        .arg(&newer_elf)
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(1));
    assert!(String::from_utf8(check_fail.stdout)
        .unwrap()
        .contains("GLIBC_2.34"));

    let matrix_cfg = Command::new(BINCOMPAT)
        .args(["matrix", "-c"])
        .arg(&custom_cfg)
        .args(["--targets=centos-7,rhel-8,rhel-9,alpine", "--format=csv"])
        .arg(&good_elf)
        .output()
        .unwrap();
    assert_eq!(
        matrix_cfg.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&matrix_cfg.stderr)
    );
    let rows = parse_rfc4180_csv(&String::from_utf8(matrix_cfg.stdout).unwrap());
    assert_eq!(
        rows[0],
        vec![
            "path",
            "arch",
            "oldest_glibc_target",
            "centos-7",
            "rhel-8",
            "rhel-9",
            "alpine"
        ]
    );
    assert_eq!(rows[1][1], "x86-64");
    assert_eq!(rows[1][2], "rhel-8");
    assert_eq!(rows[1][3], "FAIL:BC001");
    assert_eq!(rows[1][4], "PASS");
    assert_eq!(rows[1][5], "PASS");
    assert_eq!(rows[1][6], "FAIL:BC008");

    // 6. Unknown target fails with exit 2
    let out_bad_target = Command::new(BINCOMPAT)
        .args(["init", "--target=not-a-distro", "--stdout"])
        .output()
        .unwrap();
    assert_eq!(out_bad_target.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_matrix_csv_renders_all_targets_batch_rfc4180_quoting_and_rejects_csv_on_other_commands() {
    let dir = temp_test_dir("matrix_csv");
    let sub = dir.join("dist,v1");
    fs::create_dir_all(&sub).unwrap();

    // NTFS-safe filename containing a comma to exercise live CLI RFC 4180 CSV quoting!
    let app_a = sub.join("app,228.elf");
    fs::write(&app_a, build_glibc_elf("GLIBC_2.28", true)).unwrap();

    let app_b = sub.join("app_unhardened.elf");
    fs::write(&app_b, build_glibc_elf("GLIBC_2.34", false)).unwrap();

    // 1. Default 15 targets CSV on single binary -> 18 columns
    let out_all = Command::new(BINCOMPAT)
        .args(["matrix", "--format=csv"])
        .arg(&app_a)
        .output()
        .unwrap();
    assert_eq!(out_all.status.code(), Some(0));
    let raw_all = String::from_utf8(out_all.stdout).unwrap();
    // Path contains comma so the raw CSV line must quote field 0
    assert!(raw_all.contains("\""));
    let parsed_all = parse_rfc4180_csv(&raw_all);
    assert_eq!(parsed_all.len(), 2);
    assert_eq!(parsed_all[0].len(), 3 + 15);
    assert_eq!(parsed_all[0][0], "path");
    assert_eq!(parsed_all[0][1], "arch");
    assert_eq!(parsed_all[0][2], "oldest_glibc_target");
    assert_eq!(parsed_all[0][3], "centos-7");
    assert_eq!(parsed_all[0][17], "alpine");
    assert_eq!(parsed_all[1][0], app_a.display().to_string());
    assert_eq!(parsed_all[1][1], "x86-64");
    assert_eq!(parsed_all[1][2], "rhel-8");
    assert_eq!(parsed_all[1][3], "FAIL:BC001");
    assert_eq!(parsed_all[1][5], "PASS"); // rhel-8
    assert_eq!(parsed_all[1][17], "FAIL:BC008"); // alpine

    // 2. Recursive multi-binary CSV with --require-hardening and --targets subset
    let csv_file = dir.join("matrix.csv");
    let out_batch = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "-r",
            "--require-hardening",
            "--targets=centos-7,rhel-8,rhel-9,alpine",
            "--format=csv",
            "-o",
            csv_file.to_str().unwrap(),
        ])
        .arg(&sub)
        .output()
        .unwrap();
    assert_eq!(out_batch.status.code(), Some(0));
    let parsed_batch = parse_rfc4180_csv(&fs::read_to_string(&csv_file).unwrap());
    assert_eq!(parsed_batch.len(), 3);
    assert_eq!(parsed_batch[1][0], app_a.display().to_string());
    assert_eq!(parsed_batch[1][2], "rhel-8");
    assert_eq!(parsed_batch[2][0], app_b.display().to_string());
    assert_eq!(parsed_batch[2][2], ""); // fails hardening on all targets -> empty oldest_glibc_target
    assert!(parsed_batch[2][3].starts_with("FAIL:BC001;"));
    assert!(parsed_batch[2][3].contains("BC004"));
    assert!(parsed_batch[2][3].contains("BC005"));
    assert!(parsed_batch[2][3].contains("BC006"));
    assert!(parsed_batch[2][3].contains("BC007"));
    assert!(parsed_batch[2][5].starts_with("FAIL:BC004;BC005;BC006;BC007"));

    // 3. In-memory RFC 4180 round-trip with commas, quotes, CR, and LF in path (NTFS-safe!)
    let analysis = analyze_bytes(&fs::read(&app_a).unwrap()).unwrap();
    let weird_path = "release, \"v1\"\nnext\r/app";
    let report = evaluate_matrix(
        &[(weird_path.to_string(), analysis)],
        &Policy::default(),
        &parse_matrix_targets(&["centos-7,rhel-8,alpine".to_string()]).unwrap(),
        MatrixMetadata::default(),
    );
    let mem_csv =
        render_matrix(OutputFormat::Csv, &report, MatrixRenderOptions::default()).unwrap();
    let parsed_mem = parse_rfc4180_csv(&mem_csv);
    assert_eq!(parsed_mem.len(), 2);
    assert_eq!(parsed_mem[1][0], weird_path);
    assert_eq!(parsed_mem[1][2], "rhel-8");
    assert_eq!(parsed_mem[1][3], "FAIL:BC001");
    assert_eq!(parsed_mem[1][4], "PASS");
    assert_eq!(parsed_mem[1][5], "FAIL:BC008");
    assert_eq!(all_matrix_targets().len(), 15);

    // 4. --format csv must be rejected cleanly on non-matrix commands
    for args in [
        vec!["scan", "--format=csv", app_a.to_str().unwrap()],
        vec![
            "check",
            "--target=rhel-8",
            "--format=csv",
            app_a.to_str().unwrap(),
        ],
        vec![
            "diff",
            "--format=csv",
            app_a.to_str().unwrap(),
            app_b.to_str().unwrap(),
        ],
        vec!["exports", "--format=csv", app_a.to_str().unwrap()],
        vec!["tree", "--format=csv", app_a.to_str().unwrap()],
        vec!["targets", "--format=csv"],
        vec!["explain", "--format=csv", "BC001"],
    ] {
        let out = Command::new(BINCOMPAT).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {:?}", args);
    }

    let _ = fs::remove_dir_all(&dir);
}

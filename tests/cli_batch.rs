use std::fs;
use std::path::PathBuf;
use std::process::Command;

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

struct FixtureOpts<'a> {
    e_type: u16,
    glibc_tag: &'a str,
    glibc_sym: &'a str,
    dt_relr: bool,
    textrel: bool,
}

fn build_elf(opts: FixtureOpts<'_>) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = dynstr.push(opts.glibc_tag);
    let s_sym = dynstr.push(opts.glibc_sym);
    let s_canary = dynstr.push("__stack_chk_fail");
    let s_relr_tag = opts.dt_relr.then(|| dynstr.push("GLIBC_ABI_DT_RELR"));

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc));
    if opts.textrel {
        put_i64(&mut dynamic, 22); // DT_TEXTREL
        put_u64(&mut dynamic, 0);
    }
    let mut flags_1 = 0x1u64; // DF_1_NOW
    if opts.e_type == 3 {
        flags_1 |= 0x0800_0000; // DF_1_PIE
    }
    put_i64(&mut dynamic, 0x6fff_fffb); // DT_FLAGS_1
    put_u64(&mut dynamic, flags_1);
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let push_sym = |buf: &mut Vec<u8>, name: u32| {
        put_u32(buf, name);
        buf.push((1 << 4) | 2);
        buf.push(0);
        put_u16(buf, 0);
        put_u64(buf, 0);
        put_u64(buf, 0);
    };

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);
    push_sym(&mut dynsym, s_sym);
    put_u16(&mut versym, 2);
    push_sym(&mut dynsym, s_canary);
    put_u16(&mut versym, 2);

    let mut verneed = Vec::new();
    let vn_cnt = if s_relr_tag.is_some() { 2u16 } else { 1u16 };
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, vn_cnt);
    put_u32(&mut verneed, s_libc);
    put_u32(&mut verneed, 16);
    put_u32(&mut verneed, 0);
    put_u32(&mut verneed, 0);
    put_u16(&mut verneed, 0);
    put_u16(&mut verneed, 2);
    put_u32(&mut verneed, s_tag);
    put_u32(&mut verneed, if s_relr_tag.is_some() { 16 } else { 0 });
    if let Some(relr_off) = s_relr_tag {
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, 3);
        put_u32(&mut verneed, relr_off);
        put_u32(&mut verneed, 0);
    }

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
    put_u16(&mut ehdr, opts.e_type);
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

/// Minimal strict RFC-8259 JSON syntax validator (zero external dependencies).
fn assert_valid_json(input: &str) {
    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }
    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
            {
                self.pos += 1;
            }
        }
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }
        fn parse_value(&mut self) -> Result<(), String> {
            self.skip_ws();
            match self.peek() {
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'"') => self.parse_string(),
                Some(b't') => self.expect_lit(b"true"),
                Some(b'f') => self.expect_lit(b"false"),
                Some(b'n') => self.expect_lit(b"null"),
                Some(b'-' | b'0'..=b'9') => self.parse_number(),
                other => Err(format!("unexpected byte {other:?} at offset {}", self.pos)),
            }
        }
        fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
            if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(format!("expected literal at offset {}", self.pos))
            }
        }
        fn parse_string(&mut self) -> Result<(), String> {
            if self.peek() != Some(b'"') {
                return Err(format!("expected '\"' at {}", self.pos));
            }
            self.pos += 1;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                self.pos += 1;
                match b {
                    b'"' => return Ok(()),
                    b'\\' => {
                        let esc = *self
                            .bytes
                            .get(self.pos)
                            .ok_or_else(|| "unterminated escape".to_string())?;
                        self.pos += 1;
                        match esc {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                            b'u' => {
                                if self.pos + 4 > self.bytes.len() {
                                    return Err("short \\u escape".to_string());
                                }
                                for &h in &self.bytes[self.pos..self.pos + 4] {
                                    if !h.is_ascii_hexdigit() {
                                        return Err("invalid hex in \\u escape".to_string());
                                    }
                                }
                                self.pos += 4;
                            }
                            _ => return Err(format!("invalid escape '\\{}'", esc as char)),
                        }
                    }
                    0x00..=0x1f => return Err(format!("unescaped control byte 0x{b:02x}")),
                    _ => {}
                }
            }
            Err("unterminated string".to_string())
        }
        fn parse_number(&mut self) -> Result<(), String> {
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            let start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == start {
                return Err(format!("invalid number at {}", self.pos));
            }
            Ok(())
        }
        fn parse_array(&mut self) -> Result<(), String> {
            self.pos += 1;
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    other => {
                        return Err(format!(
                            "expected ',' or ']' at {}, got {other:?}",
                            self.pos
                        ))
                    }
                }
            }
        }
        fn parse_object(&mut self) -> Result<(), String> {
            self.pos += 1;
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.skip_ws();
                self.parse_string()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(format!("expected ':' at {}", self.pos));
                }
                self.pos += 1;
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    other => {
                        return Err(format!(
                            "expected ',' or '}}' at {}, got {other:?}",
                            self.pos
                        ))
                    }
                }
            }
        }
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser
        .parse_value()
        .unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{input}"));
    parser.skip_ws();
    assert_eq!(
        parser.pos,
        parser.bytes.len(),
        "trailing garbage in JSON:\n{input}"
    );
}

fn setup_mixed_tree(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("bincompat_batch_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();

    let good_elf = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        textrel: false,
    });
    let bad_glibc_elf = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.38",
        glibc_sym: "__isoc23_strtol",
        dt_relr: true,
        textrel: false,
    });
    let bad_hardening_elf = build_elf(FixtureOpts {
        e_type: 2, // ET_EXEC -> no-pie
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        textrel: true,
    });

    // Top-level: 2 ELF64 (1 pass, 1 fail) + 3 non-ELF/ELF32 files
    fs::write(root.join("a_good.elf"), &good_elf).unwrap();
    fs::write(root.join("b_bad.elf"), &bad_glibc_elf).unwrap();
    fs::write(root.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    fs::write(root.join("tiny.dat"), b"hi").unwrap();
    fs::write(
        root.join("legacy32.elf"),
        [0x7f, b'E', b'L', b'F', 1, 1, 1, 0],
    )
    .unwrap();

    // Nested subdir: 2 ELF64 (1 pass, 1 fail) + 1 non-ELF file
    fs::write(sub.join("c_good.elf"), &good_elf).unwrap();
    fs::write(sub.join("d_bad.elf"), &bad_hardening_elf).unwrap();
    fs::write(sub.join("README.md"), b"# nested docs\n").unwrap();

    // Unix symlink cycle + file symlink + dangling symlink must never hang or error
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&root, sub.join("loop_root")).unwrap();
        symlink(root.join("a_good.elf"), root.join("link_good.elf")).unwrap();
        symlink(root.join("nonexistent.elf"), root.join("broken_link.elf")).unwrap();
    }

    root
}

#[test]
fn recursive_and_flat_batch_scan_and_check_across_all_five_formats() {
    let root = setup_mixed_tree("all_formats");
    let bin = env!("CARGO_BIN_EXE_bincompat");

    // 1. Flat directory scan (without -r) inspects only top-level ELF64s (2 scanned, 3 skipped)
    let flat_scan = Command::new(bin)
        .args(["scan", "--format=json"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(flat_scan.status.code(), Some(0));
    let flat_json = String::from_utf8(flat_scan.stdout).unwrap();
    assert_valid_json(&flat_json);
    assert!(flat_json.contains("\"scanned\": 2, \"skipped_non_elf\": 3"));
    assert!(flat_json.contains("a_good.elf"));
    assert!(flat_json.contains("b_bad.elf"));
    assert!(!flat_json.contains("c_good.elf"));

    // 2. Recursive scan across all 5 formats (4 scanned, 4 skipped)
    let scan_text = Command::new(bin)
        .args(["scan", "-r"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(scan_text.status.code(), Some(0));
    let scan_text_str = String::from_utf8(scan_text.stdout).unwrap();
    assert!(scan_text_str.contains("Summary: scanned=4, skipped=4"));
    assert!(scan_text_str.contains("a_good.elf"));
    assert!(scan_text_str.contains("d_bad.elf"));

    let scan_json = Command::new(bin)
        .args(["scan", "--recursive", "--format=json"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(scan_json.status.code(), Some(0));
    let scan_json_str = String::from_utf8(scan_json.stdout).unwrap();
    assert_valid_json(&scan_json_str);
    assert!(scan_json_str.contains("\"command\": \"scan\""));
    assert!(scan_json_str.contains("\"scanned\": 4, \"skipped_non_elf\": 4"));

    let scan_md = Command::new(bin)
        .args(["scan", "-r", "--format=markdown"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(scan_md.status.code(), Some(0));
    let scan_md_str = String::from_utf8(scan_md.stdout).unwrap();
    assert!(scan_md_str.contains("## bincompat scan (4 binary/binaries)"));
    assert!(scan_md_str.contains("Summary: 4 scanned, 4 skipped non-ELF."));

    let scan_sarif = Command::new(bin)
        .args(["scan", "-r", "--format=sarif"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(scan_sarif.status.code(), Some(0));
    let scan_sarif_str = String::from_utf8(scan_sarif.stdout).unwrap();
    assert_valid_json(&scan_sarif_str);
    assert!(scan_sarif_str.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(scan_sarif_str.contains("\"scanned\": 4, \"skippedNonElf\": 4"));
    assert!(scan_sarif_str.contains("a_good.elf"));
    assert!(scan_sarif_str.contains("d_bad.elf"));

    let scan_gh = Command::new(bin)
        .args(["scan", "-r", "--format=github"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(scan_gh.status.code(), Some(0));
    let scan_gh_str = String::from_utf8(scan_gh.stdout).unwrap();
    assert_eq!(scan_gh_str.matches("title=bincompat scan::").count(), 4);

    // 3. Recursive check (mixed pass + fail -> exit 1) across all 5 formats
    let check_args = [
        "check",
        "-r",
        "--target=rhel-8",
        "--require-pie",
        "--forbid-textrel",
    ];

    let check_text = Command::new(bin)
        .args(check_args)
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(check_text.status.code(), Some(1));
    let check_text_str = String::from_utf8(check_text.stdout).unwrap();
    assert!(check_text_str
        .contains("Policy Status: FAIL (scanned: 4, passed: 2, failed: 2, skipped: 4)"));
    assert!(check_text_str.contains("b_bad.elf"));
    assert!(check_text_str.contains("d_bad.elf"));
    assert!(check_text_str.contains("[VERSION]"));
    assert!(check_text_str.contains("[HARDENING] text relocations forbidden"));

    let check_json = Command::new(bin)
        .args(check_args)
        .arg("--format=json")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(check_json.status.code(), Some(1));
    let check_json_str = String::from_utf8(check_json.stdout).unwrap();
    assert_valid_json(&check_json_str);
    assert!(check_json_str.contains("\"passed\": false"));
    assert!(check_json_str.contains(
        "\"summary\": {\"scanned\": 4, \"passed\": 2, \"failed\": 2, \"skipped_non_elf\": 4, \"excluded\": 0, \"suppressed_symbols\": 0}"
    ));
    assert!(check_json_str.contains("\"rule_id\": \"BC001\""));
    assert!(check_json_str.contains("\"rule_id\": \"BC002\""));
    assert!(check_json_str.contains("\"rule_id\": \"BC004\""));
    assert!(check_json_str.contains("\"rule_id\": \"BC012\""));

    let check_md = Command::new(bin)
        .args(check_args)
        .arg("--format=markdown")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(check_md.status.code(), Some(1));
    let check_md_str = String::from_utf8(check_md.stdout).unwrap();
    assert!(check_md_str.contains("## bincompat check: FAIL (2/4 passed)"));
    assert!(check_md_str.contains("### Violations"));
    assert!(check_md_str.contains("| `BC001` |"));
    assert!(check_md_str.contains("| `BC012` |"));
    assert!(check_md_str.contains("Summary: 4 scanned, 2 passed, 2 failed, 4 skipped non-ELF."));

    let check_sarif = Command::new(bin)
        .args(check_args)
        .arg("--format=sarif")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(check_sarif.status.code(), Some(1));
    let check_sarif_str = String::from_utf8(check_sarif.stdout).unwrap();
    assert_valid_json(&check_sarif_str);
    assert!(check_sarif_str.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(check_sarif_str
        .contains("\"command\": \"check\", \"scanned\": 4, \"passed\": 2, \"failed\": 2, \"skippedNonElf\": 4"));
    assert!(check_sarif_str.contains("\"ruleId\": \"BC001\", \"ruleIndex\": 0"));
    assert!(check_sarif_str.contains("\"ruleId\": \"BC002\", \"ruleIndex\": 1"));
    assert!(check_sarif_str.contains("\"ruleId\": \"BC004\", \"ruleIndex\": 3"));
    assert!(check_sarif_str.contains("\"ruleId\": \"BC012\", \"ruleIndex\": 11"));

    let check_gh = Command::new(bin)
        .args(check_args)
        .arg("--format=github")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(check_gh.status.code(), Some(1));
    let check_gh_str = String::from_utf8(check_gh.stdout).unwrap();
    assert!(check_gh_str.contains("::error file="));
    assert!(check_gh_str.contains("b_bad.elf,title=bincompat BC001::"));
    assert!(check_gh_str.contains("d_bad.elf,title=bincompat BC012::"));
    assert!(!check_gh_str.contains("a_good.elf"));
    assert!(!check_gh_str.contains("c_good.elf"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn batch_fail_fast_quiet_exit_codes_and_single_file_backwards_compat() {
    let root = setup_mixed_tree("fail_fast_and_codes");
    let bin = env!("CARGO_BIN_EXE_bincompat");

    // 1. --fail-fast stops after first failing binary (a_good passes, b_bad fails -> stops before sub/*)
    let ff = Command::new(bin)
        .args([
            "check",
            "-r",
            "--target=rhel-8",
            "--fail-fast",
            "--format=json",
        ])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(ff.status.code(), Some(1));
    let ff_json = String::from_utf8(ff.stdout).unwrap();
    assert_valid_json(&ff_json);
    assert!(ff_json.contains("\"scanned\": 2, \"passed\": 1, \"failed\": 1"));
    assert!(ff_json.contains("a_good.elf"));
    assert!(ff_json.contains("b_bad.elf"));
    assert!(!ff_json.contains("c_good.elf"));
    assert!(!ff_json.contains("d_bad.elf"));

    // 2. All-passing multi-binary check exits 0; -q suppresses stdout; --out still writes file
    let good_a = root.join("a_good.elf");
    let good_c = root.join("sub").join("c_good.elf");

    let multi_pass_gh = Command::new(bin)
        .args(["check", "--target=rhel-8", "--format=github"])
        .arg(&good_a)
        .arg(&good_c)
        .output()
        .unwrap();
    assert_eq!(multi_pass_gh.status.code(), Some(0));
    let multi_gh_str = String::from_utf8(multi_pass_gh.stdout).unwrap();
    assert!(multi_gh_str.starts_with("::notice title=bincompat check PASS::PASS: 2/2 binaries"));

    let multi_quiet = Command::new(bin)
        .args(["check", "--target=rhel-8", "-q"])
        .arg(&good_a)
        .arg(&good_c)
        .output()
        .unwrap();
    assert_eq!(multi_quiet.status.code(), Some(0));
    assert!(multi_quiet.stdout.is_empty());

    let out_sarif = root.join("batch.sarif");
    let multi_quiet_out = Command::new(bin)
        .args([
            "check",
            "--target=rhel-8",
            "--quiet",
            "--format=sarif",
            &format!("--out={}", out_sarif.display()),
        ])
        .arg(&good_a)
        .arg(&good_c)
        .output()
        .unwrap();
    assert_eq!(multi_quiet_out.status.code(), Some(0));
    assert!(multi_quiet_out.stdout.is_empty());
    let sarif_file = fs::read_to_string(&out_sarif).unwrap();
    assert_valid_json(&sarif_file);
    assert!(sarif_file.contains("\"results\": []"));
    assert!(sarif_file.contains("\"scanned\": 2, \"passed\": 2, \"failed\": 0"));

    // 3. Single explicit file without -r preserves exact single-file output format (not batch)
    let single_scan = Command::new(bin)
        .args(["scan"])
        .arg(&good_a)
        .output()
        .unwrap();
    assert_eq!(single_scan.status.code(), Some(0));
    let single_scan_str = String::from_utf8(single_scan.stdout).unwrap();
    assert!(single_scan_str.starts_with("bincompat scan: "));
    assert!(!single_scan_str.contains("(batch:"));

    let single_check = Command::new(bin)
        .args(["check", "--target=rhel-8"])
        .arg(&good_a)
        .output()
        .unwrap();
    assert_eq!(single_check.status.code(), Some(0));
    let single_check_str = String::from_utf8(single_check.stdout).unwrap();
    assert!(single_check_str.starts_with("bincompat scan: "));
    assert!(single_check_str.contains("Policy Status: PASS (rules:"));

    // 4. Explicit single non-ELF file fails strictly with exit code 2 (never silently skipped)
    let explicit_script = Command::new(bin)
        .args(["scan"])
        .arg(root.join("run.sh"))
        .output()
        .unwrap();
    assert_eq!(explicit_script.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&explicit_script.stderr).contains("invalid ELF file:"));

    let explicit_check_script = Command::new(bin)
        .args(["check", "--target=rhel-8"])
        .arg(root.join("run.sh"))
        .output()
        .unwrap();
    assert_eq!(explicit_check_script.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&explicit_check_script.stderr).contains("invalid ELF file:"));

    // 5. Directory with no ELF64 binaries returns exit code 2 (with -r hint when not recursive)
    let empty_only_dir = root.join("only_docs");
    fs::create_dir_all(empty_only_dir.join("nested")).unwrap();
    fs::write(empty_only_dir.join("notes.txt"), b"hello").unwrap();

    let no_elf_flat = Command::new(bin)
        .args(["scan"])
        .arg(&empty_only_dir)
        .output()
        .unwrap();
    assert_eq!(no_elf_flat.status.code(), Some(2));
    let stderr_flat = String::from_utf8_lossy(&no_elf_flat.stderr);
    assert!(stderr_flat.contains("no ELF64 binaries found"));
    assert!(stderr_flat.contains("-r/--recursive"));

    let no_elf_rec = Command::new(bin)
        .args(["check", "-r", "--target=rhel-8"])
        .arg(&empty_only_dir)
        .output()
        .unwrap();
    assert_eq!(no_elf_rec.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_elf_rec.stderr).contains("no ELF64 binaries found"));

    // 6. Help output documents -r/--recursive and --fail-fast
    let scan_help = Command::new(bin).args(["scan", "--help"]).output().unwrap();
    assert_eq!(scan_help.status.code(), Some(0));
    assert!(String::from_utf8(scan_help.stdout)
        .unwrap()
        .contains("--recursive"));

    let check_help = Command::new(bin)
        .args(["check", "--help"])
        .output()
        .unwrap();
    assert_eq!(check_help.status.code(), Some(0));
    let check_help_str = String::from_utf8(check_help.stdout).unwrap();
    assert!(check_help_str.contains("--recursive"));
    assert!(check_help_str.contains("--fail-fast"));
    assert!(check_help_str.contains("--exclude"));
    assert!(check_help_str.contains("--allow-symbol"));
    assert!(check_help_str.contains("--ignore-weak-symbols"));

    let _ = fs::remove_dir_all(&root);
}

fn build_weak_glibc_elf(glibc_tag: &str, sym_name: &str, is_weak: bool) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = dynstr.push(glibc_tag);
    let s_sym = dynstr.push(sym_name);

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
    let bind: u8 = if is_weak { 2 } else { 1 };
    put_u32(&mut dynsym, s_sym);
    dynsym.push((bind << 4) | 2);
    dynsym.push(0);
    put_u16(&mut dynsym, 0);
    put_u64(&mut dynsym, 0);
    put_u64(&mut dynsym, 0);
    put_u16(&mut versym, 2);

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
fn batch_walk_excludes_and_suppressions_across_all_five_formats() {
    let root = std::env::temp_dir().join(format!(
        "bincompat_batch_excludes_supp_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let tests_dir = root.join("tests");
    let build_out = root.join("pkg").join("build").join("out");
    let keep_bin = root.join("pkg").join("bin");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::create_dir_all(&build_out).unwrap();
    fs::create_dir_all(&keep_bin).unwrap();

    let good = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        textrel: false,
    });
    let bad = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.38",
        glibc_sym: "__isoc23_strtol",
        dt_relr: false,
        textrel: false,
    });
    let weak_236 = build_weak_glibc_elf("GLIBC_2.36", "arc4random", true);

    fs::write(root.join("app.elf"), &good).unwrap();
    fs::write(root.join("app.debug"), &bad).unwrap();
    fs::write(tests_dir.join("unit.elf"), &bad).unwrap();
    fs::write(build_out.join("temp.elf"), &bad).unwrap();
    fs::write(keep_bin.join("weak_only.elf"), &weak_236).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // 1. Recursive scan with --exclude globs (*.debug, tests/*, **/build/**)
    for (fmt, expected_snippets) in [
        (
            "text",
            &[
                "excluded: 3",
                "Summary: scanned=2, skipped=0, excluded=3",
                "app.elf",
                "weak_only.elf",
            ][..],
        ),
        (
            "json",
            &[
                "\"scanned\": 2, \"skipped_non_elf\": 0, \"excluded\": 3",
                "app.elf",
                "weak_only.elf",
            ][..],
        ),
        (
            "markdown",
            &[
                "Summary: 2 scanned, 0 skipped non-ELF, 3 excluded.",
                "app.elf",
                "weak_only.elf",
            ][..],
        ),
        (
            "sarif",
            &[
                "\"scanned\": 2, \"skippedNonElf\": 0, \"excluded\": 3",
                "app.elf",
                "weak_only.elf",
            ][..],
        ),
        ("github", &["app.elf", "weak_only.elf"][..]),
    ] {
        let out = Command::new(bin)
            .args([
                "scan",
                "-r",
                "--exclude=*.debug",
                "--exclude",
                "tests/*",
                "--exclude=**/build/**",
                &format!("--format={fmt}"),
            ])
            .arg(&root)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "scan {fmt} failed");
        let text = String::from_utf8(out.stdout).unwrap();
        if matches!(fmt, "json" | "sarif") {
            assert_valid_json(&text);
        }
        for needle in expected_snippets {
            assert!(
                text.contains(needle),
                "scan {fmt} missing {needle:?}:\n{text}"
            );
        }
        assert!(!text.contains("app.debug"));
        assert!(!text.contains("unit.elf"));
        assert!(!text.contains("temp.elf"));
    }

    // 2. Recursive check with --exclude + --ignore-weak-symbols passes across all 5 formats
    for (fmt, expected_snippets) in [
        (
            "text",
            &[
                "Suppressed Symbols (1):",
                "arc4random@GLIBC_2.36",
                "Policy Status: PASS (scanned: 2, passed: 2, failed: 0, skipped: 0, excluded: 3, suppressed: 1)",
            ][..],
        ),
        (
            "json",
            &[
                "\"passed\": true",
                "\"summary\": {\"scanned\": 2, \"passed\": 2, \"failed\": 0, \"skipped_non_elf\": 0, \"excluded\": 3, \"suppressed_symbols\": 1}",
                "\"suppressed_symbols\": [\"arc4random@GLIBC_2.36\"]",
            ][..],
        ),
        (
            "markdown",
            &[
                "## bincompat check: PASS (2/2 passed)",
                "### Suppressed Symbols",
                "`arc4random@GLIBC_2.36`",
                "Summary: 2 scanned, 2 passed, 0 failed, 0 skipped non-ELF, 3 excluded, 1 suppressed symbol(s).",
            ][..],
        ),
        (
            "sarif",
            &[
                "\"results\": []",
                "\"scanned\": 2, \"passed\": 2, \"failed\": 0, \"skippedNonElf\": 0, \"excluded\": 3, \"suppressedSymbols\": 1",
            ][..],
        ),
        (
            "github",
            &[
                "::notice title=bincompat check PASS::PASS: 2/2 binaries passed policy checks (skipped 0 non-ELF, excluded 3, suppressed 1 symbol(s))",
            ][..],
        ),
    ] {
        let out = Command::new(bin)
            .args([
                "check",
                "-r",
                "--target=rhel-8",
                "--ignore-weak-symbols",
                "--exclude=*.debug",
                "--exclude",
                "tests/*",
                "--exclude=**/build/**",
                &format!("--format={fmt}"),
            ])
            .arg(&root)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "check {fmt} failed");
        let text = String::from_utf8(out.stdout).unwrap();
        if matches!(fmt, "json" | "sarif") {
            assert_valid_json(&text);
        }
        for needle in expected_snippets {
            assert!(
                text.contains(needle),
                "check {fmt} missing {needle:?}:\n{text}"
            );
        }
    }

    // 3. Excluding everything yields exit code 2 mentioning excluded count
    let all_excluded = Command::new(bin)
        .args(["scan", "-r", "--exclude=*"])
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(all_excluded.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&all_excluded.stderr).contains("excluded "));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn directory_diff_recursive_excludes_ignore_flags_and_all_five_formats() {
    let root = std::env::temp_dir().join(format!("bincompat_dir_diff_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let dir_a = root.join("v1");
    let dir_b = root.join("v2");
    fs::create_dir_all(dir_a.join("sub")).unwrap();
    fs::create_dir_all(dir_b.join("sub").join("build")).unwrap();

    let good_228 = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        textrel: false,
    });
    let bumped_238_unhardened = build_elf(FixtureOpts {
        e_type: 2, // no-pie regression
        glibc_tag: "GLIBC_2.38",
        glibc_sym: "__isoc23_strtol",
        dt_relr: false,
        textrel: true, // textrel regression
    });
    let hardening_only_regressed = build_elf(FixtureOpts {
        e_type: 2, // no-pie only, same GLIBC_2.28
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        textrel: true,
    });

    // Baseline tree (v1):
    // - unchanged.elf (good_228)
    // - only_in_a.elf (removed in v2)
    // - ignored.debug (excluded)
    // - README.txt (non-ELF skipped)
    // - sub/improved.elf (bumped_238_unhardened -> improved in v2)
    // - sub/regressed.elf (good_228 -> bumped_238_unhardened in v2)
    fs::write(dir_a.join("unchanged.elf"), &good_228).unwrap();
    fs::write(dir_a.join("only_in_a.elf"), &good_228).unwrap();
    fs::write(dir_a.join("ignored.debug"), &good_228).unwrap();
    fs::write(dir_a.join("README.txt"), b"v1 notes\n").unwrap();
    fs::write(
        dir_a.join("sub").join("improved.elf"),
        &bumped_238_unhardened,
    )
    .unwrap();
    fs::write(dir_a.join("sub").join("regressed.elf"), &good_228).unwrap();

    // Candidate tree (v2):
    // - unchanged.elf (good_228)
    // - ignored.debug (excluded)
    // - README.txt (non-ELF skipped)
    // - sub/improved.elf (good_228)
    // - sub/regressed.elf (bumped_238_unhardened)
    // - sub/only_in_b.elf (added in v2)
    // - sub/build/noise.elf (pruned via **/build/**)
    fs::write(dir_b.join("unchanged.elf"), &good_228).unwrap();
    fs::write(dir_b.join("ignored.debug"), &bumped_238_unhardened).unwrap();
    fs::write(dir_b.join("README.txt"), b"v2 notes\n").unwrap();
    fs::write(dir_b.join("sub").join("improved.elf"), &good_228).unwrap();
    fs::write(
        dir_b.join("sub").join("regressed.elf"),
        &bumped_238_unhardened,
    )
    .unwrap();
    fs::write(dir_b.join("sub").join("only_in_b.elf"), &good_228).unwrap();
    fs::write(
        dir_b.join("sub").join("build").join("noise.elf"),
        &bumped_238_unhardened,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // 1. Recursive directory diff with --exclude across all 5 formats (exits 1)
    for (fmt, expected_snippets) in [
        (
            "text",
            &[
                "bincompat diff (batch):",
                "unchanged.elf",
                "sub/improved.elf",
                "sub/regressed.elf",
                "Regressions:",
                "Improvements:",
                "Added Binaries (1):",
                "+ sub/only_in_b.elf",
                "Removed Binaries (1):",
                "- only_in_a.elf",
                "Diff Status: FAIL (matched: 3, passed: 2, failed: 1, regressions: 3, added: 1, removed: 1, skipped: 1/1, excluded: 1/2)",
            ][..],
        ),
        (
            "json",
            &[
                "\"command\": \"diff\"",
                "\"passed\": false",
                "\"summary\": {\"matched\": 3, \"passed\": 2, \"failed\": 1, \"regressions\": 3, \"added\": 1, \"removed\": 1, \"baseline_skipped_non_elf\": 1, \"candidate_skipped_non_elf\": 1, \"baseline_excluded\": 1, \"candidate_excluded\": 2}",
                "\"added\": [\"sub/only_in_b.elf\"]",
                "\"removed\": [\"only_in_a.elf\"]",
                "\"path\": \"sub/regressed.elf\"",
                "\"rule_id\": \"BC102\"",
                "\"rule_id\": \"BC105\"",
            ][..],
        ),
        (
            "markdown",
            &[
                "Status: **FAIL** (2/3 matched passed, 3 regression(s))",
                "### Regressions",
                "| `sub/regressed.elf` | `BC102` |",
                "| `sub/regressed.elf` | `BC105` |",
                "### Improvements",
                "### Added Binaries (1)",
                "- `sub/only_in_b.elf`",
                "### Removed Binaries (1)",
                "- `only_in_a.elf`",
                "Summary: 3 matched, 2 passed, 1 failed, 1 added, 1 removed, 1/1 skipped non-ELF, 1/2 excluded.",
            ][..],
        ),
        (
            "sarif",
            &[
                "\"invocations\": [{\"executionSuccessful\": true}]",
                "\"ruleId\": \"BC102\", \"ruleIndex\": 1",
                "\"ruleId\": \"BC105\", \"ruleIndex\": 4",
                "\"matched\": 3, \"passed\": 2, \"failed\": 1",
                "\"added\": [\"sub/only_in_b.elf\"]",
                "\"removed\": [\"only_in_a.elf\"]",
                "\"baselineExcluded\": 1, \"candidateExcluded\": 2",
            ][..],
        ),
        (
            "github",
            &[
                "title=bincompat BC102::",
                "title=bincompat BC105::",
                "::notice title=bincompat diff inventory::added: sub/only_in_b.elf; removed: only_in_a.elf",
            ][..],
        ),
    ] {
        let out = Command::new(bin)
            .args([
                "diff",
                "-r",
                "--exclude=*.debug",
                "--exclude",
                "**/build/**",
                &format!("--format={fmt}"),
            ])
            .arg(&dir_a)
            .arg(&dir_b)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "dir diff {fmt} expected exit 1");
        let text = String::from_utf8(out.stdout).unwrap();
        if matches!(fmt, "json" | "sarif") {
            assert_valid_json(&text);
        }
        for needle in expected_snippets {
            assert!(
                text.contains(needle),
                "dir diff {fmt} missing {needle:?}:\n{text}"
            );
        }
        assert!(!text.contains("ignored.debug"));
        assert!(!text.contains("noise.elf"));
    }

    // 2. Flat (non-recursive) directory diff compares only top-level entries -> passes (exit 0)
    let flat = Command::new(bin)
        .args(["diff", "--exclude=*.debug", "--format=json"])
        .arg(&dir_a)
        .arg(&dir_b)
        .output()
        .unwrap();
    assert_eq!(flat.status.code(), Some(0));
    let flat_json = String::from_utf8(flat.stdout).unwrap();
    assert_valid_json(&flat_json);
    assert!(flat_json.contains("\"passed\": true"));
    assert!(flat_json.contains("\"matched\": 1, \"passed\": 1, \"failed\": 0"));
    assert!(flat_json.contains("\"removed\": [\"only_in_a.elf\"]"));
    assert!(!flat_json.contains("sub/regressed.elf"));

    // 3. Passing directory diff with --ignore-hardening suppresses hardening-only regressions
    //    and honors --quiet + --out across formats
    fs::write(
        dir_b.join("sub").join("regressed.elf"),
        &hardening_only_regressed,
    )
    .unwrap();
    let pass_gh = Command::new(bin)
        .args([
            "diff",
            "-r",
            "--ignore-hardening",
            "--exclude=*.debug",
            "--exclude=**/build/**",
            "--format=github",
        ])
        .arg(&dir_a)
        .arg(&dir_b)
        .output()
        .unwrap();
    assert_eq!(pass_gh.status.code(), Some(0));
    let pass_gh_str = String::from_utf8(pass_gh.stdout).unwrap();
    assert!(pass_gh_str.contains("::notice title=bincompat diff PASS::PASS"));

    let quiet_pass = Command::new(bin)
        .args([
            "diff",
            "-r",
            "--ignore-hardening",
            "--exclude=*.debug",
            "--exclude=**/build/**",
            "--quiet",
        ])
        .arg(&dir_a)
        .arg(&dir_b)
        .output()
        .unwrap();
    assert_eq!(quiet_pass.status.code(), Some(0));
    assert!(quiet_pass.stdout.is_empty());

    // 4. Error handling: dir vs file mismatch, empty dirs, and corrupt matched ELF all exit 2
    let mismatch = Command::new(bin)
        .args(["diff"])
        .arg(&dir_a)
        .arg(dir_b.join("unchanged.elf"))
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch.stderr)
        .contains("cannot diff a directory against a single file"));

    let empty_a = root.join("empty_a");
    let empty_b = root.join("empty_b");
    fs::create_dir_all(&empty_a).unwrap();
    fs::create_dir_all(&empty_b).unwrap();
    let empty_res = Command::new(bin)
        .args(["diff", "-r"])
        .arg(&empty_a)
        .arg(&empty_b)
        .output()
        .unwrap();
    assert_eq!(empty_res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty_res.stderr).contains("no ELF64 binaries found"));

    // Corrupt matched ELF64 (valid 5-byte magic so walk accepts it, truncated header so parse fails)
    fs::write(
        dir_b.join("unchanged.elf"),
        [0x7f, b'E', b'L', b'F', 2, 1, 1, 0],
    )
    .unwrap();
    let corrupt_res = Command::new(bin)
        .args(["diff", "--exclude=*.debug"])
        .arg(&dir_a)
        .arg(&dir_b)
        .output()
        .unwrap();
    assert_eq!(corrupt_res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&corrupt_res.stderr).contains("invalid ELF file:"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn parallel_batch_scan_check_diff_and_streaming_json_are_deterministic_and_exact() {
    use bincompat::{
        analyze_file, render_batch_check_with_report_options,
        render_batch_scan_with_report_options, write_batch_check_with_report_options,
        write_batch_scan_with_report_options, BatchCheckEntry, BatchReportOptions, BatchScanEntry,
        OutputFormat, Policy,
    };

    let root =
        std::env::temp_dir().join(format!("bincompat_parallel_batch_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let dir_a = root.join("release_a");
    let dir_b = root.join("release_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let good_bytes = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "openat64",
        dt_relr: false,
        textrel: false,
    });
    let bumped_bytes = build_elf(FixtureOpts {
        e_type: 3,
        glibc_tag: "GLIBC_2.36",
        glibc_sym: "modern_call",
        dt_relr: false,
        textrel: false,
    });

    // Populate 24 binaries (>= 16 parallel threshold) plus non-ELF and excluded files.
    let mut scan_entries = Vec::new();
    let mut check_entries = Vec::new();
    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    for i in 0..24usize {
        let name = format!("bin_{i:02}.elf");
        let bytes_a = if i == 19 { &bumped_bytes } else { &good_bytes };
        let bytes_b = if i == 12 || i == 19 {
            &bumped_bytes
        } else {
            &good_bytes
        };
        let path_a = dir_a.join(&name);
        let path_b = dir_b.join(&name);
        fs::write(&path_a, bytes_a).unwrap();
        fs::write(&path_b, bytes_b).unwrap();

        let analysis = analyze_file(&path_a).unwrap();
        let evaluation = policy.evaluate(&analysis);
        scan_entries.push(BatchScanEntry {
            path: path_a.display().to_string(),
            analysis: analysis.clone(),
        });
        check_entries.push(BatchCheckEntry {
            path: path_a.display().to_string(),
            analysis,
            evaluation,
        });
    }
    fs::write(dir_a.join("notes.txt"), b"not an elf\n").unwrap();
    fs::write(dir_b.join("notes.txt"), b"not an elf\n").unwrap();
    fs::write(dir_a.join("ignored.debug"), &good_bytes).unwrap();
    fs::write(dir_b.join("ignored.debug"), &good_bytes).unwrap();

    // 1. Streaming writer output must match in-memory renderer byte-for-byte across all formats.
    let report_opts = BatchReportOptions {
        skipped_non_elf: 1,
        excluded: 1,
        all_symbols: false,
    };
    for fmt in [
        OutputFormat::Text,
        OutputFormat::Json,
        OutputFormat::Markdown,
        OutputFormat::Sarif,
        OutputFormat::Github,
    ] {
        let expected_scan = render_batch_scan_with_report_options(fmt, &scan_entries, report_opts);
        let mut streamed_scan = Vec::new();
        write_batch_scan_with_report_options(&mut streamed_scan, fmt, &scan_entries, report_opts)
            .unwrap();
        assert_eq!(
            String::from_utf8(streamed_scan).unwrap(),
            expected_scan,
            "streamed batch scan diverged for {fmt:?}"
        );

        let expected_check =
            render_batch_check_with_report_options(fmt, &check_entries, &policy, report_opts);
        let mut streamed_check = Vec::new();
        write_batch_check_with_report_options(
            &mut streamed_check,
            fmt,
            &check_entries,
            &policy,
            report_opts,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(streamed_check).unwrap(),
            expected_check,
            "streamed batch check diverged for {fmt:?}"
        );
    }

    // 2. CLI parallel scan/check/diff must be 100% deterministic across repeated runs
    //    and preserve candidate symbol attribution on version bumps in directory diff.
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let scan_1 = Command::new(bin)
        .args(["scan", "--exclude=*.debug", "--format=json"])
        .arg(&dir_a)
        .output()
        .unwrap();
    let scan_2 = Command::new(bin)
        .args(["scan", "--exclude=*.debug", "--format=json"])
        .arg(&dir_a)
        .output()
        .unwrap();
    assert_eq!(scan_1.status.code(), Some(0));
    assert_eq!(scan_1.stdout, scan_2.stdout);
    assert_valid_json(std::str::from_utf8(&scan_1.stdout).unwrap());

    let diff_out = Command::new(bin)
        .args(["diff", "--exclude=*.debug", "--format=json"])
        .arg(&dir_a)
        .arg(&dir_b)
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_json = String::from_utf8(diff_out.stdout).unwrap();
    assert_valid_json(&diff_json);
    assert!(diff_json.contains("\"path\": \"bin_12.elf\""));
    assert!(diff_json.contains("\"name\": \"modern_call\""));

    // 3. Multi-error determinism in parallel batch: when both bin_05.elf and bin_18.elf
    //    fail parsing/I/O, the lowest lexicographic error must always win.
    fs::write(
        dir_a.join("bin_05.elf"),
        [0x7f, b'E', b'L', b'F', 2, 1, 1, 0],
    )
    .unwrap();
    fs::write(
        dir_a.join("bin_18.elf"),
        [
            0x7f, b'E', b'L', b'F', 2, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    )
    .unwrap();
    for _ in 0..5 {
        let err_run = Command::new(bin)
            .args(["scan", "--exclude=*.debug"])
            .arg(&dir_a)
            .output()
            .unwrap();
        assert_eq!(err_run.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&err_run.stderr);
        assert!(
            stderr.contains("smaller than 64-byte ELF64 header"),
            "expected earliest corrupt ELF (bin_05.elf) error, got: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

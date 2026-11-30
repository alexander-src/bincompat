use std::fs;
use std::process::Command;

use bincompat::{
    analyze_bytes, diff_analyses, diff_analyses_with_options, evaluate_distro_matrix,
    parse_policy_config, render_batch_scan, render_check, render_check_with_options, render_diff,
    render_scan, BatchScanEntry, DiffOptions, DiffRegression, OutputFormat, Policy, Version,
    Violation,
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

#[derive(Clone)]
struct SyntheticSpec {
    e_type: u16,
    needed: Vec<&'static str>,
    rpath: Option<&'static str>,
    runpath: Option<&'static str>,
    interpreter: Option<&'static str>,
    glibc_tag: &'static str,
    glibc_sym: &'static str,
    dt_relr: bool,
    full_relro: bool,
    nx_enabled: bool,
    canary: bool,
}

fn build_elf(spec: &SyntheticSpec) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let s_libc = dynstr.push("libc.so.6");
    let s_rpath = spec.rpath.map(|r| dynstr.push(r));
    let s_runpath = spec.runpath.map(|r| dynstr.push(r));
    let s_glibc_tag = dynstr.push(spec.glibc_tag);
    let s_glibc_sym = dynstr.push(spec.glibc_sym);
    let s_relr_tag = spec.dt_relr.then(|| dynstr.push("GLIBC_ABI_DT_RELR"));
    let s_canary = spec.canary.then(|| dynstr.push("__stack_chk_fail"));

    let mut dynamic = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(*off));
    }
    if let Some(rp) = s_rpath {
        put_i64(&mut dynamic, 15); // DT_RPATH
        put_u64(&mut dynamic, u64::from(rp));
    }
    if let Some(rp) = s_runpath {
        put_i64(&mut dynamic, 29); // DT_RUNPATH
        put_u64(&mut dynamic, u64::from(rp));
    }
    let mut flags_1 = 0u64;
    if spec.e_type == 3 {
        flags_1 |= 0x0800_0000; // DF_1_PIE
    }
    if spec.full_relro {
        flags_1 |= 0x0000_0001; // DF_1_NOW
    }
    if flags_1 != 0 {
        put_i64(&mut dynamic, 0x6fff_fffb); // DT_FLAGS_1
        put_u64(&mut dynamic, flags_1);
    }
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name);
        buf.push(info);
        buf.push(0);
        put_u16(buf, shndx);
        put_u64(buf, 0);
        put_u64(buf, 0);
    };

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    push_sym(&mut dynsym, 0, 0, 0);
    put_u16(&mut versym, 0);

    push_sym(&mut dynsym, s_glibc_sym, (1 << 4) | 2, 0);
    put_u16(&mut versym, 2);

    if let Some(c_off) = s_canary {
        push_sym(&mut dynsym, c_off, (1 << 4) | 2, 0);
        put_u16(&mut versym, 2);
    }

    let mut verneed = Vec::new();
    let vn_cnt = if s_relr_tag.is_some() { 2u16 } else { 1u16 };
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, vn_cnt);
    put_u32(&mut verneed, s_libc);
    put_u32(&mut verneed, 16);
    put_u32(&mut verneed, 0);
    // Vernaux 0: GLIBC tag (idx 2)
    put_u32(&mut verneed, 0);
    put_u16(&mut verneed, 0);
    put_u16(&mut verneed, 2);
    put_u32(&mut verneed, s_glibc_tag);
    put_u32(&mut verneed, if s_relr_tag.is_some() { 16 } else { 0 });
    if let Some(relr_off) = s_relr_tag {
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, 3);
        put_u32(&mut verneed, relr_off);
        put_u32(&mut verneed, 0);
    }

    let interp_bytes = spec.interpreter.map(|s| {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        bytes
    });
    let phdr_count = 3u16; // PT_INTERP (or PT_NULL), PT_GNU_RELRO (or PT_NULL), PT_GNU_STACK
    let mut elf = vec![0u8; 64 + usize::from(phdr_count) * 56];

    let interp_range = interp_bytes.as_ref().map(|bytes| {
        let off = elf.len() as u64;
        elf.extend_from_slice(bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        (off, bytes.len() as u64)
    });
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
    put_u16(&mut ehdr, spec.e_type);
    put_u16(&mut ehdr, 62);
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, 64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phdr_count);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 6);
    put_u16(&mut ehdr, 0);
    elf[0..64].copy_from_slice(&ehdr);

    let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, p_offset: u64, p_filesz: u64| {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, p_type);
        put_u32(&mut ph, p_flags);
        put_u64(&mut ph, p_offset);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, p_filesz);
        put_u64(&mut ph, p_filesz);
        put_u64(&mut ph, 8);
        let start = 64 + slot * 56;
        elf[start..start + 56].copy_from_slice(&ph);
    };

    if let Some((interp_off, interp_len)) = interp_range {
        write_phdr(0, 3, 4, interp_off, interp_len); // PT_INTERP
    } else {
        write_phdr(0, 0, 0, 0, 0); // PT_NULL
    }
    if spec.full_relro {
        write_phdr(1, 0x6474_e552, 4, 0, 0); // PT_GNU_RELRO
    } else {
        write_phdr(1, 0, 0, 0, 0); // PT_NULL
    }
    write_phdr(2, 0x6474_e551, if spec.nx_enabled { 6 } else { 7 }, 0, 0); // PT_GNU_STACK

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
            self.pos += 1; // '['
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    other => return Err(format!("expected ',' or ']', got {other:?}")),
                }
            }
        }
        fn parse_object(&mut self) -> Result<(), String> {
            self.pos += 1; // '{'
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
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    other => return Err(format!("expected ',' or '}}', got {other:?}")),
                }
            }
        }
    }

    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.parse_value()
        .unwrap_or_else(|e| panic!("invalid JSON: {e}\n--- input ---\n{input}"));
    p.skip_ws();
    assert_eq!(
        p.pos,
        p.bytes.len(),
        "trailing bytes after JSON document at {}",
        p.pos
    );
}

#[test]
fn distro_matrix_and_target_presets_enforce_glibc_and_dt_relr() {
    let elf = build_elf(&SyntheticSpec {
        e_type: 3,
        needed: vec!["libc.so.6"],
        rpath: None,
        runpath: None,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        glibc_tag: "GLIBC_2.34",
        glibc_sym: "pthread_create",
        dt_relr: true,
        full_relro: true,
        nx_enabled: true,
        canary: true,
    });
    let analysis = analyze_bytes(&elf).unwrap();

    let matrix = evaluate_distro_matrix(&analysis);
    let find = |id: &str| matrix.iter().find(|d| d.baseline.id == id).unwrap();

    // Fails RHEL 8 (GLIBC 2.34 > 2.28 AND DT_RELR) and Ubuntu 22.04 (DT_RELR needs glibc >= 2.36)
    assert!(!find("rhel-8").compatible);
    assert!(!find("ubuntu-22.04").compatible);
    assert!(find("ubuntu-22.04")
        .reasons
        .iter()
        .any(|r| r.contains("GLIBC_ABI_DT_RELR")));

    // Passes Debian 12 (glibc 2.36 + DT_RELR) and Ubuntu 24.04 (glibc 2.39 + DT_RELR)
    assert!(find("debian-12").compatible);
    assert!(find("ubuntu-24.04").compatible);

    // Policy::apply_distro_target mirrors the matrix
    let mut u22 = Policy::default();
    assert_eq!(u22.apply_distro_target("jammy").unwrap(), "ubuntu-22.04");
    assert!(!u22.evaluate(&analysis).passed);

    let mut d12 = Policy::default();
    assert_eq!(d12.apply_distro_target("debian-12").unwrap(), "debian-12");
    assert!(d12.evaluate(&analysis).passed);
}

#[test]
fn diff_detects_all_regressions_and_reverse_improvements() {
    let baseline_bytes = build_elf(&SyntheticSpec {
        e_type: 3, // PIE
        needed: vec!["libc.so.6"],
        rpath: None,
        runpath: None,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        full_relro: true,
        nx_enabled: true,
        canary: true,
    });
    let candidate_bytes = build_elf(&SyntheticSpec {
        e_type: 2, // no-PIE
        needed: vec!["libc.so.6", "libm.so.6"],
        rpath: None,
        runpath: Some("/opt/private/lib"),
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        glibc_tag: "GLIBC_2.38",
        glibc_sym: "__isoc23_strtol",
        dt_relr: true,
        full_relro: false,
        nx_enabled: false,
        canary: false,
    });

    let base = analyze_bytes(&baseline_bytes).unwrap();
    let cand = analyze_bytes(&candidate_bytes).unwrap();

    // Forward: regressions across every category
    let fwd = diff_analyses(&base, &cand);
    assert!(!fwd.passed);
    assert!(fwd.regressions.iter().any(|r| matches!(
        r,
        DiffRegression::AddedNeeded { library } if library == "libm.so.6"
    )));
    assert!(fwd.regressions.iter().any(|r| matches!(
        r,
        DiffRegression::VersionBumped {
            family,
            baseline_max: Some(prev),
            candidate_max,
            raw_tag,
            symbols,
            ..
        } if family == "GLIBC"
            && *prev == Version::parse("2.28").unwrap()
            && *candidate_max == Version::parse("2.38").unwrap()
            && raw_tag == "GLIBC_2.38"
            && symbols.iter().any(|s| s.name == "__isoc23_strtol")
    )));
    assert!(fwd.regressions.iter().any(|r| matches!(
        r,
        DiffRegression::AddedAbiTag { tag, .. } if tag == "GLIBC_ABI_DT_RELR"
    )));
    assert!(fwd.regressions.iter().any(|r| matches!(
        r,
        DiffRegression::AddedRpath { kind, value } if kind == "DT_RUNPATH" && value == "/opt/private/lib"
    )));
    for ctrl in ["PIE", "RELRO", "NX", "stack-canary"] {
        assert!(
            fwd.regressions.iter().any(|r| matches!(
                r,
                DiffRegression::HardeningRegressed { control, .. } if control == ctrl
            )),
            "expected hardening regression for {ctrl}"
        );
    }

    // Reverse: zero regressions, all improvements captured
    let rev = diff_analyses(&cand, &base);
    assert!(rev.passed);
    assert!(rev.regressions.is_empty());
    assert_eq!(rev.improvements.removed_needed, vec!["libm.so.6"]);
    assert_eq!(rev.improvements.lowered_versions.len(), 1);
    assert_eq!(rev.improvements.removed_abi_tags.len(), 1);
    assert_eq!(rev.improvements.removed_rpath.len(), 1);
    assert_eq!(rev.improvements.hardening_improved.len(), 4);

    // Every output format is valid and deterministic
    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    policy.forbid_rpath = true;
    policy.enable_standard_hardening();
    let eval = policy.evaluate(&cand);

    for fmt in [
        OutputFormat::Text,
        OutputFormat::Json,
        OutputFormat::Markdown,
        OutputFormat::Sarif,
    ] {
        let s = render_scan(fmt, "cand.elf", &cand);
        let c = render_check(fmt, "cand.elf", &cand, &policy, &eval);
        let d = render_diff(fmt, "base.elf", "cand.elf", &fwd);
        assert!(!s.is_empty() && !c.is_empty() && !d.is_empty());
        if matches!(fmt, OutputFormat::Json | OutputFormat::Sarif) {
            assert_valid_json(&s);
            assert_valid_json(&c);
            assert_valid_json(&d);
        }
        if fmt == OutputFormat::Sarif {
            assert!(c.contains("\"version\": \"2.1.0\""));
            assert!(c.contains("\"ruleId\": \"BC001\""));
            assert!(c.contains("\"ruleId\": \"BC002\""));
            assert!(c.contains("\"ruleId\": \"BC003\""));
            assert!(c.contains("\"ruleId\": \"BC004\""));
            assert!(d.contains("\"ruleId\": \"BC101\""));
            assert!(d.contains("\"ruleId\": \"BC102\""));
            assert!(d.contains("\"ruleId\": \"BC103\""));
            assert!(d.contains("\"ruleId\": \"BC104\""));
            assert!(d.contains("\"ruleId\": \"BC105\""));
        }
        if fmt == OutputFormat::Markdown {
            assert!(s.contains("### Distro Compatibility"));
            assert!(c.contains("### Policy Status: FAIL"));
            assert!(d.contains("### Regressions"));
        }
    }
}

#[test]
fn cli_supports_target_diff_and_all_formats() {
    let pid = std::process::id();
    let base_path = std::env::temp_dir().join(format!("bincompat_diff_base_{pid}.elf"));
    let cand_path = std::env::temp_dir().join(format!("bincompat_diff_cand_{pid}.elf"));

    fs::write(
        &base_path,
        build_elf(&SyntheticSpec {
            e_type: 3,
            needed: vec!["libc.so.6"],
            rpath: None,
            runpath: None,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            glibc_tag: "GLIBC_2.28",
            glibc_sym: "fcntl64",
            dt_relr: false,
            full_relro: true,
            nx_enabled: true,
            canary: true,
        }),
    )
    .unwrap();
    fs::write(
        &cand_path,
        build_elf(&SyntheticSpec {
            e_type: 3,
            needed: vec!["libc.so.6", "libz.so.1"],
            rpath: None,
            runpath: Some("$ORIGIN/lib"),
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            glibc_tag: "GLIBC_2.36",
            glibc_sym: "arc4random",
            dt_relr: true,
            full_relro: true,
            nx_enabled: true,
            canary: true,
        }),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // scan --format json
    let scan_json = Command::new(bin)
        .args(["scan", "--format", "json"])
        .arg(&cand_path)
        .output()
        .unwrap();
    assert_eq!(scan_json.status.code(), Some(0));
    let scan_json_str = String::from_utf8(scan_json.stdout).unwrap();
    assert_valid_json(&scan_json_str);
    assert!(scan_json_str.contains("\"distro_compatibility\""));

    // check --target rhel-8 --format sarif -> exit 1 + valid SARIF
    let check_sarif = Command::new(bin)
        .args(["check"])
        .arg(&cand_path)
        .args(["--target", "rhel-8", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(check_sarif.status.code(), Some(1));
    let check_sarif_str = String::from_utf8(check_sarif.stdout).unwrap();
    assert_valid_json(&check_sarif_str);
    assert!(check_sarif_str.contains("BC001"));
    assert!(check_sarif_str.contains("BC002"));

    // check --target ubuntu-24.04 -> exit 0
    let check_pass = Command::new(bin)
        .args(["check"])
        .arg(&base_path)
        .args(["--target", "rhel-8", "--require-hardening"])
        .output()
        .unwrap();
    assert_eq!(check_pass.status.code(), Some(0));

    // diff base -> cand (fails with exit 1 in JSON + Markdown)
    let diff_json = Command::new(bin)
        .args(["diff"])
        .arg(&base_path)
        .arg(&cand_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(diff_json.status.code(), Some(1));
    let diff_json_str = String::from_utf8(diff_json.stdout).unwrap();
    assert_valid_json(&diff_json_str);
    assert!(diff_json_str.contains("arc4random"));
    assert!(diff_json_str.contains("libz.so.1"));

    // diff cand -> base (passes with exit 0 in Markdown)
    let diff_md = Command::new(bin)
        .args(["diff"])
        .arg(&cand_path)
        .arg(&base_path)
        .args(["--format", "markdown"])
        .output()
        .unwrap();
    assert_eq!(diff_md.status.code(), Some(0));
    let diff_md_str = String::from_utf8(diff_md.stdout).unwrap();
    assert!(diff_md_str.contains("Status: **PASS**"));
    assert!(diff_md_str.contains("### Improvements"));

    // Unknown --target and unknown --format return exit 2
    let bad_target = Command::new(bin)
        .args(["check"])
        .arg(&base_path)
        .args(["--target", "solaris-9"])
        .output()
        .unwrap();
    assert_eq!(bad_target.status.code(), Some(2));

    let bad_fmt = Command::new(bin)
        .args(["scan", "--format", "xml"])
        .arg(&base_path)
        .output()
        .unwrap();
    assert_eq!(bad_fmt.status.code(), Some(2));

    let _ = fs::remove_file(&base_path);
    let _ = fs::remove_file(&cand_path);
}

#[test]
fn cli_supports_out_flag_and_targets_subcommand() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_out_targets_{pid}"));
    let _ = fs::create_dir_all(&dir);
    let base_path = dir.join("base.elf");
    let cand_path = dir.join("cand.elf");
    let scan_out = dir.join("scan.json");
    let sarif_out = dir.join("check.sarif");
    let diff_out = dir.join("diff.md");
    let targets_out = dir.join("targets.json");

    fs::write(
        &base_path,
        build_elf(&SyntheticSpec {
            e_type: 3,
            needed: vec!["libc.so.6"],
            rpath: None,
            runpath: None,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            glibc_tag: "GLIBC_2.17",
            glibc_sym: "clock_gettime",
            dt_relr: false,
            full_relro: true,
            nx_enabled: true,
            canary: true,
        }),
    )
    .unwrap();
    fs::write(
        &cand_path,
        build_elf(&SyntheticSpec {
            e_type: 3,
            needed: vec!["libc.so.6"],
            rpath: None,
            runpath: None,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            glibc_tag: "GLIBC_2.39",
            glibc_sym: "pidfd_getpid",
            dt_relr: true,
            full_relro: true,
            nx_enabled: true,
            canary: true,
        }),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // targets subcommand in text, json (--out), markdown, and rejecting sarif
    let t_text = Command::new(bin).args(["targets"]).output().unwrap();
    assert_eq!(t_text.status.code(), Some(0));
    let t_text_str = String::from_utf8(t_text.stdout).unwrap();
    assert!(t_text_str.contains("centos-7"));
    assert!(t_text_str.contains("rhel-10"));

    let t_json = Command::new(bin)
        .args(["targets", "--format", "json", "--out"])
        .arg(&targets_out)
        .output()
        .unwrap();
    assert_eq!(t_json.status.code(), Some(0));
    assert!(t_json.stdout.is_empty());
    let t_json_str = fs::read_to_string(&targets_out).unwrap();
    assert_valid_json(&t_json_str);
    assert!(t_json_str.contains("\"id\": \"centos-7\""));
    assert!(t_json_str.contains("\"id\": \"rhel-10\""));

    let t_md = Command::new(bin)
        .args(["targets", "--format", "markdown"])
        .output()
        .unwrap();
    assert_eq!(t_md.status.code(), Some(0));
    let t_md_str = String::from_utf8(t_md.stdout).unwrap();
    assert!(t_md_str.contains("| `centos-7` |"));
    assert!(t_md_str.contains("| `rhel-10` |"));

    let t_sarif = Command::new(bin)
        .args(["targets", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(t_sarif.status.code(), Some(2));

    // scan -o writes JSON cleanly with empty stdout
    let scan = Command::new(bin)
        .args(["scan"])
        .arg(&base_path)
        .args(["--format", "json", "-o"])
        .arg(&scan_out)
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0));
    assert!(scan.stdout.is_empty());
    assert_valid_json(&fs::read_to_string(&scan_out).unwrap());

    // check with centos-7 passes base and fails cand, writing SARIF to file
    let check_c7_pass = Command::new(bin)
        .args(["check"])
        .arg(&base_path)
        .args(["--target", "manylinux2014"])
        .output()
        .unwrap();
    assert_eq!(check_c7_pass.status.code(), Some(0));

    let check_c7_fail = Command::new(bin)
        .args(["check"])
        .arg(&cand_path)
        .args(["--target", "centos-7", "--format", "sarif", "-o"])
        .arg(&sarif_out)
        .output()
        .unwrap();
    assert_eq!(check_c7_fail.status.code(), Some(1));
    assert!(check_c7_fail.stdout.is_empty());
    let sarif_str = fs::read_to_string(&sarif_out).unwrap();
    assert_valid_json(&sarif_str);
    assert!(sarif_str.contains("BC001"));

    // check with rhel-10 passes cand (glibc 2.39 + DT_RELR)
    let check_r10 = Command::new(bin)
        .args(["check"])
        .arg(&cand_path)
        .args(["--target", "rhel-10"])
        .output()
        .unwrap();
    assert_eq!(check_r10.status.code(), Some(0));

    // diff --out writes Markdown cleanly and preserves exit code 1
    let diff = Command::new(bin)
        .args(["diff"])
        .arg(&base_path)
        .arg(&cand_path)
        .args(["--format", "markdown", "--out"])
        .arg(&diff_out)
        .output()
        .unwrap();
    assert_eq!(diff.status.code(), Some(1));
    assert!(diff.stdout.is_empty());
    let diff_str = fs::read_to_string(&diff_out).unwrap();
    assert!(diff_str.contains("pidfd_getpid"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn live_gcc_hardening_regression_detected_by_diff_and_sarif() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }

    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_gcc_diff_{pid}"));
    let _ = fs::create_dir_all(&dir);
    let src = dir.join("app.c");
    let hardened = dir.join("app_hardened");
    let regressed = dir.join("app_regressed");

    fs::write(
        &src,
        "#include <stdio.h>\n#include <string.h>\nint main(int argc, char **argv) {\n  char buf[32];\n  if (argc > 1) { strncpy(buf, argv[1], sizeof(buf) - 1); buf[31] = 0; puts(buf); }\n  return 0;\n}\n",
    )
    .unwrap();

    let s1 = Command::new("gcc")
        .args([
            "-O2",
            "-fPIE",
            "-pie",
            "-fstack-protector-strong",
            "-Wl,-z,relro,-z,now",
            "-Wl,-z,noexecstack",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&hardened)
        .status()
        .unwrap();
    assert!(s1.success(), "hardened gcc build should succeed");

    let s2 = Command::new("gcc")
        .args([
            "-O2",
            "-fno-PIE",
            "-no-pie",
            "-fno-stack-protector",
            "-Wl,-z,norelro",
            "-Wl,-z,execstack",
            "-Wl,-rpath,/tmp/bincompat-leak",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&regressed)
        .status()
        .unwrap();
    assert!(s2.success(), "regressed gcc build should succeed");

    let bin = env!("CARGO_BIN_EXE_bincompat");
    let out = Command::new(bin)
        .args(["diff"])
        .arg(&hardened)
        .arg(&regressed)
        .args(["--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let sarif = String::from_utf8(out.stdout).unwrap();
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"ruleId\": \"BC104\"")); // AddedRpath
    assert!(sarif.contains("\"ruleId\": \"BC105\"")); // HardeningRegressed
    assert!(sarif.contains("PIE"));
    assert!(sarif.contains("RELRO"));
    assert!(sarif.contains("NX"));
    assert!(sarif.contains("stack-canary"));

    let _ = fs::remove_dir_all(&dir);
}

fn default_spec() -> SyntheticSpec {
    SyntheticSpec {
        e_type: 3,
        needed: vec!["libc.so.6"],
        rpath: None,
        runpath: None,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        glibc_tag: "GLIBC_2.28",
        glibc_sym: "fcntl64",
        dt_relr: false,
        full_relro: true,
        nx_enabled: true,
        canary: true,
    }
}

#[test]
fn diff_detects_colon_separated_runpath_and_rpath_additions_and_removals() {
    // DT_RUNPATH: appended and removed colon-separated entries
    let mut base_runpath = default_spec();
    base_runpath.runpath = Some("$ORIGIN/lib:/usr/local/lib");
    let mut cand_runpath = default_spec();
    cand_runpath.runpath = Some("$ORIGIN/lib:/tmp/leak:/opt/vendor/lib");

    let base = analyze_bytes(&build_elf(&base_runpath)).unwrap();
    let cand = analyze_bytes(&build_elf(&cand_runpath)).unwrap();
    let diff = diff_analyses(&base, &cand);

    assert!(!diff.passed);
    assert_eq!(
        diff.regressions,
        vec![
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "/opt/vendor/lib".to_string(),
            },
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "/tmp/leak".to_string(),
            },
        ]
    );
    assert_eq!(
        diff.improvements.removed_rpath,
        vec![("DT_RUNPATH".to_string(), "/usr/local/lib".to_string())]
    );

    let json = render_diff(OutputFormat::Json, "base.elf", "cand.elf", &diff);
    assert_valid_json(&json);
    assert!(json.contains("/opt/vendor/lib"));
    assert!(json.contains("/tmp/leak"));
    assert!(json.contains("/usr/local/lib"));

    let sarif = render_diff(OutputFormat::Sarif, "base.elf", "cand.elf", &diff);
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"ruleId\": \"BC104\""));

    // DT_RPATH: appended and removed colon-separated entries
    let mut base_rpath = default_spec();
    base_rpath.rpath = Some("/opt/legacy:/usr/local/lib");
    let mut cand_rpath = default_spec();
    cand_rpath.rpath = Some("/usr/local/lib:/tmp/rpath-leak:/opt/extra");

    let base = analyze_bytes(&build_elf(&base_rpath)).unwrap();
    let cand = analyze_bytes(&build_elf(&cand_rpath)).unwrap();
    let diff = diff_analyses(&base, &cand);

    assert!(!diff.passed);
    assert_eq!(
        diff.regressions,
        vec![
            DiffRegression::AddedRpath {
                kind: "DT_RPATH".to_string(),
                value: "/opt/extra".to_string(),
            },
            DiffRegression::AddedRpath {
                kind: "DT_RPATH".to_string(),
                value: "/tmp/rpath-leak".to_string(),
            },
        ]
    );
    assert_eq!(
        diff.improvements.removed_rpath,
        vec![("DT_RPATH".to_string(), "/opt/legacy".to_string())]
    );

    // Pure removal of entries from both DT_RPATH and DT_RUNPATH passes with improvements
    let mut both_base = default_spec();
    both_base.rpath = Some("/opt/a:/opt/b");
    both_base.runpath = Some("$ORIGIN/lib:/tmp/stale");
    let mut both_cand = default_spec();
    both_cand.rpath = Some("/opt/a");
    both_cand.runpath = Some("$ORIGIN/lib");

    let base = analyze_bytes(&build_elf(&both_base)).unwrap();
    let cand = analyze_bytes(&build_elf(&both_cand)).unwrap();
    let diff = diff_analyses(&base, &cand);

    assert!(diff.passed);
    assert!(diff.regressions.is_empty());
    assert_eq!(
        diff.improvements.removed_rpath,
        vec![
            ("DT_RPATH".to_string(), "/opt/b".to_string()),
            ("DT_RUNPATH".to_string(), "/tmp/stale".to_string()),
        ]
    );
}

#[test]
fn diff_ignores_reordered_identical_rpath_and_runpath_entries() {
    let mut base_spec = default_spec();
    base_spec.rpath = Some("/opt/a:/opt/b:/opt/c");
    base_spec.runpath = Some("$ORIGIN/lib:/usr/local/lib:/opt/shared");

    let mut cand_spec = default_spec();
    cand_spec.rpath = Some("/opt/c:/opt/a:/opt/b");
    cand_spec.runpath = Some("/opt/shared:$ORIGIN/lib:/usr/local/lib:$ORIGIN/lib");

    let base = analyze_bytes(&build_elf(&base_spec)).unwrap();
    let cand = analyze_bytes(&build_elf(&cand_spec)).unwrap();

    let fwd = diff_analyses(&base, &cand);
    assert!(fwd.passed);
    assert!(fwd.regressions.is_empty());
    assert!(fwd.improvements.is_empty());

    let rev = diff_analyses(&cand, &base);
    assert!(rev.passed);
    assert!(rev.regressions.is_empty());
    assert!(rev.improvements.is_empty());
}

#[test]
fn diff_detects_interpreter_changes_across_all_formats() {
    let base_glibc = analyze_bytes(&build_elf(&default_spec())).unwrap();

    let mut musl_spec = default_spec();
    musl_spec.interpreter = Some("/lib/ld-musl-x86_64.so.1");
    let cand_musl = analyze_bytes(&build_elf(&musl_spec)).unwrap();

    let mut no_interp_spec = default_spec();
    no_interp_spec.interpreter = None;
    let cand_none = analyze_bytes(&build_elf(&no_interp_spec)).unwrap();

    // Identical interpreter produces 0 regressions
    let same = diff_analyses(&base_glibc, &base_glibc);
    assert!(same.passed);
    assert!(same.regressions.is_empty());

    // Changed PT_INTERP path (glibc -> musl)
    let changed = diff_analyses(&base_glibc, &cand_musl);
    assert!(!changed.passed);
    assert_eq!(
        changed.regressions,
        vec![DiffRegression::InterpreterChanged {
            baseline: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            candidate: Some("/lib/ld-musl-x86_64.so.1".to_string()),
        }]
    );

    let text = render_diff(OutputFormat::Text, "base.elf", "cand.elf", &changed);
    assert!(text.contains(
        "[INTERP] PT_INTERP changed (/lib64/ld-linux-x86-64.so.2 -> /lib/ld-musl-x86_64.so.1)"
    ));

    let md = render_diff(OutputFormat::Markdown, "base.elf", "cand.elf", &changed);
    assert!(md.contains("`BC106`"));
    assert!(
        md.contains("PT_INTERP changed (/lib64/ld-linux-x86-64.so.2 -> /lib/ld-musl-x86_64.so.1)")
    );

    let json = render_diff(OutputFormat::Json, "base.elf", "cand.elf", &changed);
    assert_valid_json(&json);
    assert!(json.contains("\"rule_id\": \"BC106\""));
    assert!(json.contains("\"kind\": \"interpreter_changed\""));
    assert!(json.contains("\"baseline\": \"/lib64/ld-linux-x86-64.so.2\""));
    assert!(json.contains("\"candidate\": \"/lib/ld-musl-x86_64.so.1\""));

    let sarif = render_diff(OutputFormat::Sarif, "base.elf", "cand.elf", &changed);
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"id\": \"BC106\""));
    assert!(sarif.contains("\"name\": \"InterpreterChanged\""));
    assert!(sarif.contains("\"ruleId\": \"BC106\""));
    assert!(sarif.contains("/lib/ld-musl-x86_64.so.1"));

    // Removed PT_INTERP (Some -> None)
    let removed = diff_analyses(&base_glibc, &cand_none);
    assert!(!removed.passed);
    assert_eq!(
        removed.regressions,
        vec![DiffRegression::InterpreterChanged {
            baseline: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            candidate: None,
        }]
    );
    let removed_text = render_diff(OutputFormat::Text, "base.elf", "cand.elf", &removed);
    assert!(
        removed_text.contains("[INTERP] PT_INTERP changed (/lib64/ld-linux-x86-64.so.2 -> none)")
    );
    let removed_json = render_diff(OutputFormat::Json, "base.elf", "cand.elf", &removed);
    assert_valid_json(&removed_json);
    assert!(removed_json.contains("\"candidate\": null"));
    let removed_sarif = render_diff(OutputFormat::Sarif, "base.elf", "cand.elf", &removed);
    assert_valid_json(&removed_sarif);
    assert!(removed_sarif.contains("\"ruleId\": \"BC106\""));

    // Added PT_INTERP (None -> Some)
    let added = diff_analyses(&cand_none, &base_glibc);
    assert!(!added.passed);
    assert_eq!(
        added.regressions,
        vec![DiffRegression::InterpreterChanged {
            baseline: None,
            candidate: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
        }]
    );
    let added_text = render_diff(OutputFormat::Text, "base.elf", "cand.elf", &added);
    assert!(added_text.contains("[INTERP] PT_INTERP changed (none -> /lib64/ld-linux-x86-64.so.2)"));
    let added_json = render_diff(OutputFormat::Json, "base.elf", "cand.elf", &added);
    assert_valid_json(&added_json);
    assert!(added_json.contains("\"baseline\": null"));
    let added_sarif = render_diff(OutputFormat::Sarif, "base.elf", "cand.elf", &added);
    assert_valid_json(&added_sarif);
    assert!(added_sarif.contains("\"ruleId\": \"BC106\""));
}

fn build_minimal_dynamic_elf(
    interpreter: Option<&str>,
    needed: &[&str],
    extra_dyn_tags: &[(i64, u64)],
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();

    let mut dynamic = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(*off));
    }
    for &(tag, val) in extra_dyn_tags {
        put_i64(&mut dynamic, tag);
        put_u64(&mut dynamic, val);
    }
    put_i64(&mut dynamic, 0); // DT_NULL
    put_u64(&mut dynamic, 0);

    let phdr_count = if interpreter.is_some() { 1u16 } else { 0u16 };
    let mut elf = vec![0u8; 64 + usize::from(phdr_count) * 56];

    let interp_range = interpreter.map(|s| {
        let off = elf.len() as u64;
        elf.extend_from_slice(s.as_bytes());
        elf.push(0);
        let len = (s.len() + 1) as u64;
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        (off, len)
    });

    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynamic_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);

    let shoff = elf.len() as u64;
    push_shdr(&mut elf, 0, 0, 0, 0, 0);
    push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
    push_shdr(&mut elf, 6, dynamic_off, dynamic.len() as u64, 1, 16);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // x86-64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1040);
    put_u64(&mut ehdr, if phdr_count > 0 { 64 } else { 0 });
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phdr_count);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 3);
    put_u16(&mut ehdr, 0);
    elf[0..64].copy_from_slice(&ehdr);

    if let Some((interp_off, interp_len)) = interp_range {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, 3); // PT_INTERP
        put_u32(&mut ph, 4); // PF_R
        put_u64(&mut ph, interp_off);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, interp_len);
        put_u64(&mut ph, interp_len);
        put_u64(&mut ph, 1);
        elf[64..120].copy_from_slice(&ph);
    }

    elf
}

#[test]
fn dynamic_musl_fails_glibc_targets_while_static_binary_passes() {
    let musl_exec_bytes = build_minimal_dynamic_elf(
        Some("/lib/ld-musl-x86_64.so.1"),
        &["libc.musl-x86_64.so.1"],
        &[],
    );
    let musl_dso_bytes = build_minimal_dynamic_elf(None, &["libc.musl-x86_64.so.1"], &[]);

    for bytes in [&musl_exec_bytes, &musl_dso_bytes] {
        let analysis = analyze_bytes(bytes).unwrap();
        assert!(analysis.is_dynamic);
        assert!(analysis.max_versions.is_empty());

        let matrix = evaluate_distro_matrix(&analysis);
        assert!(!matrix.is_empty());
        for entry in &matrix {
            assert!(
                !entry.compatible,
                "dynamic musl binary must not report OK for {}",
                entry.baseline.id
            );
            assert!(
                entry.reasons.iter().any(|r| r.contains("musl")),
                "expected musl incompatibility reason for {}, got {:?}",
                entry.baseline.id,
                entry.reasons
            );
        }

        for target in ["rhel-8", "debian-12"] {
            let mut policy = Policy::default();
            policy.apply_distro_target(target).unwrap();
            let eval = policy.evaluate(&analysis);
            assert!(!eval.passed);
            assert!(eval.violations.iter().any(|v| matches!(
                v,
                Violation::IncompatibleLibc {
                    detected,
                    expected,
                    ..
                } if detected == "musl" && expected == "glibc"
            )));
        }
    }

    // Verify all report formats and CLI exit code on dynamic musl binary
    let musl_analysis = analyze_bytes(&musl_exec_bytes).unwrap();
    let mut rhel8 = Policy::default();
    rhel8.apply_distro_target("rhel-8").unwrap();
    let eval = rhel8.evaluate(&musl_analysis);

    let check_text = render_check(
        OutputFormat::Text,
        "musl.elf",
        &musl_analysis,
        &rhel8,
        &eval,
    );
    assert!(check_text.contains("[LIBC]"));
    assert!(check_text.contains("ld-musl-x86_64.so.1"));

    let check_md = render_check(
        OutputFormat::Markdown,
        "musl.elf",
        &musl_analysis,
        &rhel8,
        &eval,
    );
    assert!(check_md.contains("`BC008`"));

    let check_json = render_check(
        OutputFormat::Json,
        "musl.elf",
        &musl_analysis,
        &rhel8,
        &eval,
    );
    assert_valid_json(&check_json);
    assert!(check_json.contains("\"rule_id\": \"BC008\""));
    assert!(check_json.contains("\"kind\": \"incompatible_libc\""));
    assert!(check_json.contains("\"has_dt_relr\": false"));

    let check_sarif = render_check(
        OutputFormat::Sarif,
        "musl.elf",
        &musl_analysis,
        &rhel8,
        &eval,
    );
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains("\"id\": \"BC008\""));
    assert!(check_sarif.contains("\"ruleId\": \"BC008\""));

    let pid = std::process::id();
    let musl_path = std::env::temp_dir().join(format!("bincompat_musl_{pid}.elf"));
    fs::write(&musl_path, &musl_exec_bytes).unwrap();
    let bin = env!("CARGO_BIN_EXE_bincompat");
    let cli_out = Command::new(bin)
        .args(["check"])
        .arg(&musl_path)
        .args(["--target", "rhel-8", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(cli_out.status.code(), Some(1));
    let cli_sarif = String::from_utf8(cli_out.stdout).unwrap();
    assert_valid_json(&cli_sarif);
    assert!(cli_sarif.contains("\"ruleId\": \"BC008\""));
    let _ = fs::remove_file(&musl_path);

    // Genuinely static binary (no SHT_DYNAMIC, no PT_INTERP) passes every glibc distro baseline
    let mut static_ehdr = Vec::with_capacity(64);
    static_ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    static_ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut static_ehdr, 2); // ET_EXEC
    put_u16(&mut static_ehdr, 62); // x86-64
    put_u32(&mut static_ehdr, 1);
    put_u64(&mut static_ehdr, 0x401000);
    put_u64(&mut static_ehdr, 0);
    put_u64(&mut static_ehdr, 0);
    put_u32(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 56);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 0);

    let static_analysis = analyze_bytes(&static_ehdr).unwrap();
    assert!(!static_analysis.is_dynamic);
    assert!(evaluate_distro_matrix(&static_analysis)
        .iter()
        .all(|entry| entry.compatible));
    assert!(rhel8.evaluate(&static_analysis).passed);
}

#[test]
fn dt_relr_dynamic_tag_without_verneed_enforced_across_matrix_policy_and_formats() {
    let bytes = build_minimal_dynamic_elf(
        Some("/lib64/ld-linux-x86-64.so.2"),
        &["libc.so.6"],
        &[(36, 0x400), (35, 16)], // DT_RELR + DT_RELRSZ (no .gnu.version_r)
    );
    let analysis = analyze_bytes(&bytes).unwrap();
    assert!(analysis.has_dt_relr);
    assert!(analysis.abi_tags.is_empty());

    let matrix = evaluate_distro_matrix(&analysis);
    let find = |id: &str| matrix.iter().find(|d| d.baseline.id == id).unwrap();
    assert!(!find("rhel-8").compatible);
    assert!(!find("ubuntu-22.04").compatible);
    assert!(find("ubuntu-22.04")
        .reasons
        .iter()
        .any(|r| r.contains("DT_RELR")));
    assert!(find("debian-12").compatible);
    assert!(find("ubuntu-24.04").compatible);
    assert!(find("rhel-10").compatible);

    let mut rhel8 = Policy::default();
    rhel8.apply_distro_target("rhel-8").unwrap();
    let eval_fail = rhel8.evaluate(&analysis);
    assert!(!eval_fail.passed);
    assert!(eval_fail.violations.iter().any(|v| matches!(
        v,
        Violation::ForbiddenAbiTag { library, tag, .. }
            if library == "SHT_DYNAMIC" && tag == "DT_RELR"
    )));

    let mut debian12 = Policy::default();
    debian12.apply_distro_target("debian-12").unwrap();
    assert!(debian12.evaluate(&analysis).passed);

    let scan_text = render_scan(OutputFormat::Text, "relr.elf", &analysis);
    assert!(scan_text.contains("dt-relr       : present (SHT_DYNAMIC)"));

    let scan_md = render_scan(OutputFormat::Markdown, "relr.elf", &analysis);
    assert!(scan_md.contains("| DT_RELR | present (`SHT_DYNAMIC`) |"));

    let scan_json = render_scan(OutputFormat::Json, "relr.elf", &analysis);
    assert_valid_json(&scan_json);
    assert!(scan_json.contains("\"has_dt_relr\": true"));

    let scan_sarif = render_scan(OutputFormat::Sarif, "relr.elf", &analysis);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains("\"has_dt_relr\": true"));

    let check_json = render_check(
        OutputFormat::Json,
        "relr.elf",
        &analysis,
        &rhel8,
        &eval_fail,
    );
    assert_valid_json(&check_json);
    assert!(check_json.contains("\"has_dt_relr\": true"));
    assert!(check_json.contains("\"rule_id\": \"BC002\""));
    assert!(check_json.contains("DT_RELR"));

    let check_sarif = render_check(
        OutputFormat::Sarif,
        "relr.elf",
        &analysis,
        &rhel8,
        &eval_fail,
    );
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains("\"ruleId\": \"BC002\""));
    assert!(check_sarif.contains("DT_RELR"));
}

fn build_dynsym_dynamic_elf(
    interpreter: Option<&str>,
    needed: &[&str],
    undef_symbols: &[&str],
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();
    let sym_offs: Vec<u32> = undef_symbols.iter().map(|s| dynstr.push(s)).collect();

    let mut dynamic = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(*off));
    }
    put_i64(&mut dynamic, 0); // DT_NULL
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name);
        buf.push(info);
        buf.push(0);
        put_u16(buf, shndx);
        put_u64(buf, 0);
        put_u64(buf, 0);
    };
    push_sym(&mut dynsym, 0, 0, 0);
    for off in &sym_offs {
        push_sym(&mut dynsym, *off, (1 << 4) | 2, 0);
    }

    let phdr_count = if interpreter.is_some() { 1u16 } else { 0u16 };
    let mut elf = vec![0u8; 64 + usize::from(phdr_count) * 56];

    let interp_range = interpreter.map(|s| {
        let off = elf.len() as u64;
        elf.extend_from_slice(s.as_bytes());
        elf.push(0);
        let len = (s.len() + 1) as u64;
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        (off, len)
    });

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
    push_shdr(&mut elf, 0, 0, 0, 0, 0);
    push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
    push_shdr(&mut elf, 6, dynamic_off, dynamic.len() as u64, 1, 16);
    push_shdr(&mut elf, 11, dynsym_off, dynsym.len() as u64, 1, 24);

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // x86-64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1040);
    put_u64(&mut ehdr, if phdr_count > 0 { 64 } else { 0 });
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phdr_count);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 4);
    put_u16(&mut ehdr, 0);
    elf[0..64].copy_from_slice(&ehdr);

    if let Some((interp_off, interp_len)) = interp_range {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, 3); // PT_INTERP
        put_u32(&mut ph, 4); // PF_R
        put_u64(&mut ph, interp_off);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, 0);
        put_u64(&mut ph, interp_len);
        put_u64(&mut ph, interp_len);
        put_u64(&mut ph, 1);
        elf[64..120].copy_from_slice(&ph);
    }

    elf
}

#[test]
fn policy_enforces_forbid_needed_allow_needed_and_combined_rules() {
    let bytes = build_dynsym_dynamic_elf(
        Some("/lib64/ld-linux-x86-64.so.2"),
        &["libc.so.6", "libm.so.6", "libssl.so.3", "libz.so.1"],
        &["puts"],
    );
    let analysis = analyze_bytes(&bytes).unwrap();

    // Multiple overlapping forbid rules for the same SONAME produce one violation.
    let mut forbid_only = Policy::default();
    forbid_only.forbid_needed.insert("libssl.so".to_string());
    forbid_only.forbid_needed.insert("libssl.so.3".to_string());
    forbid_only.forbid_needed.insert("libmvec.so".to_string());
    let eval_forbid = forbid_only.evaluate(&analysis);
    assert!(!eval_forbid.passed);
    assert_eq!(
        eval_forbid.violations,
        vec![Violation::ForbiddenNeeded {
            library: "libssl.so.3".to_string(),
        }]
    );

    // Allowlist using exact SONAME and unversioned .so prefix.
    let mut allow_only = Policy::default();
    allow_only.allow_needed.insert("libc.so.6".to_string());
    allow_only.allow_needed.insert("libm.so".to_string());
    let eval_allow = allow_only.evaluate(&analysis);
    assert!(!eval_allow.passed);
    assert_eq!(
        eval_allow.violations,
        vec![
            Violation::DisallowedNeeded {
                library: "libssl.so.3".to_string(),
            },
            Violation::DisallowedNeeded {
                library: "libz.so.1".to_string(),
            },
        ]
    );

    // Combined forbid + allow emits ForbiddenNeeded (not duplicate DisallowedNeeded) for libssl.so.3,
    // and DisallowedNeeded for libz.so.1.
    let mut combined = Policy::default();
    combined.forbid_needed.insert("libssl.so".to_string());
    combined.allow_needed.insert("libc.so.6".to_string());
    combined.allow_needed.insert("libm.so.6".to_string());
    combined.allow_needed.insert("libssl.so.3".to_string()); // forbid overrides allow
    let eval_combined = combined.evaluate(&analysis);
    assert!(!eval_combined.passed);
    assert_eq!(
        eval_combined.violations,
        vec![
            Violation::ForbiddenNeeded {
                library: "libssl.so.3".to_string(),
            },
            Violation::DisallowedNeeded {
                library: "libz.so.1".to_string(),
            },
        ]
    );

    let text = render_check(
        OutputFormat::Text,
        "app.elf",
        &analysis,
        &combined,
        &eval_combined,
    );
    assert!(text.contains("[NEEDED] forbidden DT_NEEDED library present: libssl.so.3"));
    assert!(text.contains("[NEEDED] DT_NEEDED library not in allowlist: libz.so.1"));

    let md = render_check(
        OutputFormat::Markdown,
        "app.elf",
        &analysis,
        &combined,
        &eval_combined,
    );
    assert!(md.contains("`BC009`"));
    assert!(md.contains("`BC010`"));

    let json = render_check(
        OutputFormat::Json,
        "app.elf",
        &analysis,
        &combined,
        &eval_combined,
    );
    assert_valid_json(&json);
    assert!(json.contains("\"rule_id\": \"BC009\""));
    assert!(json.contains("\"kind\": \"forbidden_needed\""));
    assert!(json.contains("\"rule_id\": \"BC010\""));
    assert!(json.contains("\"kind\": \"disallowed_needed\""));

    let sarif = render_check(
        OutputFormat::Sarif,
        "app.elf",
        &analysis,
        &combined,
        &eval_combined,
    );
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"id\": \"BC009\""));
    assert!(sarif.contains("\"name\": \"ForbiddenNeededLibrary\""));
    assert!(sarif.contains("\"id\": \"BC010\""));
    assert!(sarif.contains("\"name\": \"DisallowedNeededLibrary\""));
    assert!(sarif.contains("\"ruleId\": \"BC009\""));
    assert!(sarif.contains("\"ruleId\": \"BC010\""));
}

#[test]
fn require_fortify_and_cli_needed_and_fortify_rules_work_across_formats() {
    let fortified_bytes = build_dynsym_dynamic_elf(
        Some("/lib64/ld-linux-x86-64.so.2"),
        &["libc.so.6"],
        &["__snprintf_chk", "__memcpy_chk", "puts"],
    );
    let unfortified_bytes = build_dynsym_dynamic_elf(
        Some("/lib64/ld-linux-x86-64.so.2"),
        &["libc.so.6", "libssl.so.3"],
        &["puts", "__stack_chk_fail"],
    );
    let musl_bytes = build_dynsym_dynamic_elf(
        Some("/lib/ld-musl-x86_64.so.1"),
        &["libc.musl-x86_64.so.1"],
        &["puts"],
    );

    let mut static_ehdr = Vec::with_capacity(64);
    static_ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    static_ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut static_ehdr, 2); // ET_EXEC
    put_u16(&mut static_ehdr, 62); // x86-64
    put_u32(&mut static_ehdr, 1);
    put_u64(&mut static_ehdr, 0x401000);
    put_u64(&mut static_ehdr, 0);
    put_u64(&mut static_ehdr, 0);
    put_u32(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 56);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 0);

    let fortified = analyze_bytes(&fortified_bytes).unwrap();
    let unfortified = analyze_bytes(&unfortified_bytes).unwrap();
    let musl = analyze_bytes(&musl_bytes).unwrap();
    let static_bin = analyze_bytes(&static_ehdr).unwrap();

    let fortify_policy = Policy {
        require_fortify: true,
        ..Policy::default()
    };

    assert!(fortify_policy.evaluate(&fortified).passed);
    let unfort_eval = fortify_policy.evaluate(&unfortified);
    assert!(!unfort_eval.passed);
    assert_eq!(unfort_eval.violations, vec![Violation::MissingFortify]);
    // Non-glibc and static binaries do not false-positive under --require-fortify.
    assert!(fortify_policy.evaluate(&musl).passed);
    assert!(fortify_policy.evaluate(&static_bin).passed);

    // Scan reports surface fortified_symbols cleanly.
    let scan_text = render_scan(OutputFormat::Text, "fortified.elf", &fortified);
    assert!(scan_text.contains("fortify       : present (2: __memcpy_chk, __snprintf_chk)"));
    let scan_md = render_scan(OutputFormat::Markdown, "fortified.elf", &fortified);
    assert!(scan_md.contains("| Fortify | present (2: `__memcpy_chk, __snprintf_chk`) |"));
    let scan_json = render_scan(OutputFormat::Json, "fortified.elf", &fortified);
    assert_valid_json(&scan_json);
    assert!(scan_json.contains("\"has_fortify_symbols\": true"));
    assert!(scan_json.contains("\"fortified_symbols\": [\"__memcpy_chk\", \"__snprintf_chk\"]"));
    let scan_sarif = render_scan(OutputFormat::Sarif, "fortified.elf", &fortified);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains("\"has_fortify_symbols\": true"));

    // Check reports surface BC011 cleanly.
    let check_text = render_check(
        OutputFormat::Text,
        "unfortified.elf",
        &unfortified,
        &fortify_policy,
        &unfort_eval,
    );
    assert!(check_text.contains("[HARDENING] _FORTIFY_SOURCE required"));
    let check_md = render_check(
        OutputFormat::Markdown,
        "unfortified.elf",
        &unfortified,
        &fortify_policy,
        &unfort_eval,
    );
    assert!(check_md.contains("`BC011`"));
    let check_json = render_check(
        OutputFormat::Json,
        "unfortified.elf",
        &unfortified,
        &fortify_policy,
        &unfort_eval,
    );
    assert_valid_json(&check_json);
    assert!(check_json.contains("\"rule_id\": \"BC011\""));
    assert!(check_json.contains("\"kind\": \"missing_fortify\""));
    assert!(check_json.contains("\"has_fortify_symbols\": false"));
    assert!(check_json.contains("\"fortified_symbols\": []"));
    let check_sarif = render_check(
        OutputFormat::Sarif,
        "unfortified.elf",
        &unfortified,
        &fortify_policy,
        &unfort_eval,
    );
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains("\"id\": \"BC011\""));
    assert!(check_sarif.contains("\"name\": \"MissingFortify\""));
    assert!(check_sarif.contains("\"ruleId\": \"BC011\""));

    // CLI end-to-end exit codes and SARIF/JSON output across platforms.
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_needed_fortify_{pid}"));
    fs::create_dir_all(&dir).unwrap();
    let fort_path = dir.join("fortified.elf");
    let unfort_path = dir.join("unfortified.elf");
    let static_path = dir.join("static.elf");
    fs::write(&fort_path, &fortified_bytes).unwrap();
    fs::write(&unfort_path, &unfortified_bytes).unwrap();
    fs::write(&static_path, &static_ehdr).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    let cli_pass = Command::new(bin)
        .args(["check"])
        .arg(&fort_path)
        .args(["--allow-needed", "libc.so.6", "--require-fortify"])
        .output()
        .unwrap();
    assert_eq!(cli_pass.status.code(), Some(0));

    let cli_static = Command::new(bin)
        .args(["check"])
        .arg(&static_path)
        .args(["--require-fortify"])
        .output()
        .unwrap();
    assert_eq!(cli_static.status.code(), Some(0));

    let cli_fail_sarif = Command::new(bin)
        .args(["check"])
        .arg(&unfort_path)
        .args([
            "--forbid-needed",
            "libssl.so",
            "--allow-needed",
            "libc.so.6",
            "--require-fortify",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_fail_sarif.status.code(), Some(1));
    let cli_sarif_str = String::from_utf8(cli_fail_sarif.stdout).unwrap();
    assert_valid_json(&cli_sarif_str);
    assert!(cli_sarif_str.contains("\"ruleId\": \"BC009\""));
    assert!(!cli_sarif_str.contains("\"ruleId\": \"BC010\""));
    assert!(cli_sarif_str.contains("\"ruleId\": \"BC011\""));

    let cli_allow_fail = Command::new(bin)
        .args(["check"])
        .arg(&unfort_path)
        .args(["--allow-needed", "libc.so.6", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(cli_allow_fail.status.code(), Some(1));
    let cli_allow_json = String::from_utf8(cli_allow_fail.stdout).unwrap();
    assert_valid_json(&cli_allow_json);
    assert!(cli_allow_json.contains("\"rule_id\": \"BC010\""));

    for flag in ["--forbid-needed", "--allow-needed"] {
        let empty_arg = Command::new(bin)
            .args(["check"])
            .arg(&fort_path)
            .args([flag, ""])
            .output()
            .unwrap();
        assert_eq!(empty_arg.status.code(), Some(2));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_supports_eq_flags_double_dash_sentinel_and_subcommand_help() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_cli_eq_sentinel_{pid}"));
    fs::create_dir_all(&dir).unwrap();

    let mut base_spec = default_spec();
    base_spec.needed = vec!["libc.so.6", "libm.so.6"];
    base_spec.glibc_tag = "GLIBC_2.28";
    base_spec.glibc_sym = "fcntl64";

    let mut cand_spec = default_spec();
    cand_spec.needed = vec!["libc.so.6", "libssl.so.3"];
    cand_spec.glibc_tag = "GLIBC_2.31";
    cand_spec.glibc_sym = "clock_nanosleep";

    fs::write(dir.join("-baseline.elf"), build_elf(&base_spec)).unwrap();
    fs::write(dir.join("-candidate.elf"), build_elf(&cand_spec)).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // scan with --flag=value and -- sentinel for dash-prefixed filename
    let scan_out = dir.join("scan.json");
    let scan = Command::new(bin)
        .current_dir(&dir)
        .args([
            "scan",
            "--format=json",
            &format!("--out={}", scan_out.display()),
            "--",
            "-baseline.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0));
    assert!(scan.stdout.is_empty());
    let scan_json = fs::read_to_string(&scan_out).unwrap();
    assert_valid_json(&scan_json);
    assert!(scan_json.contains("-baseline.elf"));

    // check with --flag=value across all value-taking long flags + -- sentinel
    let check_pass = Command::new(bin)
        .current_dir(&dir)
        .args([
            "check",
            "--target=rhel-8",
            "--max-glibc=2.31",
            "--max-glibcxx=3.4.30",
            "--max-cxxabi=1.3.11",
            "--forbid-needed=libz.so",
            "--allow-needed=libc.so.6",
            "--allow-needed=libssl.so",
            "--require-relro=full",
            "--format=json",
            "--",
            "-candidate.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(check_pass.status.code(), Some(0));
    let check_json = String::from_utf8(check_pass.stdout).unwrap();
    assert_valid_json(&check_json);
    assert!(check_json.contains("\"passed\": true"));

    let check_forbid = Command::new(bin)
        .current_dir(&dir)
        .args([
            "check",
            "--forbid-needed=libssl.so.3",
            "--format=sarif",
            "--",
            "-candidate.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(check_forbid.status.code(), Some(1));
    let check_sarif = String::from_utf8(check_forbid.stdout).unwrap();
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains("\"ruleId\": \"BC009\""));

    // --max-version=PREFIX=VER splits on the first '=' only
    let check_max_ver = Command::new(bin)
        .current_dir(&dir)
        .args([
            "check",
            "--max-version=GLIBC=2.28",
            "--format=json",
            "--",
            "-candidate.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(check_max_ver.status.code(), Some(1));
    let max_ver_json = String::from_utf8(check_max_ver.stdout).unwrap();
    assert_valid_json(&max_ver_json);
    assert!(max_ver_json.contains("\"rule_id\": \"BC001\""));

    // Boolean flags reject unexpected '=value'
    let bad_bool_scan = Command::new(bin)
        .current_dir(&dir)
        .args(["scan", "--all-symbols=true", "--", "-baseline.elf"])
        .output()
        .unwrap();
    assert_eq!(bad_bool_scan.status.code(), Some(2));

    let bad_bool_check = Command::new(bin)
        .current_dir(&dir)
        .args([
            "check",
            "--target=rhel-8",
            "--quiet=1",
            "--",
            "-baseline.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_bool_check.status.code(), Some(2));

    // diff with --flag=value and -- sentinel for two dash-prefixed filenames
    let diff_out = dir.join("diff.sarif");
    let diff = Command::new(bin)
        .current_dir(&dir)
        .args([
            "diff",
            "--format=sarif",
            &format!("--out={}", diff_out.display()),
            "--",
            "-baseline.elf",
            "-candidate.elf",
        ])
        .output()
        .unwrap();
    assert_eq!(diff.status.code(), Some(1));
    assert!(diff.stdout.is_empty());
    let diff_sarif = fs::read_to_string(&diff_out).unwrap();
    assert_valid_json(&diff_sarif);
    assert!(diff_sarif.contains("\"ruleId\": \"BC101\""));
    assert!(diff_sarif.contains("\"ruleId\": \"BC102\""));

    // targets with --flag=value
    let targets_out = dir.join("targets.json");
    let targets = Command::new(bin)
        .args([
            "targets",
            "--format=json",
            &format!("--out={}", targets_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(targets.status.code(), Some(0));
    assert!(targets.stdout.is_empty());
    let targets_json = fs::read_to_string(&targets_out).unwrap();
    assert_valid_json(&targets_json);
    assert!(targets_json.contains("\"id\": \"rhel-8\""));

    // Subcommand --help, -h, and `help <subcommand>` all exit 0 with focused usage
    for (args, expected_snippet) in [
        (vec!["--help"], "bincompat scan"),
        (vec!["scan", "--help"], "--all-symbols"),
        (vec!["scan", "-h"], "bincompat scan"),
        (vec!["help", "scan"], "--all-symbols"),
        (vec!["check", "--help"], "--max-cxxabi"),
        (vec!["check", "-h"], "--quiet"),
        (vec!["help", "check"], "bincompat check"),
        (vec!["diff", "--help"], "--quiet"),
        (vec!["diff", "-h"], "bincompat diff"),
        (vec!["help", "diff"], "bincompat diff"),
        (vec!["targets", "--help"], "bincompat targets"),
        (vec!["targets", "-h"], "--format"),
        (vec!["help", "targets"], "bincompat targets"),
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "help invocation {args:?} should exit 0"
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains(expected_snippet),
            "help invocation {args:?} missing '{expected_snippet}':\n{text}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_target_and_explicit_max_version_overrides_are_order_independent() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_cli_order_{pid}"));
    fs::create_dir_all(&dir).unwrap();

    let mut glibc231_spec = default_spec();
    glibc231_spec.glibc_tag = "GLIBC_2.31";
    glibc231_spec.glibc_sym = "clock_nanosleep";
    let glibc231_path = dir.join("glibc231.elf");
    fs::write(&glibc231_path, build_elf(&glibc231_spec)).unwrap();

    let mut cxxabi_spec = default_spec();
    cxxabi_spec.glibc_tag = "CXXABI_1.3.13";
    cxxabi_spec.glibc_sym = "__cxa_init_primary_exception";
    let cxxabi_path = dir.join("cxxabi.elf");
    fs::write(&cxxabi_path, build_elf(&cxxabi_spec)).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // Baseline rhel-8 alone fails on GLIBC_2.31 (rhel-8 ceiling is 2.28)
    let rhel8_only = Command::new(bin)
        .args(["check", "--target", "rhel-8"])
        .arg(&glibc231_path)
        .output()
        .unwrap();
    assert_eq!(rhel8_only.status.code(), Some(1));

    // Explicit --max-glibc 2.31 overrides --target rhel-8 regardless of flag order or '=' syntax
    for args in [
        vec!["check", "--target", "rhel-8", "--max-glibc", "2.31"],
        vec!["check", "--max-glibc", "2.31", "--target", "rhel-8"],
        vec!["check", "--max-glibc=2.31", "--target=rhel-8"],
        vec!["check", "--target=rhel-8", "--max-glibc=2.31"],
        vec!["check", "--max-version=GLIBC=2.31", "--target=rhel-8"],
        vec!["check", "--target=rhel-8", "--max-version=GLIBC=2.31"],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .args(["--format=json"])
            .arg(&glibc231_path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected PASS for {args:?}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json = String::from_utf8(out.stdout).unwrap();
        assert_valid_json(&json);
        assert!(json.contains("\"passed\": true"));
        assert!(json.contains("GLIBC<=2.31"));
    }

    // Tightening override (--max-glibc 2.28 with --target ubuntu-24.04) fails in both orders
    for args in [
        vec!["check", "--max-glibc=2.28", "--target=ubuntu-24.04"],
        vec!["check", "--target=ubuntu-24.04", "--max-glibc=2.28"],
    ] {
        let out = Command::new(bin)
            .args(&args)
            .arg(&glibc231_path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "expected FAIL for {args:?}");
    }

    // --max-cxxabi works with both space and '=' syntax
    let cxx_fail = Command::new(bin)
        .args(["check", "--max-cxxabi=1.3.11", "--target=rhel-8"])
        .arg(&cxxabi_path)
        .output()
        .unwrap();
    assert_eq!(cxx_fail.status.code(), Some(1));

    let cxx_pass = Command::new(bin)
        .args(["check", "--target=rhel-8", "--max-cxxabi", "1.3.13"])
        .arg(&cxxabi_path)
        .output()
        .unwrap();
    assert_eq!(cxx_pass.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

fn build_many_symbols_elf(version_tag: &str, versioned_syms: &[&str]) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = dynstr.push(version_tag);
    let sym_offs: Vec<u32> = versioned_syms.iter().map(|s| dynstr.push(s)).collect();

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc));
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    let push_sym = |buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16| {
        put_u32(buf, name);
        buf.push(info);
        buf.push(0);
        put_u16(buf, shndx);
        put_u64(buf, 0);
        put_u64(buf, 0);
    };
    push_sym(&mut dynsym, 0, 0, 0);
    put_u16(&mut versym, 0);
    for off in &sym_offs {
        push_sym(&mut dynsym, *off, (1 << 4) | 2, 0);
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
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // x86-64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1040);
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
}

#[test]
fn cli_scan_all_symbols_and_check_diff_quiet_flags() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_all_syms_quiet_{pid}"));
    fs::create_dir_all(&dir).unwrap();

    let many_syms = [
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
    let many_path = dir.join("many.elf");
    fs::write(&many_path, build_many_symbols_elf("GLIBC_2.28", &many_syms)).unwrap();

    let mut newer_spec = default_spec();
    newer_spec.glibc_tag = "GLIBC_2.36";
    newer_spec.glibc_sym = "arc4random";
    let newer_path = dir.join("newer.elf");
    fs::write(&newer_path, build_elf(&newer_spec)).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // Default scan truncates both Symbol Version Requirements and fortify preview after 6 entries
    let scan_default = Command::new(bin)
        .args(["scan"])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(scan_default.status.code(), Some(0));
    let scan_default_str = String::from_utf8(scan_default.stdout).unwrap();
    assert!(scan_default_str.contains("+2 more"));
    assert!(scan_default_str.contains("+10 more"));
    assert!(!scan_default_str.contains("sym_08"));
    assert!(!scan_default_str.contains("__fort08_chk"));

    // scan --all-symbols lists every symbol without truncation in text and Markdown
    let scan_all_text = Command::new(bin)
        .args(["scan", "--all-symbols"])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(scan_all_text.status.code(), Some(0));
    let scan_all_text_str = String::from_utf8(scan_all_text.stdout).unwrap();
    assert!(!scan_all_text_str.contains(" more"));
    assert!(scan_all_text_str.contains("__fort08_chk"));
    assert!(scan_all_text_str.contains("sym_08"));

    let scan_all_md = Command::new(bin)
        .args(["scan", "--format=markdown", "--all-symbols"])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(scan_all_md.status.code(), Some(0));
    let scan_all_md_str = String::from_utf8(scan_all_md.stdout).unwrap();
    assert!(!scan_all_md_str.contains(" more"));
    assert!(scan_all_md_str.contains("__fort08_chk"));
    assert!(scan_all_md_str.contains("sym_08"));

    // check -q / --quiet suppresses stdout on pass, preserves report on fail, preserves --out
    for qflag in ["-q", "--quiet"] {
        let quiet_pass = Command::new(bin)
            .args(["check", "--target=rhel-8", qflag])
            .arg(&many_path)
            .output()
            .unwrap();
        assert_eq!(quiet_pass.status.code(), Some(0));
        assert!(quiet_pass.stdout.is_empty());

        let quiet_fail = Command::new(bin)
            .args(["check", "--target=rhel-8", qflag])
            .arg(&newer_path)
            .output()
            .unwrap();
        assert_eq!(quiet_fail.status.code(), Some(1));
        assert!(!quiet_fail.stdout.is_empty());
        assert!(String::from_utf8(quiet_fail.stdout)
            .unwrap()
            .contains("Policy Status: FAIL"));
    }

    let quiet_out_file = dir.join("quiet_check.json");
    let quiet_with_out = Command::new(bin)
        .args([
            "check",
            "--target=rhel-8",
            "--quiet",
            "--format=json",
            &format!("--out={}", quiet_out_file.display()),
        ])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(quiet_with_out.status.code(), Some(0));
    assert!(quiet_with_out.stdout.is_empty());
    assert_valid_json(&fs::read_to_string(&quiet_out_file).unwrap());

    // diff -q / --quiet suppresses stdout when no regressions exist, prints report on regression
    for qflag in ["-q", "--quiet"] {
        let diff_quiet_pass = Command::new(bin)
            .args(["diff", qflag])
            .arg(&many_path)
            .arg(&many_path)
            .output()
            .unwrap();
        assert_eq!(diff_quiet_pass.status.code(), Some(0));
        assert!(diff_quiet_pass.stdout.is_empty());

        let diff_quiet_fail = Command::new(bin)
            .args(["diff", qflag])
            .arg(&many_path)
            .arg(&newer_path)
            .output()
            .unwrap();
        assert_eq!(diff_quiet_fail.status.code(), Some(1));
        assert!(String::from_utf8(diff_quiet_fail.stdout)
            .unwrap()
            .contains("Diff Status: FAIL"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn report_distro_alignment_markdown_escaping_sarif_uri_and_rule_index() {
    let mut base_spec = default_spec();
    base_spec.glibc_tag = "GLIBC_2.28";
    base_spec.glibc_sym = "fcntl64";
    let base = analyze_bytes(&build_elf(&base_spec)).unwrap();

    let mut cand_spec = default_spec();
    cand_spec.e_type = 2; // no-PIE -> BC004
    cand_spec.needed = vec!["libc.so.6", "libssl.so.3"]; // BC009 / BC101
    cand_spec.runpath = Some("/opt/a|b`c"); // BC003 / BC104 + Markdown special chars
    cand_spec.interpreter = Some("/lib/ld-musl-x86_64.so.1"); // BC008 / BC106
    cand_spec.glibc_tag = "GLIBC_2.38"; // BC001 / BC102
    cand_spec.glibc_sym = "__isoc23_strtol";
    cand_spec.dt_relr = true; // BC002 / BC103
    let cand = analyze_bytes(&build_elf(&cand_spec)).unwrap();

    // 1. Distro compatibility table aligns every row cleanly with the header columns
    let scan_text = render_scan(OutputFormat::Text, "base.elf", &base);
    let mut lines = scan_text.lines();
    assert!(lines.any(|l| l == "Distro Compatibility:"));
    let header = lines.next().expect("distro table header");
    let glibc_col = header.find("GLIBC").expect("GLIBC column");
    let glibcxx_col = header.find("GLIBCXX").expect("GLIBCXX column");
    let status_col = header.find("STATUS").expect("STATUS column");
    assert!(
        glibc_col >= 34,
        "TARGET column should accommodate 32+ char labels (header: {header:?})"
    );
    let divider = lines.next().expect("distro table divider");
    assert!(divider.trim().chars().all(|c| c == '-'));

    let mut row_count = 0usize;
    for row in lines {
        if row.trim().is_empty() {
            break;
        }
        row_count += 1;
        assert!(
            row.len() > status_col,
            "row shorter than STATUS column: {row:?}"
        );
        assert!(
            row[glibc_col..].starts_with("2."),
            "GLIBC column misaligned at col {glibc_col} in row: {row:?}"
        );
        assert!(
            row[glibcxx_col..].starts_with("3."),
            "GLIBCXX column misaligned at col {glibcxx_col} in row: {row:?}"
        );
        assert!(
            row[status_col..].starts_with("OK") || row[status_col..].starts_with("FAIL"),
            "STATUS column misaligned at col {status_col} in row: {row:?}"
        );
    }
    assert!(row_count >= 10, "expected all distro rows, got {row_count}");

    // 2. Markdown escaping handles pipes, backticks, and CRLF without breaking GFM table rows
    let tricky_path = "dir|`weird`\r\napp.elf";
    let scan_md = render_scan(OutputFormat::Markdown, tricky_path, &cand);
    assert!(scan_md.contains("## bincompat scan: ``dir\\|`weird` app.elf``"));
    assert!(scan_md.contains("| DT_RUNPATH | ``/opt/a\\|b`c`` |"));
    assert!(!scan_md.contains('\r'));

    // 3. SARIF normalizes URIs (Windows slashes, leading ./, RFC 3986 percent-encoding)
    //    and emits accurate ruleIndex matching tool.driver.rules across scan, check, and diff
    let win_reserved_path = ".\\build\\my app [v1]#2.elf";
    let expected_uri = "build/my%20app%20%5Bv1%5D%232.elf";

    let scan_sarif = render_scan(OutputFormat::Sarif, win_reserved_path, &cand);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains(&format!("\"uri\": \"{expected_uri}\"")));

    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    policy.forbid_rpath = true;
    policy.require_pie = true;
    policy.forbid_needed.insert("libssl.so.3".to_string());
    let eval = policy.evaluate(&cand);
    let check_sarif = render_check(
        OutputFormat::Sarif,
        win_reserved_path,
        &cand,
        &policy,
        &eval,
    );
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains(&format!("\"uri\": \"{expected_uri}\"")));
    for (rule_id, rule_index) in [
        ("BC001", 0),
        ("BC002", 1),
        ("BC003", 2),
        ("BC004", 3),
        ("BC008", 7),
        ("BC009", 8),
    ] {
        let needle = format!("\"ruleId\": \"{rule_id}\", \"ruleIndex\": {rule_index}");
        assert!(
            check_sarif.contains(&needle),
            "expected {needle} in check SARIF:\n{check_sarif}"
        );
    }

    let diff = diff_analyses(&base, &cand);
    let diff_sarif = render_diff(OutputFormat::Sarif, "base.elf", win_reserved_path, &diff);
    assert_valid_json(&diff_sarif);
    assert!(diff_sarif.contains(&format!("\"uri\": \"{expected_uri}\"")));
    for (rule_id, rule_index) in [
        ("BC101", 0),
        ("BC102", 1),
        ("BC103", 2),
        ("BC104", 3),
        ("BC106", 5),
    ] {
        let needle = format!("\"ruleId\": \"{rule_id}\", \"ruleIndex\": {rule_index}");
        assert!(
            diff_sarif.contains(&needle),
            "expected {needle} in diff SARIF:\n{diff_sarif}"
        );
    }
}

#[test]
fn cli_and_library_github_format_annotations_and_escaping() {
    let mut base_spec = default_spec();
    base_spec.glibc_tag = "GLIBC_2.28";
    base_spec.glibc_sym = "fcntl64";
    let base_bytes = build_elf(&base_spec);
    let base = analyze_bytes(&base_bytes).unwrap();

    let mut cand_spec = default_spec();
    cand_spec.needed = vec!["libc.so.6", "libz.so.1"];
    cand_spec.glibc_tag = "GLIBC_2.38";
    cand_spec.glibc_sym = "__isoc23_strtol";
    cand_spec.dt_relr = true;
    let cand_bytes = build_elf(&cand_spec);
    let cand = analyze_bytes(&cand_bytes).unwrap();

    // Library-level GitHub Actions escaping for %, :, ,, CR, LF in file property and message
    let nasty_label = "dir:1,2%3\r\napp.elf";
    let mut rhel8 = Policy::default();
    rhel8.apply_distro_target("rhel-8").unwrap();

    let pass_eval = rhel8.evaluate(&base);
    let check_pass_gh = render_check(OutputFormat::Github, nasty_label, &base, &rhel8, &pass_eval);
    assert!(check_pass_gh.starts_with(
        "::notice file=dir%3A1%2C2%253%0D%0Aapp.elf,title=bincompat check PASS::PASS (dir:1,2%253%0D%0Aapp.elf): 0 policy violations"
    ));

    let fail_eval = rhel8.evaluate(&cand);
    let check_fail_gh = render_check(OutputFormat::Github, nasty_label, &cand, &rhel8, &fail_eval);
    assert!(
        check_fail_gh.contains("::error file=dir%3A1%2C2%253%0D%0Aapp.elf,title=bincompat BC001::")
    );
    assert!(
        check_fail_gh.contains("::error file=dir%3A1%2C2%253%0D%0Aapp.elf,title=bincompat BC002::")
    );

    let diff_fail = diff_analyses(&base, &cand);
    let diff_fail_gh = render_diff(OutputFormat::Github, "base.elf", nasty_label, &diff_fail);
    assert!(
        diff_fail_gh.contains("::error file=dir%3A1%2C2%253%0D%0Aapp.elf,title=bincompat BC101::")
    );
    assert!(
        diff_fail_gh.contains("::error file=dir%3A1%2C2%253%0D%0Aapp.elf,title=bincompat BC102::")
    );

    let diff_pass = diff_analyses(&base, &base);
    let diff_pass_gh = render_diff(OutputFormat::Github, "base.elf", "base.elf", &diff_pass);
    assert!(diff_pass_gh.contains("::notice file=base.elf,title=bincompat diff PASS::"));

    // CLI end-to-end --format github across check, diff, scan, and targets
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("bincompat_github_fmt_{pid}"));
    fs::create_dir_all(&dir).unwrap();
    let base_path = dir.join("base.elf");
    let cand_path = dir.join("cand.elf");
    fs::write(&base_path, &base_bytes).unwrap();
    fs::write(&cand_path, &cand_bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    let cli_check_fail = Command::new(bin)
        .args(["check", "--target=rhel-8", "--format=github"])
        .arg(&cand_path)
        .output()
        .unwrap();
    assert_eq!(cli_check_fail.status.code(), Some(1));
    let cli_check_str = String::from_utf8(cli_check_fail.stdout).unwrap();
    assert!(cli_check_str.contains("::error file="));
    assert!(cli_check_str.contains(",title=bincompat BC001::"));
    assert!(cli_check_str.contains(",title=bincompat BC002::"));

    let cli_check_pass = Command::new(bin)
        .args(["check", "--target=rhel-8", "--format=github"])
        .arg(&base_path)
        .output()
        .unwrap();
    assert_eq!(cli_check_pass.status.code(), Some(0));
    let cli_check_pass_str = String::from_utf8(cli_check_pass.stdout).unwrap();
    assert!(cli_check_pass_str.contains("::notice file="));
    assert!(cli_check_pass_str.contains("title=bincompat check PASS::"));

    let cli_diff_fail = Command::new(bin)
        .args(["diff", "--format=github"])
        .arg(&base_path)
        .arg(&cand_path)
        .output()
        .unwrap();
    assert_eq!(cli_diff_fail.status.code(), Some(1));
    let cli_diff_str = String::from_utf8(cli_diff_fail.stdout).unwrap();
    assert!(cli_diff_str.contains("::error file="));
    assert!(cli_diff_str.contains(",title=bincompat BC101::"));
    assert!(cli_diff_str.contains(",title=bincompat BC102::"));

    let cli_scan = Command::new(bin)
        .args(["scan", "--format=github"])
        .arg(&cand_path)
        .output()
        .unwrap();
    assert_eq!(cli_scan.status.code(), Some(0));
    let cli_scan_str = String::from_utf8(cli_scan.stdout).unwrap();
    assert!(cli_scan_str.contains("::notice file="));
    assert!(cli_scan_str.contains("title=bincompat scan::"));
    assert!(cli_scan_str.contains("::warning file="));

    let cli_targets = Command::new(bin)
        .args(["targets", "--format=github"])
        .output()
        .unwrap();
    assert_eq!(cli_targets.status.code(), Some(0));
    let cli_targets_str = String::from_utf8(cli_targets.stdout).unwrap();
    assert!(cli_targets_str.starts_with("::notice title=bincompat targets::"));
    assert!(cli_targets_str.contains("rhel-8"));

    let _ = fs::remove_dir_all(&dir);
}

fn build_rich_elf(
    rpath: Option<&str>,
    runpath: Option<&str>,
    with_dt_relr_tag: bool,
    with_glibc_abi_dt_relr: bool,
    with_dt_textrel: bool,
    with_df_textrel: bool,
    extra_dynsyms: &[&str],
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_rpath = rpath.map(|s| dynstr.push(s));
    let s_runpath = runpath.map(|s| dynstr.push(s));
    let s_glibc_tag = dynstr.push("GLIBC_2.28");
    let s_relr_tag = with_glibc_abi_dt_relr.then(|| dynstr.push("GLIBC_ABI_DT_RELR"));
    let s_base_sym = dynstr.push("fcntl64");
    let s_canary = dynstr.push("__stack_chk_fail");
    let extra_offs: Vec<u32> = extra_dynsyms.iter().map(|s| dynstr.push(s)).collect();

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc));
    if let Some(off) = s_rpath {
        put_i64(&mut dynamic, 15); // DT_RPATH
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = s_runpath {
        put_i64(&mut dynamic, 29); // DT_RUNPATH
        put_u64(&mut dynamic, u64::from(off));
    }
    if with_dt_textrel {
        put_i64(&mut dynamic, 22); // DT_TEXTREL
        put_u64(&mut dynamic, 0);
    }
    if with_df_textrel {
        put_i64(&mut dynamic, 30); // DT_FLAGS
        put_u64(&mut dynamic, 0x4); // DF_TEXTREL
    }
    if with_dt_relr_tag {
        put_i64(&mut dynamic, 36); // DT_RELR
        put_u64(&mut dynamic, 0x2000);
        put_i64(&mut dynamic, 35); // DT_RELRSZ
        put_u64(&mut dynamic, 16);
    }
    put_i64(&mut dynamic, 0x6fff_fffb); // DT_FLAGS_1
    put_u64(&mut dynamic, 0x0800_0001); // DF_1_PIE | DF_1_NOW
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
    push_sym(&mut dynsym, s_base_sym);
    put_u16(&mut versym, 2);
    push_sym(&mut dynsym, s_canary);
    put_u16(&mut versym, 2);
    for off in extra_offs {
        push_sym(&mut dynsym, off);
        put_u16(&mut versym, 2);
    }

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
    put_u32(&mut verneed, s_glibc_tag);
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
fn textrel_policy_and_scan_outputs_across_all_five_formats_and_cli() {
    let clean_bytes = build_rich_elf(None, None, false, false, false, false, &[]);
    let textrel_bytes = build_rich_elf(None, None, false, false, true, false, &[]);
    let df_textrel_bytes = build_rich_elf(None, None, false, false, false, true, &[]);

    let clean = analyze_bytes(&clean_bytes).unwrap();
    let textrel = analyze_bytes(&textrel_bytes).unwrap();
    let df_textrel = analyze_bytes(&df_textrel_bytes).unwrap();
    assert!(!clean.has_textrel);
    assert!(textrel.has_textrel);
    assert!(df_textrel.has_textrel);

    // Scan formats surface has_textrel cleanly across all 5 formats
    let scan_text = render_scan(OutputFormat::Text, "app.elf", &textrel);
    assert!(scan_text.contains("textrel       : present (DT_TEXTREL/DF_TEXTREL)"));
    assert!(!render_scan(OutputFormat::Text, "app.elf", &clean).contains("textrel"));

    let scan_json = render_scan(OutputFormat::Json, "app.elf", &textrel);
    assert_valid_json(&scan_json);
    assert!(scan_json.contains("\"has_textrel\": true"));
    let clean_scan_json = render_scan(OutputFormat::Json, "app.elf", &clean);
    assert_valid_json(&clean_scan_json);
    assert!(clean_scan_json.contains("\"has_textrel\": false"));

    let scan_md = render_scan(OutputFormat::Markdown, "app.elf", &textrel);
    assert!(scan_md.contains("| Textrel | present (`DT_TEXTREL`/`DF_TEXTREL`) |"));

    let scan_sarif = render_scan(OutputFormat::Sarif, "app.elf", &textrel);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains("\"has_textrel\": true"));
    assert!(scan_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));

    let scan_gh = render_scan(OutputFormat::Github, "app.elf", &textrel);
    assert!(scan_gh.contains("textrel=present"));
    assert!(scan_gh.contains("::warning file=app.elf,title=bincompat text relocations::"));

    // Policy --forbid-textrel -> BC012 across all 5 formats
    let policy = Policy {
        forbid_textrel: true,
        ..Policy::default()
    };
    assert!(policy.evaluate(&clean).passed);
    let eval = policy.evaluate(&df_textrel);
    assert!(!eval.passed);
    assert_eq!(eval.violations, vec![Violation::ForbiddenTextrel]);

    let check_text = render_check(OutputFormat::Text, "app.elf", &df_textrel, &policy, &eval);
    assert!(check_text.contains("Policy Status: FAIL (rules: forbid-textrel, violations: 1)"));
    assert!(check_text.contains("[HARDENING] text relocations forbidden"));

    let check_json = render_check(OutputFormat::Json, "app.elf", &df_textrel, &policy, &eval);
    assert_valid_json(&check_json);
    assert!(check_json.contains("\"rule_id\": \"BC012\""));
    assert!(check_json.contains("\"kind\": \"forbidden_textrel\""));
    assert!(check_json.contains("\"has_textrel\": true"));

    let check_md = render_check(
        OutputFormat::Markdown,
        "app.elf",
        &df_textrel,
        &policy,
        &eval,
    );
    assert!(check_md.contains("| `BC012` |"));
    assert!(check_md.contains("`forbid-textrel`"));

    let check_sarif = render_check(OutputFormat::Sarif, "app.elf", &df_textrel, &policy, &eval);
    assert_valid_json(&check_sarif);
    assert!(check_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(check_sarif.contains("\"id\": \"BC012\", \"name\": \"ForbiddenTextrel\""));
    assert!(check_sarif.contains("\"ruleId\": \"BC012\", \"ruleIndex\": 11"));

    let check_gh = render_check(OutputFormat::Github, "app.elf", &df_textrel, &policy, &eval);
    assert!(check_gh.contains("::error file=app.elf,title=bincompat BC012::"));

    // CLI end-to-end --forbid-textrel
    let dir = std::env::temp_dir().join(format!("bincompat_textrel_cli_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let clean_path = dir.join("clean.elf");
    let textrel_path = dir.join("textrel.elf");
    fs::write(&clean_path, &clean_bytes).unwrap();
    fs::write(&textrel_path, &textrel_bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");
    let cli_pass = Command::new(bin)
        .args(["check", "--forbid-textrel"])
        .arg(&clean_path)
        .output()
        .unwrap();
    assert_eq!(cli_pass.status.code(), Some(0));

    let cli_fail = Command::new(bin)
        .args(["check", "--forbid-textrel", "--format=sarif"])
        .arg(&textrel_path)
        .output()
        .unwrap();
    assert_eq!(cli_fail.status.code(), Some(1));
    let cli_sarif = String::from_utf8(cli_fail.stdout).unwrap();
    assert_valid_json(&cli_sarif);
    assert!(cli_sarif.contains("\"ruleId\": \"BC012\", \"ruleIndex\": 11"));

    let check_help = Command::new(bin)
        .args(["check", "--help"])
        .output()
        .unwrap();
    assert_eq!(check_help.status.code(), Some(0));
    let help_str = String::from_utf8(check_help.stdout).unwrap();
    assert!(help_str.contains("--forbid-textrel"));
    assert!(help_str.contains("--all-symbols"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_detects_dt_relr_fortify_textrel_and_empty_cwd_search_paths() {
    // 1. DT_RELR dynamic tag without GLIBC_ABI_DT_RELR (and no duplicate when both are present)
    let base = analyze_bytes(&build_rich_elf(
        None,
        None,
        false,
        false,
        false,
        false,
        &["__memcpy_chk"],
    ))
    .unwrap();
    let dt_relr_only = analyze_bytes(&build_rich_elf(
        None,
        None,
        true,
        false,
        false,
        false,
        &["__memcpy_chk"],
    ))
    .unwrap();
    let dt_relr_and_tag = analyze_bytes(&build_rich_elf(
        None,
        None,
        true,
        true,
        false,
        false,
        &["__memcpy_chk"],
    ))
    .unwrap();

    let diff_relr_only = diff_analyses(&base, &dt_relr_only);
    assert!(!diff_relr_only.passed);
    assert_eq!(
        diff_relr_only.regressions,
        vec![DiffRegression::AddedAbiTag {
            library: "SHT_DYNAMIC".to_string(),
            tag: "DT_RELR".to_string(),
            symbols: Vec::new(),
        }]
    );
    let rev_relr_only = diff_analyses(&dt_relr_only, &base);
    assert!(rev_relr_only.passed);
    assert_eq!(
        rev_relr_only.improvements.removed_abi_tags,
        vec![("SHT_DYNAMIC".to_string(), "DT_RELR".to_string())]
    );

    let diff_both_relr = diff_analyses(&base, &dt_relr_and_tag);
    assert!(!diff_both_relr.passed);
    assert_eq!(
        diff_both_relr.regressions.len(),
        1,
        "must not emit duplicate DT_RELR when GLIBC_ABI_DT_RELR is already reported: {:?}",
        diff_both_relr.regressions
    );
    assert!(matches!(
        &diff_both_relr.regressions[0],
        DiffRegression::AddedAbiTag { tag, .. } if tag == "GLIBC_ABI_DT_RELR"
    ));
    let rev_both_relr = diff_analyses(&dt_relr_and_tag, &base);
    assert!(rev_both_relr.passed);
    assert_eq!(rev_both_relr.improvements.removed_abi_tags.len(), 1);
    assert_eq!(
        rev_both_relr.improvements.removed_abi_tags[0].1,
        "GLIBC_ABI_DT_RELR"
    );

    // 2. Fortify loss and textrel addition (plus reverse improvements)
    let regressed_hardening =
        analyze_bytes(&build_rich_elf(None, None, false, false, true, false, &[])).unwrap();
    let diff_hardening = diff_analyses(&base, &regressed_hardening);
    assert!(!diff_hardening.passed);
    assert!(diff_hardening
        .regressions
        .contains(&DiffRegression::HardeningRegressed {
            control: "fortify".to_string(),
            baseline: "present".to_string(),
            candidate: "absent".to_string(),
        }));
    assert!(diff_hardening
        .regressions
        .contains(&DiffRegression::HardeningRegressed {
            control: "textrel".to_string(),
            baseline: "absent".to_string(),
            candidate: "present".to_string(),
        }));

    let rev_hardening = diff_analyses(&regressed_hardening, &base);
    assert!(rev_hardening.passed);
    assert!(rev_hardening.improvements.hardening_improved.contains(&(
        "fortify".to_string(),
        "absent".to_string(),
        "present".to_string()
    )));
    assert!(rev_hardening.improvements.hardening_improved.contains(&(
        "textrel".to_string(),
        "present".to_string(),
        "absent".to_string()
    )));

    // 3. Empty-colon CWD segments and multi-entry splits in DT_RPATH / DT_RUNPATH
    let rp_origin = analyze_bytes(&build_rich_elf(
        None,
        Some("$ORIGIN/lib"),
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();
    let rp_leading_colon = analyze_bytes(&build_rich_elf(
        None,
        Some(":$ORIGIN/lib"),
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();
    let rp_trailing_colon = analyze_bytes(&build_rich_elf(
        None,
        Some("$ORIGIN/lib:"),
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();
    let rp_double_colon = analyze_bytes(&build_rich_elf(
        None,
        Some("$ORIGIN/lib::/opt/lib"),
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();
    let rp_empty_rpath = analyze_bytes(&build_rich_elf(
        Some(""),
        None,
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();
    let rp_none =
        analyze_bytes(&build_rich_elf(None, None, false, false, false, false, &[])).unwrap();
    let rp_multi = analyze_bytes(&build_rich_elf(
        None,
        Some("/opt/a:/opt/b"),
        false,
        false,
        false,
        false,
        &[],
    ))
    .unwrap();

    for cand in [&rp_leading_colon, &rp_trailing_colon] {
        let d = diff_analyses(&rp_origin, cand);
        assert!(!d.passed);
        assert_eq!(
            d.regressions,
            vec![DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "(empty/CWD)".to_string(),
            }]
        );
    }

    let d_double = diff_analyses(&rp_origin, &rp_double_colon);
    assert!(!d_double.passed);
    assert_eq!(
        d_double.regressions,
        vec![
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "(empty/CWD)".to_string(),
            },
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "/opt/lib".to_string(),
            },
        ]
    );

    let d_empty = diff_analyses(&rp_none, &rp_empty_rpath);
    assert!(!d_empty.passed);
    assert_eq!(
        d_empty.regressions,
        vec![DiffRegression::AddedRpath {
            kind: "DT_RPATH".to_string(),
            value: "(empty/CWD)".to_string(),
        }]
    );

    // Removing leading colon is reported as an improvement
    let d_removed_cwd = diff_analyses(&rp_leading_colon, &rp_origin);
    assert!(d_removed_cwd.passed);
    assert_eq!(
        d_removed_cwd.improvements.removed_rpath,
        vec![("DT_RUNPATH".to_string(), "(empty/CWD)".to_string())]
    );

    // (None, Some("/opt/a:/opt/b")) splits per entry consistently, and reverse removes both
    let d_multi_add = diff_analyses(&rp_none, &rp_multi);
    assert!(!d_multi_add.passed);
    assert_eq!(
        d_multi_add.regressions,
        vec![
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "/opt/a".to_string(),
            },
            DiffRegression::AddedRpath {
                kind: "DT_RUNPATH".to_string(),
                value: "/opt/b".to_string(),
            },
        ]
    );
    let d_multi_remove = diff_analyses(&rp_multi, &rp_none);
    assert!(d_multi_remove.passed);
    assert_eq!(
        d_multi_remove.improvements.removed_rpath,
        vec![
            ("DT_RUNPATH".to_string(), "/opt/a".to_string()),
            ("DT_RUNPATH".to_string(), "/opt/b".to_string()),
        ]
    );
}

#[test]
fn sarif_invocations_diff_baseline_property_and_check_all_symbols() {
    let many_syms = [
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
    let many_bytes = build_many_symbols_elf("GLIBC_2.36", &many_syms);
    let many_analysis = analyze_bytes(&many_bytes).unwrap();
    let base_bytes = build_rich_elf(None, None, false, false, false, false, &[]);
    let base_analysis = analyze_bytes(&base_bytes).unwrap();

    // 1. SARIF invocations & diff baseline properties across pass and fail paths
    let scan_sarif = render_scan(OutputFormat::Sarif, "./build/app.elf", &base_analysis);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));

    let mut rhel8 = Policy::default();
    rhel8.apply_distro_target("rhel-8").unwrap();

    let pass_eval = rhel8.evaluate(&base_analysis);
    let check_pass_sarif = render_check(
        OutputFormat::Sarif,
        "./build/app.elf",
        &base_analysis,
        &rhel8,
        &pass_eval,
    );
    assert_valid_json(&check_pass_sarif);
    assert!(check_pass_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(check_pass_sarif.contains("\"results\": []"));

    let fail_eval = rhel8.evaluate(&many_analysis);
    let check_fail_sarif = render_check(
        OutputFormat::Sarif,
        "./build/app.elf",
        &many_analysis,
        &rhel8,
        &fail_eval,
    );
    assert_valid_json(&check_fail_sarif);
    assert!(check_fail_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));

    let diff_pass = diff_analyses(&base_analysis, &base_analysis);
    let diff_pass_sarif = render_diff(
        OutputFormat::Sarif,
        "./releases/v1/my app.elf",
        "./releases/v2/my app.elf",
        &diff_pass,
    );
    assert_valid_json(&diff_pass_sarif);
    assert!(diff_pass_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(diff_pass_sarif.contains("\"command\": \"diff\""));
    assert!(diff_pass_sarif.contains("\"baseline\": \"./releases/v1/my app.elf\""));
    assert!(diff_pass_sarif.contains("\"baselineUri\": \"releases/v1/my%20app.elf\""));
    assert!(diff_pass_sarif.contains("\"candidate\": \"./releases/v2/my app.elf\""));

    let diff_fail = diff_analyses(&base_analysis, &many_analysis);
    let diff_fail_sarif = render_diff(
        OutputFormat::Sarif,
        "./releases/v1/base.elf",
        "./releases/v2/cand.elf",
        &diff_fail,
    );
    assert_valid_json(&diff_fail_sarif);
    assert!(diff_fail_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
    assert!(diff_fail_sarif.contains("\"baseline\": \"./releases/v1/base.elf\""));
    assert!(diff_fail_sarif.contains("\"baselineUri\": \"releases/v1/base.elf\""));
    assert!(diff_fail_sarif.contains("\"candidate\": \"./releases/v2/cand.elf\""));

    // 2. render_check_with_options + CLI `bincompat check --all-symbols` across all 5 formats
    for fmt in [
        OutputFormat::Text,
        OutputFormat::Json,
        OutputFormat::Markdown,
        OutputFormat::Sarif,
        OutputFormat::Github,
    ] {
        let truncated =
            render_check_with_options(fmt, "many.elf", &many_analysis, &rhel8, &fail_eval, false);
        let full =
            render_check_with_options(fmt, "many.elf", &many_analysis, &rhel8, &fail_eval, true);
        if matches!(fmt, OutputFormat::Json | OutputFormat::Sarif) {
            assert_valid_json(&truncated);
            assert_valid_json(&full);
        }
        assert!(
            truncated.contains("+10 more"),
            "expected truncated preview in {fmt:?}:\n{truncated}"
        );
        assert!(
            !full.contains(" more"),
            "unexpected truncation with all_symbols=true in {fmt:?}:\n{full}"
        );
        assert!(
            full.contains("sym_08"),
            "missing sym_08 in {fmt:?}:\n{full}"
        );
        assert!(
            full.contains("__fort08_chk"),
            "missing __fort08_chk in {fmt:?}:\n{full}"
        );
    }

    let dir = std::env::temp_dir().join(format!("bincompat_check_all_syms_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let many_path = dir.join("many.elf");
    fs::write(&many_path, &many_bytes).unwrap();
    let bin = env!("CARGO_BIN_EXE_bincompat");

    let cli_default = Command::new(bin)
        .args(["check", "--target=rhel-8", "--format=markdown"])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(cli_default.status.code(), Some(1));
    let cli_default_str = String::from_utf8(cli_default.stdout).unwrap();
    assert!(cli_default_str.contains("+10 more"));
    assert!(!cli_default_str.contains("sym_08"));

    let cli_all = Command::new(bin)
        .args([
            "check",
            "--target=rhel-8",
            "--format=markdown",
            "--all-symbols",
        ])
        .arg(&many_path)
        .output()
        .unwrap();
    assert_eq!(cli_all.status.code(), Some(1));
    let cli_all_str = String::from_utf8(cli_all.stdout).unwrap();
    assert!(!cli_all_str.contains(" more"));
    assert!(cli_all_str.contains("__fort08_chk"));
    assert!(cli_all_str.contains("sym_08"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_file_precedence_and_error_reporting() {
    let dir = std::env::temp_dir().join(format!("bincompat_cfg_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut spec_231 = default_spec();
    spec_231.glibc_tag = "GLIBC_2.31";
    spec_231.glibc_sym = "pthread_clockjoin_np";
    let elf_231 = dir.join("glibc231.elf");
    fs::write(&elf_231, build_elf(&spec_231)).unwrap();

    let mut spec_234 = default_spec();
    spec_234.glibc_tag = "GLIBC_2.34";
    spec_234.glibc_sym = "pthread_create";
    let elf_234 = dir.join("glibc234.elf");
    fs::write(&elf_234, build_elf(&spec_234)).unwrap();

    let elf_textrel = dir.join("textrel.elf");
    fs::write(
        &elf_textrel,
        build_rich_elf(None, None, false, false, true, false, &[]),
    )
    .unwrap();

    let cfg_path = dir.join("bincompat.toml");
    fs::write(
        &cfg_path,
        r#"
# Release gate policy
target = "rhel-8"
max_glibc = "2.31"
forbid_rpath = true
forbid_textrel = true
forbid_needed = [
  "libssl.so.1.1",
]

[max_versions]
CXXABI = "1.3.11"
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");

    // 1. Config override (max_glibc = 2.31) overrides config target (rhel-8 = 2.28)
    let pass_231 = Command::new(bin)
        .args(["check", "-c"])
        .arg(&cfg_path)
        .arg(&elf_231)
        .output()
        .unwrap();
    assert_eq!(pass_231.status.code(), Some(0));

    // 2. CLI explicit override (--max-glibc=2.28) overrides config max_glibc (2.31)
    let fail_override = Command::new(bin)
        .args([
            "check",
            &format!("--config={}", cfg_path.display()),
            "--max-glibc=2.28",
        ])
        .arg(&elf_231)
        .output()
        .unwrap();
    assert_eq!(fail_override.status.code(), Some(1));
    assert!(String::from_utf8(fail_override.stdout)
        .unwrap()
        .contains("exceeds max GLIBC 2.28"));

    // 3. glibc 2.34 fails config (max_glibc = 2.31), but passes when CLI overrides --target or --max-glibc
    let fail_234 = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .arg(&elf_234)
        .output()
        .unwrap();
    assert_eq!(fail_234.status.code(), Some(1));

    let pass_cli_target = Command::new(bin)
        .args([
            "check",
            &format!("--config={}", cfg_path.display()),
            "--target=al2023",
        ])
        .arg(&elf_234)
        .output()
        .unwrap();
    assert_eq!(pass_cli_target.status.code(), Some(0));

    let pass_cli_max = Command::new(bin)
        .args([
            "check",
            &format!("--config={}", cfg_path.display()),
            "--max-glibc=2.34",
        ])
        .arg(&elf_234)
        .output()
        .unwrap();
    assert_eq!(pass_cli_max.status.code(), Some(0));

    // 4. Config forbid_textrel enforces BC012 cleanly
    let fail_textrel = Command::new(bin)
        .args([
            "check",
            &format!("--config={}", cfg_path.display()),
            "--format=sarif",
        ])
        .arg(&elf_textrel)
        .output()
        .unwrap();
    assert_eq!(fail_textrel.status.code(), Some(1));
    let sarif_str = String::from_utf8(fail_textrel.stdout).unwrap();
    assert_valid_json(&sarif_str);
    assert!(sarif_str.contains("\"ruleId\": \"BC012\", \"ruleIndex\": 11"));

    // 5. Invalid config syntax returns exit 2 with filename and exact 1-based line number
    let bad_cfg = dir.join("broken.toml");
    fs::write(&bad_cfg, "target = \"rhel-8\"\n\nnot_a_real_key = true\n").unwrap();
    let bad_out = Command::new(bin)
        .args(["check", "-c"])
        .arg(&bad_cfg)
        .arg(&elf_231)
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("broken.toml"));
    assert!(stderr.contains("line 3: unknown config key 'not_a_real_key'"));

    let help = Command::new(bin)
        .args(["check", "--help"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8(help.stdout)
        .unwrap()
        .contains("-c, --config"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alpine_musl_target_and_expanded_distro_targets_output() {
    // 1. Static binary
    let mut static_ehdr = Vec::with_capacity(64);
    static_ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    static_ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut static_ehdr, 2); // ET_EXEC
    put_u16(&mut static_ehdr, 62);
    put_u32(&mut static_ehdr, 1);
    put_u64(&mut static_ehdr, 0x401000);
    put_u64(&mut static_ehdr, 0);
    put_u64(&mut static_ehdr, 0);
    put_u32(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 56);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 64);
    put_u16(&mut static_ehdr, 0);
    put_u16(&mut static_ehdr, 0);
    let static_analysis = analyze_bytes(&static_ehdr).unwrap();

    // 2. Dynamic musl binary (no GLIBC/GLIBCXX)
    let musl_bytes = build_minimal_dynamic_elf(
        Some("/lib/ld-musl-x86_64.so.1"),
        &["libc.musl-x86_64.so.1"],
        &[],
    );
    let musl_analysis = analyze_bytes(&musl_bytes).unwrap();

    // 3. Dynamic glibc binary & glibc DSO
    let glibc_bytes = build_elf(&default_spec());
    let glibc_analysis = analyze_bytes(&glibc_bytes).unwrap();
    let glibc_dso_bytes = build_minimal_dynamic_elf(None, &["libc.so.6"], &[]);
    let glibc_dso_analysis = analyze_bytes(&glibc_dso_bytes).unwrap();

    for spec in ["alpine", "musl", "alpine-linux"] {
        let mut policy = Policy::default();
        assert_eq!(policy.apply_distro_target(spec).unwrap(), "alpine");
        assert!(!policy.is_empty());

        assert!(policy.evaluate(&static_analysis).passed);
        assert!(policy.evaluate(&musl_analysis).passed);

        for bad in [&glibc_analysis, &glibc_dso_analysis] {
            let eval = policy.evaluate(bad);
            assert!(!eval.passed);
            assert!(eval.violations.iter().any(|v| matches!(
                v,
                Violation::IncompatibleLibc {
                    detected,
                    expected,
                    ..
                } if detected == "glibc" && expected == "musl"
            )));
        }
    }

    // Verify all 5 output formats for --target alpine failing on a glibc binary
    let mut alpine = Policy::default();
    alpine.apply_distro_target("alpine").unwrap();
    let fail_eval = alpine.evaluate(&glibc_analysis);

    let txt = render_check(
        OutputFormat::Text,
        "app.elf",
        &glibc_analysis,
        &alpine,
        &fail_eval,
    );
    assert!(txt.contains("target-libc=musl"));
    assert!(txt.contains("dynamic glibc binary"));
    assert!(txt.contains("incompatible with musl target"));

    let json = render_check(
        OutputFormat::Json,
        "app.elf",
        &glibc_analysis,
        &alpine,
        &fail_eval,
    );
    assert_valid_json(&json);
    assert!(json.contains("\"rule_id\": \"BC008\""));
    assert!(json.contains("\"detected\": \"glibc\", \"expected\": \"musl\""));

    let md = render_check(
        OutputFormat::Markdown,
        "app.elf",
        &glibc_analysis,
        &alpine,
        &fail_eval,
    );
    assert!(md.contains("| `BC008` |"));
    assert!(md.contains("`target-libc=musl`"));

    let sarif = render_check(
        OutputFormat::Sarif,
        "app.elf",
        &glibc_analysis,
        &alpine,
        &fail_eval,
    );
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"ruleId\": \"BC008\", \"ruleIndex\": 7"));
    assert!(sarif.contains("incompatible with musl target"));

    let gh = render_check(
        OutputFormat::Github,
        "app.elf",
        &glibc_analysis,
        &alpine,
        &fail_eval,
    );
    assert!(gh.contains("::error file=app.elf,title=bincompat BC008::"));
    assert!(gh.contains("incompatible with musl target"));

    // Verify CLI `bincompat targets` across text, json, markdown, github + CLI `--target` aliases
    let bin = env!("CARGO_BIN_EXE_bincompat");

    let t_text = Command::new(bin).args(["targets"]).output().unwrap();
    assert_eq!(t_text.status.code(), Some(0));
    let t_text_str = String::from_utf8(t_text.stdout).unwrap();
    for id in [
        "amazon-linux-2",
        "amazon-linux-2023",
        "fedora-42",
        "ubuntu-26.04",
        "--target alpine",
    ] {
        assert!(
            t_text_str.contains(id),
            "missing {id} in targets text:\n{t_text_str}"
        );
    }

    let t_json = Command::new(bin)
        .args(["targets", "--format=json"])
        .output()
        .unwrap();
    assert_eq!(t_json.status.code(), Some(0));
    let t_json_str = String::from_utf8(t_json.stdout).unwrap();
    assert_valid_json(&t_json_str);
    for needle in [
        "\"id\": \"amazon-linux-2\"",
        "\"id\": \"amazon-linux-2023\"",
        "\"id\": \"fedora-42\"",
        "\"id\": \"ubuntu-26.04\"",
        "\"musl_targets\": [\"alpine\", \"musl\", \"alpine-linux\"]",
    ] {
        assert!(
            t_json_str.contains(needle),
            "missing {needle} in targets json:\n{t_json_str}"
        );
    }

    let t_md = Command::new(bin)
        .args(["targets", "--format=markdown"])
        .output()
        .unwrap();
    assert_eq!(t_md.status.code(), Some(0));
    let t_md_str = String::from_utf8(t_md.stdout).unwrap();
    assert!(t_md_str.contains("| `amazon-linux-2` |"));
    assert!(t_md_str.contains("| `ubuntu-26.04` |"));
    assert!(t_md_str.contains("`--target alpine`"));

    let t_gh = Command::new(bin)
        .args(["targets", "--format=github"])
        .output()
        .unwrap();
    assert_eq!(t_gh.status.code(), Some(0));
    let t_gh_str = String::from_utf8(t_gh.stdout).unwrap();
    assert!(t_gh_str.contains("amazon-linux-2023"));
    assert!(t_gh_str.contains("alpine (musl)"));

    // CLI end-to-end --target alpine + new aliases
    let dir = std::env::temp_dir().join(format!("bincompat_alpine_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let static_path = dir.join("static.elf");
    let musl_path = dir.join("musl.elf");
    let glibc_path = dir.join("glibc.elf");
    fs::write(&static_path, &static_ehdr).unwrap();
    fs::write(&musl_path, &musl_bytes).unwrap();
    fs::write(&glibc_path, &glibc_bytes).unwrap();

    for path in [&static_path, &musl_path] {
        let ok = Command::new(bin)
            .args(["check", "--target=alpine"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(ok.status.code(), Some(0));
    }
    let fail = Command::new(bin)
        .args(["check", "--target=alpine"])
        .arg(&glibc_path)
        .output()
        .unwrap();
    assert_eq!(fail.status.code(), Some(1));

    for alias in [
        "al2023",
        "f42",
        "resolute",
        "manylinux_2_35",
        "manylinux_2_36",
    ] {
        let ok = Command::new(bin)
            .args(["check", &format!("--target={alias}")])
            .arg(&glibc_path)
            .output()
            .unwrap();
        assert_eq!(
            ok.status.code(),
            Some(0),
            "expected --target={alias} to pass on GLIBC_2.28 binary"
        );
    }

    // amazon-linux-2 (glibc 2.26) fails on GLIBC_2.28 binary
    let al2_fail = Command::new(bin)
        .args(["check", "--target=al2"])
        .arg(&glibc_path)
        .output()
        .unwrap();
    assert_eq!(al2_fail.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

fn build_gnu_prop_elf(
    e_machine: u16,
    x86_feature_bits: Option<u32>,
    x86_isa_bits: Option<u32>,
    aarch64_feature_bits: Option<u32>,
) -> Vec<u8> {
    let mut desc = Vec::new();
    if let Some(bits) = x86_feature_bits {
        put_u32(&mut desc, 0xc000_0002);
        put_u32(&mut desc, 4);
        put_u32(&mut desc, bits);
        put_u32(&mut desc, 0);
    }
    if let Some(bits) = x86_isa_bits {
        put_u32(&mut desc, 0xc000_8002);
        put_u32(&mut desc, 4);
        put_u32(&mut desc, bits);
        put_u32(&mut desc, 0);
    }
    if let Some(bits) = aarch64_feature_bits {
        put_u32(&mut desc, 0xc000_0000);
        put_u32(&mut desc, 4);
        put_u32(&mut desc, bits);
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
        put_u32(&mut elf, 5); // NT_GNU_PROPERTY_TYPE_0
        elf.extend_from_slice(b"GNU\0");
        elf.extend_from_slice(&desc);
        note_len = elf.len() as u64 - note_off;
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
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
        put_u32(&mut ph, 0x6474_e553); // PT_GNU_PROPERTY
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
}

#[test]
fn gnu_properties_policy_config_diff_and_all_five_formats() {
    let x86_cet_v2 = analyze_bytes(&build_gnu_prop_elf(62, Some(0x3), Some(0x3), None)).unwrap();
    let x86_ibt_only_v4 =
        analyze_bytes(&build_gnu_prop_elf(62, Some(0x1), Some(0xf), None)).unwrap();
    let x86_none = analyze_bytes(&build_gnu_prop_elf(62, None, None, None)).unwrap();
    let x86_v1 = analyze_bytes(&build_gnu_prop_elf(62, None, Some(0x1), None)).unwrap();
    let x86_v3 = analyze_bytes(&build_gnu_prop_elf(62, None, Some(0x7), None)).unwrap();
    let arm_bti_pac = analyze_bytes(&build_gnu_prop_elf(183, None, None, Some(0x3))).unwrap();
    let arm_none = analyze_bytes(&build_gnu_prop_elf(183, None, None, None)).unwrap();

    // 1. Policy evaluation: require_cet (x86-64 only), require_bti/pac (aarch64 only), max_x86_isa
    let cfg = parse_policy_config(
        "require_cet = true\nrequire_bti = true\nrequire_pac = true\nmax_x86_isa = \"v2\"\n",
    )
    .unwrap();
    let mut policy = Policy::default();
    cfg.apply_to_policy(&mut policy, true).unwrap();
    assert!(!policy.is_empty());

    // x86-64 with IBT+SHSTK and v2 passes (BTI/PAC ignored on x86-64)
    assert!(policy.evaluate(&x86_cet_v2).passed);
    // AArch64 with BTI+PAC passes (CET ignored on aarch64)
    assert!(policy.evaluate(&arm_bti_pac).passed);

    // x86-64 with IBT-only + v4 fails with MissingCet (BC013) and X86IsaNoteExceeded (BC016)
    let x86_fail = policy.evaluate(&x86_ibt_only_v4);
    assert!(!x86_fail.passed);
    assert_eq!(
        x86_fail.violations,
        vec![
            Violation::MissingCet,
            Violation::X86IsaNoteExceeded { found: 4, max: 2 },
        ]
    );

    // AArch64 without BTI/PAC fails with MissingBti (BC014) and MissingPac (BC015)
    let arm_fail = policy.evaluate(&arm_none);
    assert!(!arm_fail.passed);
    assert_eq!(
        arm_fail.violations,
        vec![Violation::MissingBti, Violation::MissingPac]
    );

    // 2. Scan reports across all 5 formats (single and batch)
    let scan_txt = render_scan(OutputFormat::Text, "x86_cet.elf", &x86_cet_v2);
    assert!(scan_txt.contains("gnu-property  : CET=IBT+SHSTK, x86-64-v2"));
    let scan_md = render_scan(OutputFormat::Markdown, "x86_cet.elf", &x86_cet_v2);
    assert!(scan_md.contains("| GNU Property | `CET=IBT+SHSTK, x86-64-v2` |"));
    let scan_json = render_scan(OutputFormat::Json, "x86_cet.elf", &x86_cet_v2);
    assert_valid_json(&scan_json);
    assert!(scan_json.contains("\"gnu_properties\": {\"cet_ibt\": true, \"cet_shstk\": true, \"aarch64_bti\": false, \"aarch64_pac\": false, \"x86_isa_needed\": 3, \"x86_isa_level\": 2}"));
    let scan_sarif = render_scan(OutputFormat::Sarif, "x86_cet.elf", &x86_cet_v2);
    assert_valid_json(&scan_sarif);
    assert!(scan_sarif.contains("\"gnu_properties\": {\"cet_ibt\": true, \"cet_shstk\": true, \"aarch64_bti\": false, \"aarch64_pac\": false, \"x86_isa_needed\": 3, \"x86_isa_level\": 2}"));
    let scan_gh = render_scan(OutputFormat::Github, "x86_cet.elf", &x86_cet_v2);
    assert!(scan_gh.contains("gnu-property=CET=IBT+SHSTK, x86-64-v2"));

    let batch_entries = vec![
        BatchScanEntry {
            path: "x86_cet.elf".to_string(),
            analysis: x86_cet_v2.clone(),
        },
        BatchScanEntry {
            path: "arm_bti_pac.elf".to_string(),
            analysis: arm_bti_pac.clone(),
        },
    ];
    let batch_txt = render_batch_scan(OutputFormat::Text, &batch_entries, 0);
    assert!(batch_txt.contains("CET=IBT+SHSTK, x86-64-v2"));
    assert!(batch_txt.contains("BTI=yes, PAC=yes"));
    let batch_md = render_batch_scan(OutputFormat::Markdown, &batch_entries, 0);
    assert!(batch_md.contains("CET=IBT+SHSTK, x86-64-v2"));
    assert!(batch_md.contains("BTI=yes, PAC=yes"));
    let batch_json = render_batch_scan(OutputFormat::Json, &batch_entries, 0);
    assert_valid_json(&batch_json);
    assert!(batch_json.contains("\"aarch64_bti\": true, \"aarch64_pac\": true"));
    let batch_sarif = render_batch_scan(OutputFormat::Sarif, &batch_entries, 0);
    assert_valid_json(&batch_sarif);
    assert!(batch_sarif.contains("\"aarch64_bti\": true, \"aarch64_pac\": true"));
    let batch_gh = render_batch_scan(OutputFormat::Github, &batch_entries, 0);
    assert!(batch_gh.contains("gnu-property=BTI=yes, PAC=yes"));

    // 3. Check reports for BC013..BC016 across all 5 formats
    for (label, analysis, eval, expected_rules, expected_kinds) in [
        (
            "x86_bad.elf",
            &x86_ibt_only_v4,
            &x86_fail,
            &[("BC013", 12usize), ("BC016", 15usize)][..],
            &["missing_cet", "x86_isa_note_exceeded"][..],
        ),
        (
            "arm_bad.elf",
            &arm_none,
            &arm_fail,
            &[("BC014", 13usize), ("BC015", 14usize)][..],
            &["missing_bti", "missing_pac"][..],
        ),
    ] {
        let txt = render_check(OutputFormat::Text, label, analysis, &policy, eval);
        assert!(txt.contains("Policy Status: FAIL"));
        assert!(txt.contains("require-cet"));
        assert!(txt.contains("max-x86-isa=v2"));

        let md = render_check(OutputFormat::Markdown, label, analysis, &policy, eval);
        let json = render_check(OutputFormat::Json, label, analysis, &policy, eval);
        let sarif = render_check(OutputFormat::Sarif, label, analysis, &policy, eval);
        let gh = render_check(OutputFormat::Github, label, analysis, &policy, eval);
        assert_valid_json(&json);
        assert_valid_json(&sarif);

        for (rule_id, rule_idx) in expected_rules {
            assert!(md.contains(&format!("`{rule_id}`")));
            assert!(json.contains(&format!("\"rule_id\": \"{rule_id}\"")));
            assert!(sarif.contains(&format!(
                "\"ruleId\": \"{rule_id}\", \"ruleIndex\": {rule_idx}"
            )));
            assert!(gh.contains(&format!("title=bincompat {rule_id}")));
        }
        for kind in expected_kinds {
            assert!(json.contains(&format!("\"kind\": \"{kind}\"")));
        }
    }

    // 4. Diff regressions (BC105 CET/BTI/PAC + BC107 ISA bump) & improvements across all 5 formats
    let reg_x86 = diff_analyses(&x86_cet_v2, &x86_ibt_only_v4);
    assert!(!reg_x86.passed);
    assert_eq!(
        reg_x86.regressions,
        vec![
            DiffRegression::HardeningRegressed {
                control: "cet-shstk".to_string(),
                baseline: "present".to_string(),
                candidate: "absent".to_string(),
            },
            DiffRegression::X86IsaNoteBumped {
                before: Some(2),
                after: 4,
            },
        ]
    );

    let imp_x86 = diff_analyses(&x86_ibt_only_v4, &x86_cet_v2);
    assert!(imp_x86.passed);
    assert_eq!(
        imp_x86.improvements.hardening_improved,
        vec![(
            "cet-shstk".to_string(),
            "absent".to_string(),
            "present".to_string(),
        )]
    );
    assert_eq!(
        imp_x86.improvements.lowered_x86_isa_note,
        Some((4, Some(2)))
    );

    // None -> v1 baseline is neutral; None -> v3 is BC107; v3 -> None is improvement
    assert!(diff_analyses(&x86_none, &x86_v1).passed);
    let none_to_v3 = diff_analyses(&x86_none, &x86_v3);
    assert!(!none_to_v3.passed);
    assert_eq!(
        none_to_v3.regressions,
        vec![DiffRegression::X86IsaNoteBumped {
            before: None,
            after: 3,
        }]
    );
    let v3_to_none = diff_analyses(&x86_v3, &x86_none);
    assert!(v3_to_none.passed);
    assert_eq!(
        v3_to_none.improvements.lowered_x86_isa_note,
        Some((3, None))
    );

    // ARM64 BTI & PAC diff regressions and improvements
    let reg_arm = diff_analyses(&arm_bti_pac, &arm_none);
    assert!(!reg_arm.passed);
    assert_eq!(
        reg_arm.regressions,
        vec![
            DiffRegression::HardeningRegressed {
                control: "aarch64-bti".to_string(),
                baseline: "present".to_string(),
                candidate: "absent".to_string(),
            },
            DiffRegression::HardeningRegressed {
                control: "aarch64-pac".to_string(),
                baseline: "present".to_string(),
                candidate: "absent".to_string(),
            },
        ]
    );
    let imp_arm = diff_analyses(&arm_none, &arm_bti_pac);
    assert!(imp_arm.passed);
    assert_eq!(imp_arm.improvements.hardening_improved.len(), 2);

    // Render diff regressions & improvements across all 5 formats
    let diff_txt = render_diff(OutputFormat::Text, "base.elf", "cand.elf", &reg_x86);
    assert!(diff_txt.contains("cet-shstk regressed (present -> absent)"));
    assert!(diff_txt
        .contains("[ISA] GNU_PROPERTY_X86_ISA_1_NEEDED level increased (x86-64-v2 -> x86-64-v4)"));

    let diff_md = render_diff(OutputFormat::Markdown, "base.elf", "cand.elf", &reg_x86);
    assert!(diff_md.contains("`BC105`"));
    assert!(diff_md.contains("`BC107`"));

    let diff_json = render_diff(OutputFormat::Json, "base.elf", "cand.elf", &reg_x86);
    assert_valid_json(&diff_json);
    assert!(diff_json.contains("\"rule_id\": \"BC105\""));
    assert!(diff_json.contains("\"rule_id\": \"BC107\""));
    assert!(diff_json.contains("\"kind\": \"x86_isa_note_bumped\", \"before\": 2, \"after\": 4"));
    assert!(diff_json.contains("\"lowered_x86_isa_note\": null"));

    let diff_sarif = render_diff(OutputFormat::Sarif, "base.elf", "cand.elf", &reg_x86);
    assert_valid_json(&diff_sarif);
    assert!(diff_sarif.contains("\"id\": \"BC107\""));
    assert!(diff_sarif.contains("\"ruleId\": \"BC105\", \"ruleIndex\": 4"));
    assert!(diff_sarif.contains("\"ruleId\": \"BC107\", \"ruleIndex\": 6"));

    let diff_gh = render_diff(OutputFormat::Github, "base.elf", "cand.elf", &reg_x86);
    assert!(diff_gh.contains("title=bincompat BC105"));
    assert!(diff_gh.contains("title=bincompat BC107"));

    // Improvements rendering (Text, Markdown, JSON)
    let imp_txt = render_diff(OutputFormat::Text, "cand.elf", "base.elf", &imp_x86);
    assert!(imp_txt
        .contains("[ISA] GNU_PROPERTY_X86_ISA_1_NEEDED level lowered (x86-64-v4 -> x86-64-v2)"));
    let imp_md = render_diff(OutputFormat::Markdown, "cand.elf", "base.elf", &imp_x86);
    assert!(imp_md
        .contains("Lowered `GNU_PROPERTY_X86_ISA_1_NEEDED` level: `x86-64-v4` -> `x86-64-v2`"));
    let imp_json = render_diff(OutputFormat::Json, "cand.elf", "base.elf", &imp_x86);
    assert_valid_json(&imp_json);
    assert!(imp_json.contains("\"lowered_x86_isa_note\": {\"baseline\": 4, \"candidate\": 2}"));
}

fn build_versioned_symbols_elf(
    verneed_tags: &[(&str, u16)],
    dynsyms: &[(&str, bool, u16)],
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let tag_offs: Vec<(u32, u16)> = verneed_tags
        .iter()
        .map(|(tag, idx)| (dynstr.push(tag), *idx))
        .collect();
    let sym_offs: Vec<(u32, bool, u16)> = dynsyms
        .iter()
        .map(|(name, is_weak, vidx)| (dynstr.push(name), *is_weak, *vidx))
        .collect();

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1); // DT_NEEDED
    put_u64(&mut dynamic, u64::from(s_libc));
    put_i64(&mut dynamic, 0x6fff_fffb);
    put_u64(&mut dynamic, 0x0800_0001);
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);
    for (name_off, is_weak, vidx) in sym_offs {
        let bind: u8 = if is_weak { 2 } else { 1 };
        put_u32(&mut dynsym, name_off);
        dynsym.push((bind << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, vidx);
    }

    let mut verneed = Vec::new();
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, u16::try_from(tag_offs.len()).unwrap());
    put_u32(&mut verneed, s_libc);
    put_u32(&mut verneed, 16);
    put_u32(&mut verneed, 0);
    for (i, (tag_off, vidx)) in tag_offs.iter().enumerate() {
        let next = if i + 1 < tag_offs.len() { 16u32 } else { 0u32 };
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, *vidx);
        put_u32(&mut verneed, *tag_off);
        put_u32(&mut verneed, next);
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
fn symbol_suppressions_weak_scoped_non_abi_and_all_five_formats() {
    let weak_only = analyze_bytes(&build_versioned_symbols_elf(
        &[("GLIBC_2.28", 2), ("GLIBC_2.36", 3)],
        &[("fcntl64", false, 2), ("arc4random", true, 3)],
    ))
    .unwrap();
    let mixed = analyze_bytes(&build_versioned_symbols_elf(
        &[("GLIBC_2.36", 2)],
        &[("arc4random", true, 2), ("pidfd_open", false, 2)],
    ))
    .unwrap();
    let multi_tag = analyze_bytes(&build_versioned_symbols_elf(
        &[("GLIBC_2.36", 2), ("GLIBC_2.38", 3)],
        &[("arc4random", false, 2), ("arc4random", false, 3)],
    ))
    .unwrap();
    let with_relr = analyze_bytes(&build_versioned_symbols_elf(
        &[("GLIBC_2.36", 2), ("GLIBC_ABI_DT_RELR", 3)],
        &[("arc4random", true, 2)],
    ))
    .unwrap();

    // 1. Weak-only requirement fails by default, passes with ignore_weak_symbols = true
    let mut base_policy = Policy::default();
    base_policy.apply_distro_target("rhel-8").unwrap();
    assert!(!base_policy.evaluate(&weak_only).passed);

    let mut weak_policy = base_policy.clone();
    weak_policy.ignore_weak_symbols = true;
    let weak_pass = weak_policy.evaluate(&weak_only);
    assert!(weak_pass.passed);
    assert!(weak_pass.violations.is_empty());
    assert_eq!(weak_pass.suppressed_symbols, vec!["arc4random@GLIBC_2.36"]);

    // 2. Mixed weak + strong requirement suppresses only the weak symbol and still fails on strong
    let mixed_eval = weak_policy.evaluate(&mixed);
    assert!(!mixed_eval.passed);
    assert_eq!(mixed_eval.suppressed_symbols, vec!["arc4random@GLIBC_2.36"]);
    assert_eq!(mixed_eval.violations.len(), 1);
    match &mixed_eval.violations[0] {
        Violation::VersionExceeded { symbols, .. } => {
            assert_eq!(symbols.len(), 1);
            assert_eq!(symbols[0].name, "pidfd_open");
        }
        other => panic!("expected VersionExceeded, got {other:?}"),
    }

    // 3. Version-scoped sym@TAG vs bare sym matching
    let mut scoped_policy = base_policy.clone();
    scoped_policy
        .allow_symbols
        .insert("arc4random@GLIBC_2.36".to_string());
    let scoped_eval = scoped_policy.evaluate(&multi_tag);
    assert!(!scoped_eval.passed);
    assert_eq!(
        scoped_eval.suppressed_symbols,
        vec!["arc4random@GLIBC_2.36"]
    );
    assert_eq!(scoped_eval.violations.len(), 1);
    match &scoped_eval.violations[0] {
        Violation::VersionExceeded { raw_tag, .. } => assert_eq!(raw_tag, "GLIBC_2.38"),
        other => panic!("expected GLIBC_2.38 VersionExceeded, got {other:?}"),
    }

    let mut bare_policy = base_policy.clone();
    bare_policy.allow_symbols.insert("arc4random".to_string());
    let bare_eval = bare_policy.evaluate(&multi_tag);
    assert!(bare_eval.passed);
    assert_eq!(
        bare_eval.suppressed_symbols,
        vec!["arc4random@GLIBC_2.36", "arc4random@GLIBC_2.38"]
    );

    // 4. Zero-symbol ABI tags (GLIBC_ABI_DT_RELR) are NEVER suppressed even by wildcards
    let mut wildcard_policy = base_policy.clone();
    wildcard_policy.ignore_weak_symbols = true;
    wildcard_policy.allow_symbols.insert("*".to_string());
    wildcard_policy.allow_symbols.insert("*@*".to_string());
    let relr_eval = wildcard_policy.evaluate(&with_relr);
    assert!(!relr_eval.passed);
    assert_eq!(relr_eval.suppressed_symbols, vec!["arc4random@GLIBC_2.36"]);
    assert_eq!(
        relr_eval.violations,
        vec![Violation::ForbiddenAbiTag {
            library: "libc.so.6".to_string(),
            tag: "GLIBC_ABI_DT_RELR".to_string(),
            symbols: Vec::new(),
        }]
    );

    // 5. Render suppressed symbols across all 5 formats (both PASS and FAIL)
    let pass_txt = render_check(
        OutputFormat::Text,
        "weak.elf",
        &weak_only,
        &weak_policy,
        &weak_pass,
    );
    assert!(pass_txt.contains("Policy Status: PASS"));
    assert!(pass_txt.contains("suppressed: 1"));
    assert!(pass_txt.contains("Suppressed Symbols (1):"));
    assert!(pass_txt.contains("  - arc4random@GLIBC_2.36"));

    let pass_md = render_check(
        OutputFormat::Markdown,
        "weak.elf",
        &weak_only,
        &weak_policy,
        &weak_pass,
    );
    assert!(pass_md.contains("### Policy Status: PASS"));
    assert!(pass_md.contains("### Suppressed Symbols (1)"));
    assert!(pass_md.contains("- `arc4random@GLIBC_2.36`"));

    let pass_json = render_check(
        OutputFormat::Json,
        "weak.elf",
        &weak_only,
        &weak_policy,
        &weak_pass,
    );
    assert_valid_json(&pass_json);
    assert!(pass_json.contains("\"passed\": true"));
    assert!(pass_json.contains("\"suppressed_symbols\": [\"arc4random@GLIBC_2.36\"]"));

    let pass_sarif = render_check(
        OutputFormat::Sarif,
        "weak.elf",
        &weak_only,
        &weak_policy,
        &weak_pass,
    );
    assert_valid_json(&pass_sarif);
    assert!(pass_sarif.contains("\"results\": []"));
    assert!(pass_sarif.contains("\"suppressedSymbols\": [\"arc4random@GLIBC_2.36\"]"));

    let pass_gh = render_check(
        OutputFormat::Github,
        "weak.elf",
        &weak_only,
        &weak_policy,
        &weak_pass,
    );
    assert!(pass_gh.contains("1 suppressed symbol(s)"));

    // FAIL with partial suppression
    let fail_txt = render_check(
        OutputFormat::Text,
        "mixed.elf",
        &mixed,
        &weak_policy,
        &mixed_eval,
    );
    assert!(fail_txt.contains("Policy Status: FAIL"));
    assert!(fail_txt.contains("suppressed: 1"));
    assert!(fail_txt.contains("pidfd_open@GLIBC_2.36"));
    assert!(fail_txt.contains("Suppressed Symbols (1):"));

    let fail_json = render_check(
        OutputFormat::Json,
        "mixed.elf",
        &mixed,
        &weak_policy,
        &mixed_eval,
    );
    assert_valid_json(&fail_json);
    assert!(fail_json.contains("\"passed\": false"));
    assert!(fail_json.contains("\"suppressed_symbols\": [\"arc4random@GLIBC_2.36\"]"));
    assert!(fail_json.contains("pidfd_open"));

    let fail_sarif = render_check(
        OutputFormat::Sarif,
        "mixed.elf",
        &mixed,
        &weak_policy,
        &mixed_eval,
    );
    assert_valid_json(&fail_sarif);
    assert!(fail_sarif.contains("\"ruleId\": \"BC001\""));
    assert!(fail_sarif.contains("\"suppressedSymbols\": [\"arc4random@GLIBC_2.36\"]"));
}

#[test]
fn diff_options_ignore_needed_rpath_interp_and_hardening_individually_and_combined() {
    let build_rich_elf = |e_type: u16,
                          interp: &str,
                          needed: &[&str],
                          runpath: Option<&str>,
                          glibc_tag: &str,
                          full_relro: bool,
                          nx_enabled: bool,
                          has_canary: bool,
                          cet_bits: u32,
                          isa_bits: u32|
     -> Vec<u8> {
        let mut dynstr = StrTab::new();
        let needed_offs: Vec<u32> = needed.iter().map(|n| dynstr.push(n)).collect();
        let rp_off = runpath.map(|r| dynstr.push(r));
        let s_libc = needed_offs[0];
        let s_tag = dynstr.push(glibc_tag);
        let s_sym = dynstr.push("target_sym");
        let s_canary = has_canary.then(|| dynstr.push("__stack_chk_fail"));

        let mut dynamic = Vec::new();
        for off in &needed_offs {
            put_i64(&mut dynamic, 1); // DT_NEEDED
            put_u64(&mut dynamic, u64::from(*off));
        }
        if let Some(rp) = rp_off {
            put_i64(&mut dynamic, 29); // DT_RUNPATH
            put_u64(&mut dynamic, u64::from(rp));
        }
        let mut flags_1 = 0u64;
        if e_type == 3 {
            flags_1 |= 0x0800_0000; // DF_1_PIE
        }
        if full_relro {
            flags_1 |= 0x1; // DF_1_NOW
        }
        if flags_1 != 0 {
            put_i64(&mut dynamic, 0x6fff_fffb);
            put_u64(&mut dynamic, flags_1);
        }
        put_i64(&mut dynamic, 0);
        put_u64(&mut dynamic, 0);

        let mut dynsym = Vec::new();
        let mut versym = Vec::new();
        dynsym.extend_from_slice(&[0u8; 24]);
        put_u16(&mut versym, 0);
        for name in std::iter::once(s_sym).chain(s_canary) {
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

        let mut desc = Vec::new();
        if cet_bits != 0 {
            put_u32(&mut desc, 0xc000_0002);
            put_u32(&mut desc, 4);
            put_u32(&mut desc, cet_bits);
            put_u32(&mut desc, 0);
        }
        if isa_bits != 0 {
            put_u32(&mut desc, 0xc000_8002);
            put_u32(&mut desc, 4);
            put_u32(&mut desc, isa_bits);
            put_u32(&mut desc, 0);
        }
        let mut note = Vec::new();
        if !desc.is_empty() {
            put_u32(&mut note, 4);
            put_u32(&mut note, u32::try_from(desc.len()).unwrap());
            put_u32(&mut note, 5);
            note.extend_from_slice(b"GNU\0");
            note.extend_from_slice(&desc);
        }

        let mut interp_bytes = interp.as_bytes().to_vec();
        interp_bytes.push(0);

        let ph_count: usize = 2 + usize::from(full_relro) + usize::from(!note.is_empty());
        let mut elf = vec![0u8; 64 + ph_count * 56];

        let interp_off = elf.len() as u64;
        elf.extend_from_slice(&interp_bytes);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        let note_off = elf.len() as u64;
        elf.extend_from_slice(&note);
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
        put_u16(&mut ehdr, e_type);
        put_u16(&mut ehdr, 62);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, 64);
        put_u64(&mut ehdr, shoff);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, u16::try_from(ph_count).unwrap());
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 6);
        put_u16(&mut ehdr, 0);
        elf[0..64].copy_from_slice(&ehdr);

        let mut slot = 0usize;
        let mut write_phdr = |p_type: u32, p_flags: u32, off: u64, filesz: u64| {
            let mut ph = Vec::with_capacity(56);
            put_u32(&mut ph, p_type);
            put_u32(&mut ph, p_flags);
            put_u64(&mut ph, off);
            put_u64(&mut ph, off);
            put_u64(&mut ph, off);
            put_u64(&mut ph, filesz);
            put_u64(&mut ph, filesz);
            put_u64(&mut ph, 8);
            let start = 64 + slot * 56;
            elf[start..start + 56].copy_from_slice(&ph);
            slot += 1;
        };
        write_phdr(3, 4, interp_off, interp_bytes.len() as u64);
        write_phdr(0x6474_e551, if nx_enabled { 6 } else { 7 }, 0, 0);
        if full_relro {
            write_phdr(0x6474_e552, 4, 0, 0);
        }
        if !note.is_empty() {
            write_phdr(0x6474_e553, 4, note_off, note.len() as u64);
        }
        elf
    };

    let base_bytes = build_rich_elf(
        3,
        "/lib64/ld-linux-x86-64.so.2",
        &["libc.so.6"],
        None,
        "GLIBC_2.28",
        true,
        true,
        true,
        0x3,
        0x3,
    );
    let cand_same_ver_bytes = build_rich_elf(
        2,
        "/lib/ld-musl-x86_64.so.1",
        &["libc.so.6", "libssl.so.3"],
        Some("/tmp/dev"),
        "GLIBC_2.28",
        false,
        false,
        false,
        0x0,
        0xf,
    );
    let cand_bumped_ver_bytes = build_rich_elf(
        2,
        "/lib/ld-musl-x86_64.so.1",
        &["libc.so.6", "libssl.so.3"],
        Some("/tmp/dev"),
        "GLIBC_2.38",
        false,
        false,
        false,
        0x0,
        0xf,
    );

    let base = analyze_bytes(&base_bytes).unwrap();
    let cand_same = analyze_bytes(&cand_same_ver_bytes).unwrap();
    let cand_bumped = analyze_bytes(&cand_bumped_ver_bytes).unwrap();

    // Default diff reports all categories
    let default_diff = diff_analyses(&base, &cand_same);
    assert!(!default_diff.passed);
    assert!(default_diff
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedNeeded { .. })));
    assert!(default_diff
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedRpath { .. })));
    assert!(default_diff
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::InterpreterChanged { .. })));
    assert!(default_diff
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::HardeningRegressed { .. })));
    assert!(default_diff
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::X86IsaNoteBumped { .. })));

    // Each individual flag suppresses ONLY its category
    let no_needed = diff_analyses_with_options(
        &base,
        &cand_same,
        DiffOptions {
            ignore_needed: true,
            ..DiffOptions::default()
        },
    );
    assert!(!no_needed.passed);
    assert!(!no_needed
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedNeeded { .. })));
    assert!(no_needed
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedRpath { .. })));

    let no_rpath = diff_analyses_with_options(
        &base,
        &cand_same,
        DiffOptions {
            ignore_rpath: true,
            ..DiffOptions::default()
        },
    );
    assert!(!no_rpath.passed);
    assert!(!no_rpath
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedRpath { .. })));
    assert!(no_rpath
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::InterpreterChanged { .. })));

    let no_interp = diff_analyses_with_options(
        &base,
        &cand_same,
        DiffOptions {
            ignore_interp: true,
            ..DiffOptions::default()
        },
    );
    assert!(!no_interp.passed);
    assert!(!no_interp
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::InterpreterChanged { .. })));
    assert!(no_interp
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::HardeningRegressed { .. })));

    let no_hardening = diff_analyses_with_options(
        &base,
        &cand_same,
        DiffOptions {
            ignore_hardening: true,
            ..DiffOptions::default()
        },
    );
    assert!(!no_hardening.passed);
    assert!(!no_hardening
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::HardeningRegressed { .. })));
    assert!(!no_hardening
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::X86IsaNoteBumped { .. })));
    assert!(no_hardening
        .regressions
        .iter()
        .any(|r| matches!(r, DiffRegression::AddedNeeded { .. })));

    // All 4 ignore flags combined: passes when no version bump exists, still fails on GLIBC bump
    let all_ignored = DiffOptions {
        ignore_needed: true,
        ignore_rpath: true,
        ignore_interp: true,
        ignore_hardening: true,
        ..DiffOptions::default()
    };
    let pass_all = diff_analyses_with_options(&base, &cand_same, all_ignored);
    assert!(pass_all.passed);
    assert!(pass_all.regressions.is_empty());

    let fail_version = diff_analyses_with_options(&base, &cand_bumped, all_ignored);
    assert!(!fail_version.passed);
    assert_eq!(fail_version.regressions.len(), 1);
    assert!(matches!(
        fail_version.regressions[0],
        DiffRegression::VersionBumped { .. }
    ));

    // CLI single-file diff honors --ignore-* exit codes
    let dir = std::env::temp_dir().join(format!("bincompat_diff_opts_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let p_base = dir.join("base.elf");
    let p_same = dir.join("cand_same.elf");
    let p_bumped = dir.join("cand_bumped.elf");
    fs::write(&p_base, &base_bytes).unwrap();
    fs::write(&p_same, &cand_same_ver_bytes).unwrap();
    fs::write(&p_bumped, &cand_bumped_ver_bytes).unwrap();

    let bin = env!("CARGO_BIN_EXE_bincompat");
    let cli_pass = Command::new(bin)
        .args([
            "diff",
            "--ignore-needed",
            "--ignore-rpath",
            "--ignore-interp",
            "--ignore-hardening",
        ])
        .arg(&p_base)
        .arg(&p_same)
        .output()
        .unwrap();
    assert_eq!(cli_pass.status.code(), Some(0));

    let cli_fail_ver = Command::new(bin)
        .args([
            "diff",
            "--ignore-needed",
            "--ignore-rpath",
            "--ignore-interp",
            "--ignore-hardening",
            "--format=sarif",
        ])
        .arg(&p_base)
        .arg(&p_bumped)
        .output()
        .unwrap();
    assert_eq!(cli_fail_ver.status.code(), Some(1));
    let sarif = String::from_utf8(cli_fail_ver.stdout).unwrap();
    assert_valid_json(&sarif);
    assert!(sarif.contains("\"ruleId\": \"BC102\""));
    assert!(!sarif.contains("\"ruleId\": \"BC101\""));
    assert!(!sarif.contains("\"ruleId\": \"BC104\""));
    assert!(!sarif.contains("\"ruleId\": \"BC105\""));
    assert!(!sarif.contains("\"ruleId\": \"BC106\""));
    assert!(!sarif.contains("\"ruleId\": \"BC107\""));

    let _ = fs::remove_dir_all(&dir);
}

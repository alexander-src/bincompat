#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    analyze_bytes, diff_analyses, render_batch_diff, render_diff, render_explain_list,
    render_targets, supported_target_ids, target_aliases, BatchDiffEntry, BatchDiffReport,
    OutputFormat,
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

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat-r8p3-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let bytes = input.as_bytes();
    let mut rows = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let mut row = Vec::new();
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
                assert!(closed, "unterminated quoted CSV field in:\n{input}");
                if i < bytes.len() {
                    assert!(matches!(bytes[i], b',' | b'\n' | b'\r'));
                }
            } else {
                while i < bytes.len() && !matches!(bytes[i], b',' | b'\n' | b'\r') {
                    assert_ne!(bytes[i], b'"', "unescaped quote inside CSV field:\n{input}");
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
    rows
}

fn validate_strict_json(input: &str) -> Result<(), String> {
    struct Parser<'a> {
        src: &'a [u8],
        pos: usize,
    }
    impl<'a> Parser<'a> {
        fn ws(&mut self) {
            while self.pos < self.src.len()
                && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }
        fn val(&mut self, depth: usize) -> Result<(), String> {
            if depth > 64 {
                return Err("depth exceeded".to_string());
            }
            self.ws();
            if self.pos >= self.src.len() {
                return Err("eof".to_string());
            }
            match self.src[self.pos] {
                b'{' => {
                    self.pos += 1;
                    self.ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b'}' {
                        self.pos += 1;
                        return Ok(());
                    }
                    loop {
                        self.ws();
                        self.string()?;
                        self.ws();
                        if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                            return Err("expected ':'".to_string());
                        }
                        self.pos += 1;
                        self.val(depth + 1)?;
                        self.ws();
                        if self.pos >= self.src.len() {
                            return Err("unterminated object".to_string());
                        }
                        match self.src[self.pos] {
                            b',' => self.pos += 1,
                            b'}' => {
                                self.pos += 1;
                                return Ok(());
                            }
                            _ => return Err("expected ',' or '}'".to_string()),
                        }
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b']' {
                        self.pos += 1;
                        return Ok(());
                    }
                    loop {
                        self.val(depth + 1)?;
                        self.ws();
                        if self.pos >= self.src.len() {
                            return Err("unterminated array".to_string());
                        }
                        match self.src[self.pos] {
                            b',' => self.pos += 1,
                            b']' => {
                                self.pos += 1;
                                return Ok(());
                            }
                            _ => return Err("expected ',' or ']'".to_string()),
                        }
                    }
                }
                b'"' => self.string(),
                b't' => self.lit(b"true"),
                b'f' => self.lit(b"false"),
                b'n' => self.lit(b"null"),
                b'-' | b'0'..=b'9' => {
                    if self.src[self.pos] == b'-' {
                        self.pos += 1;
                    }
                    let start = self.pos;
                    while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                    if self.pos == start {
                        return Err("invalid number".to_string());
                    }
                    Ok(())
                }
                b => Err(format!("unexpected byte 0x{b:02x}")),
            }
        }
        fn lit(&mut self, expected: &[u8]) -> Result<(), String> {
            if self.src[self.pos..].starts_with(expected) {
                self.pos += expected.len();
                Ok(())
            } else {
                Err("invalid literal".to_string())
            }
        }
        fn string(&mut self) -> Result<(), String> {
            if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
                return Err("expected string".to_string());
            }
            self.pos += 1;
            while self.pos < self.src.len() {
                let b = self.src[self.pos];
                if b == b'"' {
                    self.pos += 1;
                    return Ok(());
                }
                if b < 0x20 {
                    return Err(format!("unescaped control byte 0x{b:02x}"));
                }
                if b == b'\\' {
                    self.pos += 1;
                    if self.pos >= self.src.len() {
                        return Err("truncated escape".to_string());
                    }
                    match self.src[self.pos] {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.pos += 1,
                        b'u' => {
                            self.pos += 1;
                            if self.pos + 4 > self.src.len() {
                                return Err("truncated \\u".to_string());
                            }
                            for &h in &self.src[self.pos..self.pos + 4] {
                                if !h.is_ascii_hexdigit() {
                                    return Err("bad hex in \\u".to_string());
                                }
                            }
                            self.pos += 4;
                        }
                        _ => return Err("bad escape".to_string()),
                    }
                } else {
                    self.pos += 1;
                }
            }
            Err("unterminated string".to_string())
        }
    }
    let mut p = Parser {
        src: input.as_bytes(),
        pos: 0,
    };
    p.val(0)?;
    p.ws();
    if p.pos != p.src.len() {
        return Err("trailing bytes".to_string());
    }
    Ok(())
}

fn build_app_elf(needed: &[&str], rpath: Option<&str>, glibc_sym: (&str, &str)) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();
    let rpath_off = rpath.map(|s| dynstr.push(s));
    let s_libc = dynstr.push("libc.so.6");
    let s_sym = dynstr.push(glibc_sym.0);
    let s_tag = dynstr.push(glibc_sym.1);

    let mut dynamic = Vec::new();
    for off in needed_offs {
        put_i64(&mut dynamic, 1);
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic, 15);
        put_u64(&mut dynamic, u64::from(off));
    }
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);

    put_u32(&mut dynsym, s_sym);
    dynsym.push((1u8 << 4) | 2);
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
    put_u32(&mut verneed, 2);
    put_u16(&mut verneed, 0);
    put_u16(&mut verneed, 2);
    put_u32(&mut verneed, s_tag);
    put_u32(&mut verneed, 0);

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
    push_shdr(&mut body, 0, 0, 0, 0, 0);
    push_shdr(
        &mut body,
        3,
        dynstr_off as u64,
        dynstr.bytes.len() as u64,
        0,
        0,
    );
    push_shdr(
        &mut body,
        6,
        dynamic_off as u64,
        dynamic.len() as u64,
        1,
        16,
    );
    push_shdr(&mut body, 11, dynsym_off as u64, dynsym.len() as u64, 1, 24);
    push_shdr(
        &mut body,
        0x6fff_ffff,
        versym_off as u64,
        versym.len() as u64,
        3,
        2,
    );
    push_shdr(
        &mut body,
        0x6fff_fffe,
        verneed_off as u64,
        verneed.len() as u64,
        1,
        0,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // EM_X86_64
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
    body[0..64].copy_from_slice(&ehdr);
    body
}

struct ExportSpec<'a> {
    name: &'a str,
    ver_idx: u16,
    sym_type: u8,
}

fn build_dso(soname: &str, verdefs: &[(u16, &str)], exports: &[ExportSpec<'_>]) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_soname = dynstr.push(soname);
    let vd_offs: Vec<(u16, u32)> = verdefs
        .iter()
        .map(|&(ndx, name)| (ndx, dynstr.push(name)))
        .collect();

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);
    for exp in exports {
        let off = dynstr.push(exp.name);
        put_u32(&mut dynsym, off);
        dynsym.push((1u8 << 4) | exp.sym_type);
        dynsym.push(0);
        put_u16(&mut dynsym, 1);
        put_u64(&mut dynsym, 0x1000);
        put_u64(&mut dynsym, 16);
        put_u16(&mut versym, exp.ver_idx);
    }

    let mut verdef = Vec::new();
    put_u16(&mut verdef, 1);
    put_u16(&mut verdef, 1);
    put_u16(&mut verdef, 1);
    put_u16(&mut verdef, 1);
    put_u32(&mut verdef, 0);
    put_u32(&mut verdef, 20);
    put_u32(&mut verdef, if vd_offs.is_empty() { 0 } else { 28 });
    put_u32(&mut verdef, s_soname);
    put_u32(&mut verdef, 0);
    for (idx, &(ndx, off)) in vd_offs.iter().enumerate() {
        let is_last = idx + 1 == vd_offs.len();
        put_u16(&mut verdef, 1);
        put_u16(&mut verdef, 0);
        put_u16(&mut verdef, ndx);
        put_u16(&mut verdef, 1);
        put_u32(&mut verdef, u32::from(ndx));
        put_u32(&mut verdef, 20);
        put_u32(&mut verdef, if is_last { 0 } else { 28 });
        put_u32(&mut verdef, off);
        put_u32(&mut verdef, 0);
    }

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 14);
    put_u64(&mut dynamic, u64::from(s_soname));
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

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
    let verdef_off = body.len();
    body.extend_from_slice(&verdef);

    align8(&mut body);
    let shoff = body.len() as u64;
    push_shdr(&mut body, 0, 0, 0, 0, 0);
    push_shdr(
        &mut body,
        3,
        dynstr_off as u64,
        dynstr.bytes.len() as u64,
        0,
        0,
    );
    push_shdr(
        &mut body,
        6,
        dynamic_off as u64,
        dynamic.len() as u64,
        1,
        16,
    );
    push_shdr(&mut body, 11, dynsym_off as u64, dynsym.len() as u64, 1, 24);
    push_shdr(
        &mut body,
        0x6fff_ffff,
        versym_off as u64,
        versym.len() as u64,
        3,
        2,
    );
    push_shdr(
        &mut body,
        0x6fff_fffd,
        verdef_off as u64,
        verdef.len() as u64,
        1,
        0,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3);
    put_u16(&mut ehdr, 62);
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 6);
    put_u16(&mut ehdr, 0);
    body[0..64].copy_from_slice(&ehdr);
    body
}

#[test]
fn diff_csv_covers_binary_snapshot_exports_batch_and_hostile_quoting() {
    let dir = make_temp_dir("diff-csv");
    let v1_dir = dir.join("v1");
    let v2_dir = dir.join("v2");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();

    let app_v1 = v1_dir.join("app.bin");
    let app_v2 = v2_dir.join("app.bin");
    let removed_v1 = v1_dir.join("legacy.bin");
    let added_v2 = v2_dir.join("newtool.bin");

    let app_v1_bytes = build_app_elf(&["libc.so.6", "libold.so.1"], None, ("puts", "GLIBC_2.28"));
    let app_v2_bytes = build_app_elf(
        &["libc.so.6", "libextra.so.1"],
        Some("/opt/rpath,bad"),
        ("arc4random", "GLIBC_2.36"),
    );
    fs::write(&app_v1, &app_v1_bytes).unwrap();
    fs::write(&app_v2, &app_v2_bytes).unwrap();
    fs::write(&removed_v1, &app_v1_bytes).unwrap();
    fs::write(&added_v2, &app_v1_bytes).unwrap();

    // 1. Live binary diff --format=csv (regressions BC101/BC102/BC104 + improvement removed DT_NEEDED)
    let live_diff = Command::new(BINCOMPAT)
        .args(["diff", "--format=csv"])
        .arg(&app_v1)
        .arg(&app_v2)
        .output()
        .unwrap();
    assert_eq!(live_diff.status.code(), Some(1));
    let rows = parse_rfc4180_csv(&String::from_utf8(live_diff.stdout).unwrap());
    assert_eq!(
        rows[0],
        vec![
            "path",
            "baseline",
            "candidate",
            "status",
            "change_kind",
            "rule_id",
            "subject",
            "detail"
        ]
    );
    assert_eq!(rows.len(), 5); // header + BC101 + BC102 + BC104 + improvement
    assert_eq!(rows[1][3], "fail");
    assert_eq!(rows[1][4], "regression");
    assert_eq!(rows[1][5], "BC101");
    assert_eq!(rows[1][6], "libextra.so.1");
    assert_eq!(rows[2][5], "BC102");
    assert_eq!(rows[3][5], "BC104");
    assert!(rows[3][6].contains("/opt/rpath,bad"));
    assert_eq!(rows[4][4], "improvement");
    assert_eq!(rows[4][5], "");
    assert_eq!(rows[4][6], "libold.so.1");

    // 2. Snapshot diff --format=csv (scan JSON baseline vs live v2 binary)
    let snap_path = dir.join("v1_scan.json");
    let snap_cmd = Command::new(BINCOMPAT)
        .args(["scan", "--format=json", "-o"])
        .arg(&snap_path)
        .arg(&app_v1)
        .output()
        .unwrap();
    assert_eq!(snap_cmd.status.code(), Some(0));

    let snap_diff = Command::new(BINCOMPAT)
        .args(["diff", "--format=csv"])
        .arg(&snap_path)
        .arg(&app_v2)
        .output()
        .unwrap();
    assert_eq!(snap_diff.status.code(), Some(1));
    let snap_rows = parse_rfc4180_csv(&String::from_utf8(snap_diff.stdout).unwrap());
    assert_eq!(snap_rows.len(), 5);
    assert_eq!(snap_rows[1][5], "BC101");
    assert_eq!(snap_rows[2][5], "BC102");
    assert_eq!(snap_rows[3][5], "BC104");
    assert_eq!(snap_rows[4][4], "improvement");

    // 3. Unchanged binary diff --format=csv -> exit 0 with single "unchanged" row
    let same_diff = Command::new(BINCOMPAT)
        .args(["diff", "--format=csv"])
        .arg(&app_v1)
        .arg(&app_v1)
        .output()
        .unwrap();
    assert_eq!(same_diff.status.code(), Some(0));
    let same_rows = parse_rfc4180_csv(&String::from_utf8(same_diff.stdout).unwrap());
    assert_eq!(same_rows.len(), 2);
    assert_eq!(same_rows[1][3], "pass");
    assert_eq!(same_rows[1][4], "unchanged");

    // 4. Exported DSO ABI diff (--check-exports + exports JSON snapshot -> BC201, BC202, BC203 + added export)
    let dso_v1 = dir.join("libdemo_v1.so.1");
    let dso_v2 = dir.join("libdemo_v2.so.1");
    fs::write(
        &dso_v1,
        build_dso(
            "libdemo.so.1",
            &[(2, "DEMO_1.0"), (3, "DEMO_2.0")],
            &[
                ExportSpec {
                    name: "demo_keep",
                    ver_idx: 2,
                    sym_type: 2,
                },
                ExportSpec {
                    name: "demo_removed",
                    ver_idx: 2,
                    sym_type: 2,
                },
                ExportSpec {
                    name: "demo_demoted",
                    ver_idx: 2,
                    sym_type: 2,
                },
            ],
        ),
    )
    .unwrap();
    fs::write(
        &dso_v2,
        build_dso(
            "libdemo.so.1",
            &[(2, "DEMO_1.0")],
            &[
                ExportSpec {
                    name: "demo_keep",
                    ver_idx: 2,
                    sym_type: 2,
                },
                ExportSpec {
                    name: "demo_demoted",
                    ver_idx: 2 | 0x8000, // demoted @@DEMO_1.0 -> @DEMO_1.0 (BC203)
                    sym_type: 2,
                },
                ExportSpec {
                    name: "demo_added",
                    ver_idx: 2,
                    sym_type: 2,
                },
            ],
        ),
    )
    .unwrap();

    let exp_snap = dir.join("dso_v1_exports.json");
    let exp_cmd = Command::new(BINCOMPAT)
        .args(["exports", "--format=json", "-o"])
        .arg(&exp_snap)
        .arg(&dso_v1)
        .output()
        .unwrap();
    assert_eq!(exp_cmd.status.code(), Some(0));

    let abi_diff = Command::new(BINCOMPAT)
        .args(["diff", "--check-exports", "--format=csv"])
        .arg(&exp_snap)
        .arg(&dso_v2)
        .output()
        .unwrap();
    assert_eq!(abi_diff.status.code(), Some(1));
    let abi_rows = parse_rfc4180_csv(&String::from_utf8(abi_diff.stdout).unwrap());
    let rule_ids: Vec<&str> = abi_rows[1..].iter().map(|r| r[5].as_str()).collect();
    assert!(rule_ids.contains(&"BC201"), "missing BC201 in {abi_rows:?}");
    assert!(rule_ids.contains(&"BC202"), "missing BC202 in {abi_rows:?}");
    assert!(rule_ids.contains(&"BC203"), "missing BC203 in {abi_rows:?}");
    assert!(
        abi_rows[1..]
            .iter()
            .any(|r| r[4] == "improvement" && r[6].contains("demo_added")),
        "missing added export improvement row in {abi_rows:?}"
    );

    // 5. Batch directory diff -r --format=csv (matched regressions + added_binary + removed_binary)
    let batch_diff = Command::new(BINCOMPAT)
        .args(["diff", "-r", "--format=csv"])
        .arg(&v1_dir)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(batch_diff.status.code(), Some(1));
    let batch_rows = parse_rfc4180_csv(&String::from_utf8(batch_diff.stdout).unwrap());
    assert!(batch_rows
        .iter()
        .any(|r| r[0] == "newtool.bin" && r[4] == "added_binary"));
    assert!(batch_rows
        .iter()
        .any(|r| r[0] == "legacy.bin" && r[4] == "removed_binary"));
    assert!(batch_rows
        .iter()
        .any(|r| r[0] == "app.bin" && r[5] == "BC101"));

    // 6. Hostile paths with commas, quotes, CR, and LF round-trip cleanly via RFC 4180 CSV
    let a1 = analyze_bytes(&app_v1_bytes).unwrap();
    let a2 = analyze_bytes(&app_v2_bytes).unwrap();
    let diff = diff_analyses(&a1, &a2);
    let h_base = "old, \"v1\"\nbin/app";
    let h_cand = "new, \"v2\"\r\nbin/app";
    let hostile_csv = render_diff(OutputFormat::Csv, h_base, h_cand, &diff);
    let h_rows = parse_rfc4180_csv(&hostile_csv);
    assert_eq!(h_rows[1][0], h_cand);
    assert_eq!(h_rows[1][1], h_base);
    assert_eq!(h_rows[1][2], h_cand);

    let batch_report = BatchDiffReport {
        baseline_root: h_base.to_string(),
        candidate_root: h_cand.to_string(),
        passed: false,
        entries: vec![BatchDiffEntry {
            relative_path: "sub, \"a\"\napp".to_string(),
            baseline_path: h_base.to_string(),
            candidate_path: h_cand.to_string(),
            diff,
        }],
        added: vec!["added, \"x\".bin".to_string()],
        removed: vec!["removed, \"y\".bin".to_string()],
        baseline_skipped_non_elf: 0,
        candidate_skipped_non_elf: 0,
        baseline_excluded: 0,
        candidate_excluded: 0,
    };
    let h_batch_csv = render_batch_diff(OutputFormat::Csv, &batch_report);
    let hb_rows = parse_rfc4180_csv(&h_batch_csv);
    assert_eq!(hb_rows[1][0], "sub, \"a\"\napp");
    assert!(hb_rows
        .iter()
        .any(|r| r[0] == "added, \"x\".bin" && r[4] == "added_binary"));
    assert!(hb_rows
        .iter()
        .any(|r| r[0] == "removed, \"y\".bin" && r[4] == "removed_binary"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn explain_catalog_formats_text_json_markdown_csv_and_rfc4180_roundtrip() {
    // 1. --list across text, json, markdown (md), csv
    let list_json = Command::new(BINCOMPAT)
        .args(["explain", "--list", "--format=json"])
        .output()
        .unwrap();
    assert_eq!(list_json.status.code(), Some(0));
    let json_raw = String::from_utf8(list_json.stdout).unwrap();
    validate_strict_json(&json_raw).unwrap();
    assert!(json_raw.contains("\"BC001\""));
    assert!(json_raw.contains("\"BC203\""));

    let list_md = Command::new(BINCOMPAT)
        .args(["explain", "--list", "--format=md"])
        .output()
        .unwrap();
    assert_eq!(list_md.status.code(), Some(0));
    let md_raw = String::from_utf8(list_md.stdout).unwrap();
    assert!(md_raw.contains("# bincompat rule catalog (26 rules)"));
    assert!(md_raw.contains("| `BC001` | `check` |"));
    assert!(md_raw.contains("| `BC107` | `diff` |"));
    assert!(md_raw.contains("| `BC203` | `diff` |"));

    let list_csv = Command::new(BINCOMPAT)
        .args(["explain", "--list", "--format=csv"])
        .output()
        .unwrap();
    assert_eq!(list_csv.status.code(), Some(0));
    let csv_raw = String::from_utf8(list_csv.stdout).unwrap();
    assert_eq!(csv_raw, render_explain_list(OutputFormat::Csv).unwrap());
    let rows = parse_rfc4180_csv(&csv_raw);
    assert_eq!(
        rows[0],
        vec![
            "id",
            "category",
            "name",
            "summary",
            "elf_surface",
            "why",
            "remediation",
            "cli_flags"
        ]
    );
    assert_eq!(rows.len(), 27); // header + 26 rules
    assert_eq!(rows[1][0], "BC001");
    assert_eq!(rows[1][1], "check");
    assert_eq!(rows[26][0], "BC203");
    assert_eq!(rows[26][1], "diff");

    // 2. Single rule explain BC002 across md and csv
    let one_md = Command::new(BINCOMPAT)
        .args(["explain", "bc002", "--format=markdown"])
        .output()
        .unwrap();
    assert_eq!(one_md.status.code(), Some(0));
    assert!(String::from_utf8(one_md.stdout)
        .unwrap()
        .contains("# `BC002` (ForbiddenAbiTag)"));

    let one_csv = Command::new(BINCOMPAT)
        .args(["explain", "BC002", "--format=csv"])
        .output()
        .unwrap();
    assert_eq!(one_csv.status.code(), Some(0));
    let one_rows = parse_rfc4180_csv(&String::from_utf8(one_csv.stdout).unwrap());
    assert_eq!(one_rows.len(), 2);
    assert_eq!(one_rows[1][0], "BC002");
    assert_eq!(one_rows[1][2], "ForbiddenAbiTag");

    // 3. Unsupported formats exit 2
    for bad in ["html", "sarif", "github", "junit", "dot"] {
        let out = Command::new(BINCOMPAT)
            .args(["explain", "--list", &format!("--format={bad}")])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for explain {bad}"
        );
    }
}

#[test]
fn targets_catalog_formats_text_json_markdown_github_html_csv_and_aliases() {
    // 1. CLI targets --format=csv emits all 15 built-in targets (14 glibc + alpine)
    let csv_out = Command::new(BINCOMPAT)
        .args(["targets", "--format=csv"])
        .output()
        .unwrap();
    assert_eq!(csv_out.status.code(), Some(0));
    let csv_raw = String::from_utf8(csv_out.stdout).unwrap();
    assert_eq!(csv_raw, render_targets(OutputFormat::Csv));
    let rows = parse_rfc4180_csv(&csv_raw);
    assert_eq!(
        rows[0],
        vec![
            "id",
            "display_name",
            "libc",
            "glibc",
            "glibcxx",
            "supports_dt_relr",
            "aliases"
        ]
    );
    let expected_ids = supported_target_ids();
    assert_eq!(rows.len(), 1 + expected_ids.len()); // header + 15 targets
    let actual_ids: Vec<&str> = rows[1..].iter().map(|r| r[0].as_str()).collect();
    assert_eq!(actual_ids, expected_ids);

    // Spot-check glibc and musl rows + aliases parity
    let centos7 = rows.iter().find(|r| r[0] == "centos-7").unwrap();
    assert_eq!(centos7[2], "glibc");
    assert_eq!(centos7[3], "2.17");
    assert_eq!(centos7[4], "3.4.19");
    assert_eq!(centos7[5], "false");
    assert!(centos7[6].contains("manylinux2014"));

    let rhel8 = rows.iter().find(|r| r[0] == "rhel-8").unwrap();
    assert_eq!(rhel8[3], "2.28");
    assert_eq!(rhel8[4], "3.4.25");
    assert_eq!(rhel8[5], "false");
    assert!(rhel8[6].contains("rocky-8"));

    let ubuntu2604 = rows.iter().find(|r| r[0] == "ubuntu-26.04").unwrap();
    assert_eq!(ubuntu2604[3], "2.43");
    assert_eq!(ubuntu2604[4], "3.4.34");
    assert_eq!(ubuntu2604[5], "true");

    let alpine = rows.iter().find(|r| r[0] == "alpine").unwrap();
    assert_eq!(alpine[1], "Alpine Linux (musl)");
    assert_eq!(alpine[2], "musl");
    assert_eq!(alpine[3], "");
    assert_eq!(alpine[4], "");
    assert_eq!(alpine[5], "true");
    assert_eq!(alpine[6], target_aliases("alpine").join(";"));

    // 2. text, json, md, github, html all succeed cleanly
    for fmt in ["text", "json", "md", "markdown", "github", "html"] {
        let out = Command::new(BINCOMPAT)
            .args(["targets", &format!("--format={fmt}")])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "targets --format={fmt} failed");
        let raw = String::from_utf8(out.stdout).unwrap();
        if fmt == "json" {
            validate_strict_json(&raw).unwrap();
        }
        assert!(raw.contains("rhel-8"));
        assert!(raw.contains("alpine"));
    }

    // 3. Unsupported formats return exit code 2
    for bad in ["sarif", "junit", "dot"] {
        let out = Command::new(BINCOMPAT)
            .args(["targets", &format!("--format={bad}")])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for targets {bad}"
        );
    }
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    analyze_bytes, render_batch_exports, render_batch_scan_with_report_options, render_check,
    render_exports, render_exports_summary, render_scan, summarize_exports,
    write_batch_check_with_report_options, write_batch_scan_with_report_options, BatchCheckEntry,
    BatchExportEntry, BatchReportOptions, BatchScanEntry, BinaryAnalysis, Endianness,
    ExportReportOptions, ExportedSymbol, GnuProperties, HardeningReport, NxStatus, OutputFormat,
    PieStatus, Policy, RelroStatus, SymbolBinding, SymbolType, SymbolVisibility, VersionDefinition,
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
    let dir = std::env::temp_dir().join(format!("bincompat-r8p1-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Strict RFC 4180 CSV parser returning `Vec<Vec<String>>`.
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
                    assert!(
                        matches!(bytes[i], b',' | b'\n' | b'\r'),
                        "unexpected char after closing CSV quote in:\n{input}"
                    );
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

#[allow(clippy::too_many_arguments)]
fn build_elf(
    soname: Option<&str>,
    needed: &[&str],
    rpath: Option<&str>,
    runpath: Option<&str>,
    glibc_tag: Option<(&str, &str)>,
    hardened: bool,
    has_textrel: bool,
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();
    let soname_off = soname.map(|s| dynstr.push(s));
    let rpath_off = rpath.map(|s| dynstr.push(s));
    let runpath_off = runpath.map(|s| dynstr.push(s));
    let s_libc = dynstr.push("libc.so.6");
    let s_canary = dynstr.push("__stack_chk_fail");
    let tag_pair = glibc_tag.map(|(sym, tag)| (dynstr.push(sym), dynstr.push(tag)));

    let mut dynamic = Vec::new();
    for off in needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic, 14); // DT_SONAME
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic, 15); // DT_RPATH
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic, 29); // DT_RUNPATH
        put_u64(&mut dynamic, u64::from(off));
    }
    if hardened {
        put_i64(&mut dynamic, 24); // DT_BIND_NOW
        put_u64(&mut dynamic, 0);
        put_i64(&mut dynamic, 0x6fff_fffb); // DT_FLAGS_1
        let flags1 = if soname.is_some() {
            0x0000_0001 // DF_1_NOW (shared library)
        } else {
            0x0800_0001 // DF_1_PIE | DF_1_NOW (PIE executable)
        };
        put_u64(&mut dynamic, flags1);
    }
    if has_textrel {
        put_i64(&mut dynamic, 22); // DT_TEXTREL
        put_u64(&mut dynamic, 0);
    }
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    let mut verneed = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);

    if hardened {
        put_u32(&mut dynsym, s_canary);
        dynsym.push((1u8 << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, 0);
    }
    if let Some((sym_off, tag_off)) = tag_pair {
        put_u32(&mut dynsym, sym_off);
        dynsym.push((1u8 << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, 2);

        put_u16(&mut verneed, 1);
        put_u16(&mut verneed, 1);
        put_u32(&mut verneed, s_libc);
        put_u32(&mut verneed, 16);
        put_u32(&mut verneed, 0);
        put_u32(&mut verneed, 0);
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, 2);
        put_u32(&mut verneed, tag_off);
        put_u32(&mut verneed, 0);
    }

    let phoff = 64usize;
    let phnum: u16 = if hardened { 2 } else { 1 };
    let mut body = vec![0u8; phoff + usize::from(phnum) * 56];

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
    let mut shnum = 5u16;
    if !verneed.is_empty() {
        push_shdr(
            &mut body,
            0x6fff_fffe,
            verneed_off as u64,
            verneed.len() as u64,
            1,
            0,
        );
        shnum += 1;
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, if hardened || soname.is_some() { 3 } else { 2 }); // ET_DYN or ET_EXEC
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, if soname.is_some() { 0 } else { 0x1000 });
    put_u64(&mut ehdr, phoff as u64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phnum);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, shnum);
    put_u16(&mut ehdr, 0);
    body[0..64].copy_from_slice(&ehdr);

    let mut phdrs = Vec::new();
    // PT_GNU_STACK
    put_u32(&mut phdrs, 0x6474_e551);
    put_u32(&mut phdrs, if hardened { 6 } else { 7 }); // RW vs RWX
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 16);
    if hardened {
        // PT_GNU_RELRO
        put_u32(&mut phdrs, 0x6474_e552);
        put_u32(&mut phdrs, 4);
        put_u64(&mut phdrs, 0);
        put_u64(&mut phdrs, 0);
        put_u64(&mut phdrs, 0);
        put_u64(&mut phdrs, 64);
        put_u64(&mut phdrs, 64);
        put_u64(&mut phdrs, 1);
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    body
}

struct ExportDefSpec<'a> {
    name: &'a str,
    ver_idx: u16, // 1 = unversioned global, >=2 = verdef index, | 0x8000 = hidden compat
    binding: u8,  // 1 = GLOBAL, 2 = WEAK
    sym_type: u8, // 1 = OBJECT, 2 = FUNC
    visibility: u8, // 0 = DEFAULT, 3 = PROTECTED
}

fn build_verdef_dso(
    soname: &str,
    verdefs: &[(u16, &str)],
    exports: &[ExportDefSpec<'_>],
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_soname = dynstr.push(soname);
    let vd_name_offs: Vec<(u16, u32)> = verdefs
        .iter()
        .map(|&(ndx, name)| (ndx, dynstr.push(name)))
        .collect();

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);

    for exp in exports {
        let name_off = dynstr.push(exp.name);
        put_u32(&mut dynsym, name_off);
        dynsym.push((exp.binding << 4) | exp.sym_type);
        dynsym.push(exp.visibility);
        put_u16(&mut dynsym, 1); // defined section index
        put_u64(&mut dynsym, 0x1000);
        put_u64(&mut dynsym, 24);
        put_u16(&mut versym, exp.ver_idx);
    }

    let mut verdef = Vec::new();
    // Base verdef (index 1)
    let has_extra = !vd_name_offs.is_empty();
    put_u16(&mut verdef, 1); // vd_version
    put_u16(&mut verdef, 1); // VER_FLG_BASE
    put_u16(&mut verdef, 1); // vd_ndx
    put_u16(&mut verdef, 1); // vd_cnt
    put_u32(&mut verdef, 0); // vd_hash
    put_u32(&mut verdef, 20); // vd_aux
    put_u32(&mut verdef, if has_extra { 28 } else { 0 }); // vd_next
    put_u32(&mut verdef, s_soname);
    put_u32(&mut verdef, 0);

    for (pos, &(ndx, name_off)) in vd_name_offs.iter().enumerate() {
        let is_last = pos + 1 == vd_name_offs.len();
        put_u16(&mut verdef, 1);
        put_u16(&mut verdef, 0);
        put_u16(&mut verdef, ndx);
        put_u16(&mut verdef, 1);
        put_u32(&mut verdef, u32::from(ndx));
        put_u32(&mut verdef, 20);
        put_u32(&mut verdef, if is_last { 0 } else { 28 });
        put_u32(&mut verdef, name_off);
        put_u32(&mut verdef, 0);
    }

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 14); // DT_SONAME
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
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, 62); // EM_X86_64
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
fn scan_and_check_csv_single_batch_tree_and_hostile_paths() {
    let dir = make_temp_dir("scan-check-csv");
    let comma_dir = dir.join("release,v1");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&comma_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    let app_ok = comma_dir.join("app_ok.bin");
    let app_bad = comma_dir.join("app_bad.bin");
    let lib_dep = lib_dir.join("libdep.so.1");
    let app_tree = dir.join("app_tree.bin");

    fs::write(
        &app_ok,
        build_elf(
            None,
            &["libc.so.6"],
            None,
            None,
            Some(("puts", "GLIBC_2.28")),
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        &app_bad,
        build_elf(
            None,
            &["libc.so.6"],
            Some("/opt/rpath,bad"),
            None,
            Some(("arc4random", "GLIBC_2.36")),
            false,
            true,
        ),
    )
    .unwrap();
    fs::write(
        &lib_dep,
        build_elf(
            Some("libdep.so.1"),
            &[],
            None,
            None,
            Some(("stat64", "GLIBC_2.34")),
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        &app_tree,
        build_elf(
            None,
            &["libdep.so.1", "libmissing.so.9"],
            None,
            Some("$ORIGIN/lib"),
            Some(("puts", "GLIBC_2.28")),
            true,
            false,
        ),
    )
    .unwrap();

    // 1. Single scan --format csv (comma in directory path requires RFC 4180 quoting)
    let scan_single = Command::new(BINCOMPAT)
        .args(["scan", "--format=csv"])
        .arg(&app_bad)
        .output()
        .unwrap();
    assert_eq!(scan_single.status.code(), Some(0));
    let scan_single_raw = String::from_utf8(scan_single.stdout).unwrap();
    assert!(scan_single_raw.contains('"'));
    let rows = parse_rfc4180_csv(&scan_single_raw);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        vec![
            "path",
            "arch",
            "kind",
            "soname",
            "max_glibc",
            "max_glibcxx",
            "status",
            "errors",
            "warnings",
            "diagnostics"
        ]
    );
    assert_eq!(rows[1][0], app_bad.display().to_string());
    assert_eq!(rows[1][1], "x86-64");
    assert_eq!(rows[1][2], "no-pie");
    assert_eq!(rows[1][3], "");
    assert_eq!(rows[1][4], "2.36");
    assert_eq!(rows[1][6], "ok");
    assert_eq!(rows[1][7], "0");
    assert_eq!(rows[1][8], "2"); // textrel + rpath
    assert!(rows[1][9].contains("textrel=yes"));
    assert!(rows[1][9].contains("rpath=/opt/rpath,bad"));

    // 2. Recursive scan -r --format csv
    let scan_batch = Command::new(BINCOMPAT)
        .args(["scan", "-r", "--format=csv"])
        .arg(&comma_dir)
        .output()
        .unwrap();
    assert_eq!(scan_batch.status.code(), Some(0));
    let scan_batch_rows = parse_rfc4180_csv(&String::from_utf8(scan_batch.stdout).unwrap());
    assert_eq!(scan_batch_rows.len(), 3);
    assert_eq!(scan_batch_rows[1][4], "2.36");
    assert_eq!(scan_batch_rows[2][4], "2.28");
    assert_eq!(scan_batch_rows[2][8], "0");

    // 3. Single check --format csv (pass & fail + suppressed warning count)
    let check_pass = Command::new(BINCOMPAT)
        .args([
            "check",
            "--target=rhel-8",
            "--require-hardening",
            "--format=csv",
        ])
        .arg(&app_ok)
        .output()
        .unwrap();
    assert_eq!(check_pass.status.code(), Some(0));
    let check_pass_rows = parse_rfc4180_csv(&String::from_utf8(check_pass.stdout).unwrap());
    assert_eq!(check_pass_rows.len(), 2);
    assert_eq!(check_pass_rows[1][6], "pass");
    assert_eq!(check_pass_rows[1][7], "0");
    assert_eq!(check_pass_rows[1][8], "0");
    assert_eq!(check_pass_rows[1][9], "");

    let check_fail = Command::new(BINCOMPAT)
        .args([
            "check",
            "--target=rhel-8",
            "--forbid-rpath",
            "--forbid-textrel",
            "--allow-symbol=arc4random@GLIBC_2.36",
            "--format=csv",
        ])
        .arg(&app_bad)
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(1));
    let check_fail_rows = parse_rfc4180_csv(&String::from_utf8(check_fail.stdout).unwrap());
    assert_eq!(check_fail_rows.len(), 2);
    assert_eq!(check_fail_rows[1][6], "fail");
    assert_eq!(check_fail_rows[1][7], "2"); // BC003 rpath + BC012 textrel (arc4random suppressed)
    assert_eq!(check_fail_rows[1][8], "1"); // 1 suppressed symbol
    assert!(check_fail_rows[1][9].contains("[BC003]"));
    assert!(check_fail_rows[1][9].contains("[BC012]"));
    assert!(check_fail_rows[1][9].contains("suppressed: arc4random@GLIBC_2.36"));

    // 4. check --tree --format csv (resolved transitive DSO failure + missing lib row)
    let check_tree_warn = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--target=rhel-8",
            "--format=csv",
        ])
        .arg(&app_tree)
        .output()
        .unwrap();
    assert_eq!(check_tree_warn.status.code(), Some(1));
    let tree_warn_rows = parse_rfc4180_csv(&String::from_utf8(check_tree_warn.stdout).unwrap());
    assert_eq!(tree_warn_rows.len(), 4); // header + app_tree + libdep.so.1 + missing libmissing.so.9
    assert_eq!(tree_warn_rows[1][6], "pass");
    assert_eq!(tree_warn_rows[2][2], "dso");
    assert_eq!(tree_warn_rows[2][3], "libdep.so.1");
    assert_eq!(tree_warn_rows[2][6], "fail");
    assert!(tree_warn_rows[2][9].contains("[BC001]"));
    assert_eq!(tree_warn_rows[3][0], "libmissing.so.9");
    assert_eq!(tree_warn_rows[3][2], "missing");
    assert_eq!(tree_warn_rows[3][6], "warn");
    assert_eq!(tree_warn_rows[3][7], "0");
    assert_eq!(tree_warn_rows[3][8], "1");

    let check_tree_strict = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--fail-on-missing",
            "--max-glibc=2.99",
            "--format=csv",
        ])
        .arg(&app_tree)
        .output()
        .unwrap();
    assert_eq!(check_tree_strict.status.code(), Some(1));
    let tree_strict_rows = parse_rfc4180_csv(&String::from_utf8(check_tree_strict.stdout).unwrap());
    assert_eq!(tree_strict_rows[3][0], "libmissing.so.9");
    assert_eq!(tree_strict_rows[3][6], "fail");
    assert_eq!(tree_strict_rows[3][7], "1");
    assert_eq!(tree_strict_rows[3][8], "0");

    // 5. In-memory hostile path with commas, quotes, CR, and LF across single + streaming writers
    let analysis = analyze_bytes(&fs::read(&app_bad).unwrap()).unwrap();
    let hostile_path = "dist, \"v2\"\nline2\r/bin,app";
    let single_scan_csv = render_scan(OutputFormat::Csv, hostile_path, &analysis);
    let parsed_scan = parse_rfc4180_csv(&single_scan_csv);
    assert_eq!(parsed_scan.len(), 2);
    assert_eq!(parsed_scan[1][0], hostile_path);

    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    let eval = policy.evaluate(&analysis);
    let single_check_csv = render_check(OutputFormat::Csv, hostile_path, &analysis, &policy, &eval);
    let parsed_check = parse_rfc4180_csv(&single_check_csv);
    assert_eq!(parsed_check.len(), 2);
    assert_eq!(parsed_check[1][0], hostile_path);
    assert_eq!(parsed_check[1][6], "fail");

    let scan_entries = vec![BatchScanEntry {
        path: hostile_path.to_string(),
        analysis: analysis.clone(),
    }];
    let batch_scan_str = render_batch_scan_with_report_options(
        OutputFormat::Csv,
        &scan_entries,
        BatchReportOptions::default(),
    );
    let mut streamed_scan = Vec::new();
    write_batch_scan_with_report_options(
        &mut streamed_scan,
        OutputFormat::Csv,
        &scan_entries,
        BatchReportOptions::default(),
    )
    .unwrap();
    assert_eq!(String::from_utf8(streamed_scan).unwrap(), batch_scan_str);

    let check_entries = vec![BatchCheckEntry {
        path: hostile_path.to_string(),
        analysis,
        evaluation: eval,
    }];
    let mut streamed_check = Vec::new();
    write_batch_check_with_report_options(
        &mut streamed_check,
        OutputFormat::Csv,
        &check_entries,
        &policy,
        BatchReportOptions::default(),
    )
    .unwrap();
    assert_eq!(String::from_utf8(streamed_check).unwrap(), single_check_csv);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exports_csv_single_recursive_parity_with_json_and_hostile_fields() {
    let dir = make_temp_dir("exports-csv");
    let lib_a = dir.join("libalpha,1.so.1");
    let lib_b = dir.join("libbeta.so.1");

    fs::write(
        &lib_a,
        build_verdef_dso(
            "libalpha.so.1",
            &[(2, "ALPHA_1.0"), (3, "ALPHA_2.0")],
            &[
                ExportDefSpec {
                    name: "alpha_init",
                    ver_idx: 2,
                    binding: 1,
                    sym_type: 2,
                    visibility: 0,
                },
                ExportDefSpec {
                    name: "alpha_old",
                    ver_idx: 2 | 0x8000,
                    binding: 2,
                    sym_type: 2,
                    visibility: 3,
                },
                ExportDefSpec {
                    name: "alpha_data",
                    ver_idx: 1,
                    binding: 1,
                    sym_type: 1,
                    visibility: 0,
                },
                ExportDefSpec {
                    name: "alpha_v2",
                    ver_idx: 3,
                    binding: 1,
                    sym_type: 2,
                    visibility: 0,
                },
            ],
        ),
    )
    .unwrap();
    fs::write(
        &lib_b,
        build_verdef_dso(
            "libbeta.so.1",
            &[(2, "BETA_1.0")],
            &[ExportDefSpec {
                name: "beta_run",
                ver_idx: 2,
                binding: 2,
                sym_type: 2,
                visibility: 0,
            }],
        ),
    )
    .unwrap();

    // 1. Single-file CLI exports --format csv vs --format json exact parity
    let csv_out = Command::new(BINCOMPAT)
        .args(["exports", "--format=csv"])
        .arg(&lib_a)
        .output()
        .unwrap();
    assert_eq!(csv_out.status.code(), Some(0));
    let csv_raw = String::from_utf8(csv_out.stdout).unwrap();
    let rows = parse_rfc4180_csv(&csv_raw);
    assert_eq!(
        rows[0],
        vec![
            "path",
            "soname",
            "symbol",
            "version",
            "visibility",
            "symbol_type",
            "default_version",
            "weak"
        ]
    );
    assert_eq!(rows.len(), 5); // header + 4 exported symbols

    let parsed_a = analyze_bytes(&fs::read(&lib_a).unwrap()).unwrap();
    for (row, sym) in rows[1..].iter().zip(parsed_a.exported_symbols.iter()) {
        assert_eq!(row[0], lib_a.display().to_string());
        assert_eq!(row[1], "libalpha.so.1");
        assert_eq!(row[2], sym.name);
        assert_eq!(row[3], sym.version.as_deref().unwrap_or(""));
        assert_eq!(row[4], sym.visibility.as_str());
        assert_eq!(row[5], sym.sym_type.to_string());
        assert_eq!(
            row[6],
            if sym.is_default_version {
                "true"
            } else {
                "false"
            }
        );
        assert_eq!(
            row[7],
            if sym.binding == SymbolBinding::Weak {
                "true"
            } else {
                "false"
            }
        );
    }

    // 2. Recursive directory exports -r --format csv + --filter + -o
    let out_file = dir.join("all_exports.csv");
    let batch_out = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--format=csv", "-o"])
        .arg(&out_file)
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(batch_out.status.code(), Some(0));
    let batch_rows = parse_rfc4180_csv(&fs::read_to_string(&out_file).unwrap());
    assert_eq!(batch_rows.len(), 6); // header + 4 from libalpha + 1 from libbeta

    let filtered_out = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--filter=*@@*_1.0", "--format=csv"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(filtered_out.status.code(), Some(0));
    let filtered_rows = parse_rfc4180_csv(&String::from_utf8(filtered_out.stdout).unwrap());
    assert_eq!(filtered_rows.len(), 3); // header + alpha_init@@ALPHA_1.0 + beta_run@@BETA_1.0

    // 3. In-memory hostile path, SONAME, symbol, and version with commas/quotes/CR/LF
    let hostile_analysis = BinaryAnalysis {
        elf_type: "ET_DYN".to_string(),
        machine: "x86-64".to_string(),
        endianness: Endianness::Little,
        is_dynamic: true,
        interpreter: None,
        soname: Some("lib\"comma,so\"\n1".to_string()),
        needed: Vec::new(),
        rpath: None,
        runpath: None,
        dt_flags: 0,
        dt_flags_1: 0,
        has_dt_relr: false,
        has_textrel: false,
        hardening: HardeningReport {
            pie: PieStatus::Dso,
            relro: RelroStatus::Full,
            nx: NxStatus::Enabled,
            stack_canary: true,
        },
        gnu_properties: GnuProperties::default(),
        fortified_symbols: Vec::new(),
        dynsym_count: 2,
        requirements: Vec::new(),
        max_versions: BTreeMap::new(),
        abi_tags: Vec::new(),
        verdefs: vec![VersionDefinition {
            index: 2,
            name: "VER,\"1\"\r\n".to_string(),
            parents: Vec::new(),
            is_base: false,
            is_weak: false,
            hash: 1,
        }],
        exported_symbols: vec![ExportedSymbol {
            name: "sym,\"evil\"\nname".to_string(),
            version: Some("VER,\"1\"\r\n".to_string()),
            is_default_version: true,
            binding: SymbolBinding::Weak,
            sym_type: SymbolType::Func,
            visibility: SymbolVisibility::Protected,
            size: 16,
        }],
    };
    let hostile_path = "path, \"quoted\"\r\nlib.so";
    let single_csv = render_exports(
        OutputFormat::Csv,
        hostile_path,
        &hostile_analysis,
        ExportReportOptions::default(),
    )
    .unwrap();
    let parsed_hostile = parse_rfc4180_csv(&single_csv);
    assert_eq!(parsed_hostile.len(), 2);
    assert_eq!(parsed_hostile[1][0], hostile_path);
    assert_eq!(parsed_hostile[1][1], "lib\"comma,so\"\n1");
    assert_eq!(parsed_hostile[1][2], "sym,\"evil\"\nname");
    assert_eq!(parsed_hostile[1][3], "VER,\"1\"\r\n");
    assert_eq!(parsed_hostile[1][4], "PROTECTED");
    assert_eq!(parsed_hostile[1][5], "FUNC");
    assert_eq!(parsed_hostile[1][6], "true");
    assert_eq!(parsed_hostile[1][7], "true");

    let batch_csv = render_batch_exports(
        OutputFormat::Csv,
        &[BatchExportEntry {
            path: hostile_path.to_string(),
            analysis: hostile_analysis,
        }],
        0,
        0,
        ExportReportOptions::default(),
    )
    .unwrap();
    assert_eq!(batch_csv, single_csv);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exports_summary_cli_all_four_formats_filter_and_recursive() {
    let dir = make_temp_dir("exports-summary");
    let lib1 = dir.join("libone.so.1");
    let lib2 = dir.join("libtwo.so.1");

    fs::write(
        &lib1,
        build_verdef_dso(
            "libone.so.1",
            &[(2, "SHARED_1.0"), (3, "ONE_2.0")],
            &[
                ExportDefSpec {
                    name: "one_a",
                    ver_idx: 2,
                    binding: 1,
                    sym_type: 2,
                    visibility: 0,
                },
                ExportDefSpec {
                    name: "one_compat",
                    ver_idx: 2 | 0x8000,
                    binding: 2,
                    sym_type: 2,
                    visibility: 3,
                },
                ExportDefSpec {
                    name: "one_v2",
                    ver_idx: 3,
                    binding: 1,
                    sym_type: 1,
                    visibility: 0,
                },
                ExportDefSpec {
                    name: "one_unver",
                    ver_idx: 1,
                    binding: 1,
                    sym_type: 1,
                    visibility: 0,
                },
            ],
        ),
    )
    .unwrap();
    fs::write(
        &lib2,
        build_verdef_dso(
            "libtwo.so.1",
            &[(2, "SHARED_1.0")],
            &[
                ExportDefSpec {
                    name: "two_a",
                    ver_idx: 2,
                    binding: 1,
                    sym_type: 2,
                    visibility: 0,
                },
                ExportDefSpec {
                    name: "two_unver",
                    ver_idx: 1,
                    binding: 2,
                    sym_type: 2,
                    visibility: 0,
                },
            ],
        ),
    )
    .unwrap();

    // 1. Recursive --summary --format csv
    let csv_out = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--summary", "--format=csv"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(csv_out.status.code(), Some(0));
    let csv_rows = parse_rfc4180_csv(&String::from_utf8(csv_out.stdout).unwrap());
    assert_eq!(
        csv_rows[0],
        vec![
            "version",
            "symbol_count",
            "binary_count",
            "default_count",
            "compat_count",
            "weak_count"
        ]
    );
    assert_eq!(csv_rows.len(), 4); // header + SHARED_1.0 (3) + (unversioned) (2) + ONE_2.0 (1)
    assert_eq!(csv_rows[1], vec!["SHARED_1.0", "3", "2", "2", "1", "1"]);
    assert_eq!(csv_rows[2], vec!["(unversioned)", "2", "2", "0", "0", "1"]);
    assert_eq!(csv_rows[3], vec!["ONE_2.0", "1", "1", "1", "0", "0"]);

    // 2. Recursive --summary --format json (strict RFC 8259)
    let json_out = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--summary", "--format=json"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json_raw = String::from_utf8(json_out.stdout).unwrap();
    validate_strict_json(&json_raw).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{json_raw}"));
    assert!(json_raw.contains("\"summary_mode\": true"));
    assert!(json_raw.contains("\"total_binaries\": 2"));
    assert!(json_raw.contains("\"dso_count\": 2"));
    assert!(json_raw.contains("\"total_exports\": 6"));
    assert!(json_raw.contains("\"versioned_exports\": 4"));
    assert!(json_raw.contains("\"unversioned_exports\": 2"));

    // 3. Recursive --summary --format markdown and text (flag order reversed: --format before --summary)
    let md_out = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--format=markdown", "--summary"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(0));
    let md_raw = String::from_utf8(md_out.stdout).unwrap();
    assert!(md_raw.contains("# bincompat exports summary"));
    assert!(md_raw.contains("| `SHARED_1.0` | 3 | 2 | 2 | 1 | 1 |"));
    assert!(md_raw.contains("| `(unversioned)` | 2 | 2 | 0 | 0 | 1 |"));

    let text_out = Command::new(BINCOMPAT)
        .args(["exports", "--summary", "--filter=one_*"])
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let text_raw = String::from_utf8(text_out.stdout).unwrap();
    assert!(text_raw.contains("bincompat exports --summary: 1 binary/binaries (1 DSOs)"));
    assert!(text_raw.contains("Filter: 'one_*'"));
    assert!(text_raw.contains("SHARED_1.0"));

    // 4. Library API parity: summarize_exports + render_exports_summary
    let e1 = BatchExportEntry {
        path: lib1.display().to_string(),
        analysis: analyze_bytes(&fs::read(&lib1).unwrap()).unwrap(),
    };
    let e2 = BatchExportEntry {
        path: lib2.display().to_string(),
        analysis: analyze_bytes(&fs::read(&lib2).unwrap()).unwrap(),
    };
    let summary = summarize_exports(&[e1, e2], 0, 0, None);
    let api_json = render_exports_summary(OutputFormat::Json, &summary).unwrap();
    assert_eq!(api_json, json_raw);

    // 5. Unsupported summary formats return exit code 2
    for bad_fmt in ["html", "sarif", "junit", "github"] {
        let out = Command::new(BINCOMPAT)
            .args(["exports", "--summary", &format!("--format={bad_fmt}")])
            .arg(&lib1)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for exports --summary --format={bad_fmt}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exports_markdown_supports_single_batch_filtered_and_table_escaping() {
    let dir = make_temp_dir("exports-markdown");
    let lib1 = dir.join("libone.so.1");
    let lib2 = dir.join("libtwo.so.2");

    let dso1 = build_verdef_dso(
        "libone|x.so.1",
        &[(2, "SHARED_1.0")],
        &[
            ExportDefSpec {
                name: "foo|bar",
                ver_idx: 2,
                binding: 1,
                sym_type: 2,
                visibility: 0,
            },
            ExportDefSpec {
                name: "compat`sym",
                ver_idx: 2 | 0x8000,
                binding: 2,
                sym_type: 2,
                visibility: 0,
            },
        ],
    );
    let dso2 = build_verdef_dso(
        "libtwo.so.2",
        &[(2, "TWO_1.0")],
        &[ExportDefSpec {
            name: "two_api",
            ver_idx: 2,
            binding: 1,
            sym_type: 2,
            visibility: 0,
        }],
    );
    fs::write(&lib1, &dso1).unwrap();
    fs::write(&lib2, &dso2).unwrap();

    // 1. Single binary Markdown via CLI (--format md)
    let single = Command::new(BINCOMPAT)
        .args(["exports", "--format=md", "--filter=foo*"])
        .arg(&lib1)
        .output()
        .unwrap();
    assert_eq!(single.status.code(), Some(0));
    let single_md = String::from_utf8(single.stdout).unwrap();
    assert!(single_md.contains("# bincompat exports\n"));
    assert!(single_md.contains("### Version Definitions (`DT_VERDEF`)"));
    assert!(single_md.contains("### Exported Symbols"));
    assert!(single_md.contains("foo\\|bar@@SHARED_1.0"));
    assert!(!single_md.contains("compat`sym"));

    // 2. Batch recursive Markdown via CLI
    let batch = Command::new(BINCOMPAT)
        .args(["exports", "-r", "--format", "markdown"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(batch.status.code(), Some(0));
    let batch_md = String::from_utf8(batch.stdout).unwrap();
    assert!(batch_md.contains("- **Binaries scanned**: 2"));
    assert!(batch_md.contains("- **Exported symbols**: 3"));
    assert!(batch_md.contains("``compat`sym@SHARED_1.0``"));
    assert!(batch_md.contains("two_api@@TWO_1.0"));

    // 3. Library API parity: render_exports + render_batch_exports (including hostile pipe in path_label)
    let a1 = analyze_bytes(&dso1).unwrap();
    let api_single = render_exports(
        OutputFormat::Markdown,
        &lib1.display().to_string(),
        &a1,
        ExportReportOptions {
            filter: Some("foo*"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(api_single, single_md);

    let api_pipe_path = render_exports(
        OutputFormat::Markdown,
        "dist/libone|x.so.1",
        &a1,
        ExportReportOptions::default(),
    )
    .unwrap();
    assert!(api_pipe_path.contains("dist/libone\\|x.so.1"));

    let entries = vec![
        BatchExportEntry {
            path: lib1.display().to_string(),
            analysis: a1,
        },
        BatchExportEntry {
            path: lib2.display().to_string(),
            analysis: analyze_bytes(&dso2).unwrap(),
        },
    ];
    let api_batch = render_batch_exports(
        OutputFormat::Markdown,
        &entries,
        0,
        0,
        ExportReportOptions::default(),
    )
    .unwrap();
    assert!(api_batch.contains("two_api@@TWO_1.0"));

    let _ = fs::remove_dir_all(&dir);
}

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    analyze_bytes, render_fleet_summary, render_tree, summarize_check, BatchCheckEntry,
    BinaryAnalysis, DependencyNode, DependencyStatus, DependencyTree, Endianness, GnuProperties,
    HardeningReport, NxStatus, OutputFormat, PieStatus, Policy, RelroStatus, ResolutionSource,
    TreeSummary,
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
    let dir = std::env::temp_dir().join(format!("bincompat-r8p2-{tag}-{}", std::process::id()));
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

#[allow(clippy::too_many_arguments)]
fn build_elf(
    soname: Option<&str>,
    needed: &[&str],
    rpath: Option<&str>,
    runpath: Option<&str>,
    versioned_syms: &[(&str, &str, &str)], // (lib, tag, sym)
    hardened: bool,
    has_textrel: bool,
) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = needed.iter().map(|s| dynstr.push(s)).collect();
    let soname_off = soname.map(|s| dynstr.push(s));
    let rpath_off = rpath.map(|s| dynstr.push(s));
    let runpath_off = runpath.map(|s| dynstr.push(s));
    let s_canary = dynstr.push("__stack_chk_fail");

    // Group versioned_syms by (lib, tag)
    let mut groups: BTreeMap<(&str, &str), Vec<u32>> = BTreeMap::new();
    for &(lib, tag, sym) in versioned_syms {
        let sym_off = dynstr.push(sym);
        groups.entry((lib, tag)).or_default().push(sym_off);
    }

    let mut dynamic = Vec::new();
    for off in needed_offs {
        put_i64(&mut dynamic, 1);
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic, 14);
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic, 15);
        put_u64(&mut dynamic, u64::from(off));
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic, 29);
        put_u64(&mut dynamic, u64::from(off));
    }
    if hardened {
        put_i64(&mut dynamic, 24);
        put_u64(&mut dynamic, 0);
        put_i64(&mut dynamic, 0x6fff_fffb);
        let flags1 = if soname.is_some() {
            0x0000_0001
        } else {
            0x0800_0001
        };
        put_u64(&mut dynamic, flags1);
    }
    if has_textrel {
        put_i64(&mut dynamic, 22);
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

    let total_groups = groups.len();
    for (idx, ((lib, tag), sym_offs)) in groups.into_iter().enumerate() {
        let vidx = (2 + idx) as u16;
        let lib_off = dynstr.push(lib);
        let tag_off = dynstr.push(tag);
        let is_last = idx + 1 == total_groups;

        // Elf64_Verneed (16 bytes) + 1 Elf64_Vernaux (16 bytes) = 32 bytes
        put_u16(&mut verneed, 1);
        put_u16(&mut verneed, 1);
        put_u32(&mut verneed, lib_off);
        put_u32(&mut verneed, 16);
        put_u32(&mut verneed, if is_last { 0 } else { 32 });

        put_u32(&mut verneed, u32::from(vidx));
        put_u16(&mut verneed, 0);
        put_u16(&mut verneed, vidx);
        put_u32(&mut verneed, tag_off);
        put_u32(&mut verneed, 0);

        for sym_off in sym_offs {
            put_u32(&mut dynsym, sym_off);
            dynsym.push((1u8 << 4) | 2);
            dynsym.push(0);
            put_u16(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u16(&mut versym, vidx);
        }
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
    put_u16(&mut ehdr, if hardened || soname.is_some() { 3 } else { 2 });
    put_u16(&mut ehdr, 62);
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
    put_u32(&mut phdrs, 0x6474_e551);
    put_u32(&mut phdrs, if hardened { 6 } else { 7 });
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 0);
    put_u64(&mut phdrs, 16);
    if hardened {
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

#[test]
fn tree_dot_renders_root_resolved_missing_cycles_and_escapes_hostile_strings() {
    let dir = make_temp_dir("tree-dot");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();

    let app = dir.join("app.bin");
    fs::write(
        &app,
        build_elf(
            None,
            &["liba.so.1", "libmissing.so.9"],
            None,
            Some("$ORIGIN/lib"),
            &[("libc.so.6", "GLIBC_2.28", "puts")],
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        lib_dir.join("liba.so.1"),
        build_elf(
            Some("liba.so.1"),
            &["libb.so.1"],
            None,
            Some("$ORIGIN"),
            &[("libc.so.6", "GLIBC_2.28", "printf")],
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        lib_dir.join("libb.so.1"),
        build_elf(
            Some("libb.so.1"),
            &["liba.so.1", "libmissing.so.9"],
            None,
            Some("$ORIGIN"),
            &[("libc.so.6", "GLIBC_2.34", "stat64")],
            true,
            false,
        ),
    )
    .unwrap();

    // 1. CLI tree --format=dot (and --format=graphviz alias)
    let dot_file = dir.join("deps.dot");
    let out = Command::new(BINCOMPAT)
        .args(["tree", "--no-default-paths", "--format=dot", "-o"])
        .arg(&dot_file)
        .arg(&app)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let dot = fs::read_to_string(&dot_file).unwrap();
    assert!(dot.starts_with("digraph bincompat {\n"));
    assert!(dot.trim_end().ends_with('}'));
    assert!(dot.contains("\"n0\" [label="));
    assert!(dot.contains("fillcolor=\"#dbeafe\"")); // root styling
    assert!(dot.contains("fillcolor=\"#f8fafc\"")); // resolved DSO styling
    assert!(dot.contains("liba.so.1"));
    assert!(dot.contains("libb.so.1"));
    assert!(dot.contains("libmissing.so.9\\n(missing)"));
    assert!(dot.contains("style=\"filled,dashed\", fillcolor=\"#fee2e2\", color=\"#dc2626\""));
    assert!(dot.contains("label=\"missing\", style=\"dashed\", color=\"#dc2626\""));
    assert!(dot.contains("label=\"cycle\", style=\"dashed\", color=\"#d97706\""));
    // libmissing.so.9 must appear as ONE deduplicated missing node with TWO incoming dashed red edges
    assert_eq!(dot.matches("libmissing.so.9\\n(missing)").count(), 1);
    assert_eq!(dot.matches("label=\"missing\"").count(), 2);

    // Alias --format=graphviz + --fail-on-missing (exit 1 still writes DOT)
    let gviz = Command::new(BINCOMPAT)
        .args([
            "tree",
            "--no-default-paths",
            "--fail-on-missing",
            "--format=graphviz",
        ])
        .arg(&app)
        .output()
        .unwrap();
    assert_eq!(gviz.status.code(), Some(1));
    assert_eq!(String::from_utf8(gviz.stdout).unwrap(), dot);

    // Depth-limited tree emits dotted depth-limit node and edge
    let shallow = Command::new(BINCOMPAT)
        .args([
            "tree",
            "--no-default-paths",
            "--max-depth=1",
            "--format=dot",
        ])
        .arg(&app)
        .output()
        .unwrap();
    assert_eq!(shallow.status.code(), Some(0));
    let shallow_dot = String::from_utf8(shallow.stdout).unwrap();
    assert!(shallow_dot.contains("label=\"depth-limit\", style=\"dotted\""));
    assert!(shallow_dot.contains("[depth-limit]"));

    // 2. Hostile quotes, backslashes, newlines, and control chars in DOT strings
    let hostile_tree = DependencyTree {
        root_path: PathBuf::from("/opt/dir\"quote\"\\sub\nline\x01/app"),
        root_analysis: BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86-64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: true,
            interpreter: None,
            soname: None,
            needed: vec!["lib\"bad\"\\n.so".to_string()],
            rpath: None,
            runpath: None,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: false,
            has_textrel: false,
            hardening: HardeningReport {
                pie: PieStatus::Pie,
                relro: RelroStatus::Full,
                nx: NxStatus::Enabled,
                stack_canary: true,
            },
            gnu_properties: GnuProperties::default(),
            fortified_symbols: Vec::new(),
            dynsym_count: 1,
            requirements: Vec::new(),
            max_versions: BTreeMap::new(),
            abi_tags: Vec::new(),
            verdefs: Vec::new(),
            exported_symbols: Vec::new(),
        },
        root_children: vec![DependencyNode {
            needed: "lib\"bad\"\\x\n\t\x07.so".to_string(),
            status: DependencyStatus::Missing,
            resolved_path: None,
            source: Some(ResolutionSource::DefaultPath),
            searched_paths: Vec::new(),
            soname: None,
            max_versions: BTreeMap::new(),
            rpath: None,
            runpath: None,
            children: Vec::new(),
        }],
        resolved_libraries: Vec::new(),
        summary: TreeSummary {
            unique_resolved: 0,
            missing_count: 1,
            missing_libraries: vec!["lib\"bad\"\\x\n\t\x07.so".to_string()],
            cycle_count: 0,
            depth_limited_count: 0,
            max_versions: BTreeMap::new(),
            abi_tags: Vec::new(),
            has_dt_relr: false,
            distro_matrix: Vec::new(),
        },
    };
    let hostile_dot = render_tree(OutputFormat::Dot, &hostile_tree).unwrap();
    assert!(hostile_dot.contains("/opt/dir\\\"quote\\\"\\\\sub\\nline\\x01/app"));
    assert!(hostile_dot.contains("lib\\\"bad\\\"\\\\x\\n\\t\\x07.so\\n(missing)"));
    for line in hostile_dot.lines() {
        // No raw control chars below 0x20 anywhere in the rendered DOT output
        assert!(
            !line.bytes().any(|b| b < 0x20),
            "raw control byte leaked into DOT line: {line:?}"
        );
    }

    // 3. --format=dot must be rejected (exit 2) on every non-tree subcommand
    for args in [
        vec!["scan", "--format=dot", app.to_str().unwrap()],
        vec![
            "check",
            "--target=rhel-8",
            "--format=dot",
            app.to_str().unwrap(),
        ],
        vec![
            "diff",
            "--format=dot",
            app.to_str().unwrap(),
            app.to_str().unwrap(),
        ],
        vec!["matrix", "--format=dot", app.to_str().unwrap()],
        vec!["exports", "--format=dot", app.to_str().unwrap()],
        vec!["targets", "--format=dot"],
        vec!["explain", "--format=dot", "BC001"],
    ] {
        let res = Command::new(BINCOMPAT).args(&args).output().unwrap();
        assert_eq!(res.status.code(), Some(2), "expected exit 2 for {args:?}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_and_check_summary_cli_single_recursive_tree_and_all_four_formats() {
    let dir = make_temp_dir("fleet-summary");
    let bin_dir = dir.join("bin");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    let app_ok_1 = bin_dir.join("app_ok_1.bin");
    let app_ok_2 = bin_dir.join("app_ok_2.bin");
    let app_suppressed = bin_dir.join("app_suppressed.bin");
    let app_fail = bin_dir.join("app_fail.bin");
    let app_tree = dir.join("app_tree.bin");
    let lib_dep = lib_dir.join("libdep.so.1");

    fs::write(
        &app_ok_1,
        build_elf(
            None,
            &["libc.so.6", "libstdc++.so.6"],
            None,
            None,
            &[
                ("libc.so.6", "GLIBC_2.28", "puts"),
                ("libstdc++.so.6", "GLIBCXX_3.4.25", "_ZSt4cout"),
            ],
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        &app_ok_2,
        build_elf(
            None,
            &["libc.so.6"],
            None,
            None,
            &[("libc.so.6", "GLIBC_2.28", "printf")],
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        &app_suppressed,
        build_elf(
            None,
            &["libc.so.6"],
            None,
            None,
            &[("libc.so.6", "GLIBC_2.36", "arc4random")],
            true,
            false,
        ),
    )
    .unwrap();
    fs::write(
        &app_fail,
        build_elf(
            None,
            &["libc.so.6"],
            Some("/opt/rpath"),
            None,
            &[
                ("libc.so.6", "GLIBC_2.36", "arc4random"),
                ("libc.so.6", "GLIBC_2.36", "fchmodat2"),
            ],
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
            &[("libc.so.6", "GLIBC_2.34", "stat64")],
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
            &[("libc.so.6", "GLIBC_2.28", "puts")],
            true,
            false,
        ),
    )
    .unwrap();

    // 1. scan -r --summary across text, json, markdown, csv
    for fmt in ["text", "json", "markdown", "csv"] {
        let out = Command::new(BINCOMPAT)
            .args(["scan", "-r", "--summary", &format!("--format={fmt}")])
            .arg(&bin_dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "scan --summary {fmt} failed");
        let raw = String::from_utf8(out.stdout).unwrap();
        match fmt {
            "text" => {
                assert!(raw.contains(
                    "bincompat scan --summary: 4 binary/binaries (pass: 3, warn: 1, fail: 0)"
                ));
                assert!(raw.contains("x86-64: 4"));
                assert!(raw.contains("pie: 3, no-pie: 1"));
                assert!(raw.contains("2.28"));
                assert!(raw.contains("2.36"));
                assert!(raw.contains("3.4.25"));
            }
            "json" => {
                validate_strict_json(&raw).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{raw}"));
                assert!(raw.contains("\"command\": \"scan\""));
                assert!(raw.contains("\"summary_mode\": true"));
                assert!(raw.contains("\"total_binaries\": 4"));
                assert!(raw.contains("\"passed\": 3"));
                assert!(raw.contains("\"warned\": 1"));
                assert!(raw.contains("\"failed\": 0"));
            }
            "markdown" => {
                assert!(raw.contains("# bincompat scan summary"));
                assert!(raw.contains("| `2.28` | 2 |"));
                assert!(raw.contains("| `2.36` | 2 |"));
            }
            "csv" => {
                let rows = parse_rfc4180_csv(&raw);
                assert_eq!(rows[0], vec!["section", "key", "count"]);
                assert!(rows.contains(&vec![
                    "totals".to_string(),
                    "total_binaries".to_string(),
                    "4".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "totals".to_string(),
                    "passed".to_string(),
                    "3".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "totals".to_string(),
                    "warned".to_string(),
                    "1".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "arch".to_string(),
                    "x86-64".to_string(),
                    "4".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "kind".to_string(),
                    "pie".to_string(),
                    "3".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "kind".to_string(),
                    "no-pie".to_string(),
                    "1".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "glibc".to_string(),
                    "2.28".to_string(),
                    "2".to_string()
                ]));
                assert!(rows.contains(&vec![
                    "glibc".to_string(),
                    "2.36".to_string(),
                    "2".to_string()
                ]));
            }
            _ => unreachable!(),
        }
    }

    // Single-file scan --summary
    let scan_one = Command::new(BINCOMPAT)
        .args(["scan", "--summary", "--format=csv"])
        .arg(&app_ok_1)
        .output()
        .unwrap();
    assert_eq!(scan_one.status.code(), Some(0));
    let scan_one_rows = parse_rfc4180_csv(&String::from_utf8(scan_one.stdout).unwrap());
    assert!(scan_one_rows.contains(&vec![
        "totals".to_string(),
        "total_binaries".to_string(),
        "1".to_string()
    ]));

    // 2. check -r --summary preserves exit code 1 on violations and counts pass/warn/fail + rules + symbols
    let check_json = Command::new(BINCOMPAT)
        .args([
            "check",
            "-r",
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--forbid-textrel",
            "--allow-symbol=arc4random@GLIBC_2.36",
            "--summary",
            "--format=json",
        ])
        .arg(&bin_dir)
        .output()
        .unwrap();
    assert_eq!(check_json.status.code(), Some(1));
    let check_json_raw = String::from_utf8(check_json.stdout).unwrap();
    validate_strict_json(&check_json_raw).unwrap();
    assert!(check_json_raw.contains("\"command\": \"check\""));
    assert!(check_json_raw.contains("\"total_binaries\": 4"));
    assert!(check_json_raw.contains("\"passed\": 2")); // app_ok_1 + app_ok_2
    assert!(check_json_raw.contains("\"warned\": 1")); // app_suppressed passed with suppressed symbol
    assert!(check_json_raw.contains("\"failed\": 1")); // app_fail
    assert!(check_json_raw.contains("\"BC001\""));
    assert!(check_json_raw.contains("\"BC003\""));
    assert!(check_json_raw.contains("\"BC012\""));
    assert!(check_json_raw.contains("fchmodat2@GLIBC_2.36"));

    // check -r --summary --format=csv / text / markdown
    for fmt in ["text", "markdown", "csv"] {
        let out = Command::new(BINCOMPAT)
            .args([
                "check",
                "-r",
                "--target=rhel-8",
                "--forbid-rpath",
                "--forbid-textrel",
                "--allow-symbol=arc4random@GLIBC_2.36",
                &format!("--format={fmt}"),
                "--summary",
            ])
            .arg(&bin_dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let raw = String::from_utf8(out.stdout).unwrap();
        if fmt == "csv" {
            let rows = parse_rfc4180_csv(&raw);
            assert_eq!(rows[0], vec!["section", "key", "count"]);
            assert!(rows.contains(&vec![
                "totals".to_string(),
                "failed".to_string(),
                "1".to_string()
            ]));
            assert!(rows.contains(&vec![
                "rule".to_string(),
                "BC001".to_string(),
                "1".to_string()
            ]));
            assert!(rows.contains(&vec![
                "rule".to_string(),
                "BC003".to_string(),
                "1".to_string()
            ]));
            assert!(rows.contains(&vec![
                "rule".to_string(),
                "BC012".to_string(),
                "1".to_string()
            ]));
            assert!(rows.contains(&vec![
                "offending_symbol".to_string(),
                "fchmodat2@GLIBC_2.36".to_string(),
                "1".to_string()
            ]));
        } else {
            assert!(raw.contains("BC001"));
            assert!(raw.contains("fchmodat2@GLIBC_2.36"));
        }
    }

    // Passing single-file check --summary with -q suppresses stdout and exits 0
    let check_quiet = Command::new(BINCOMPAT)
        .args(["check", "--target=rhel-8", "--summary", "-q"])
        .arg(&app_ok_1)
        .output()
        .unwrap();
    assert_eq!(check_quiet.status.code(), Some(0));
    assert!(check_quiet.stdout.is_empty());

    // 3. check --tree --summary across transitive closure + missing libraries
    let tree_sum = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--fail-on-missing",
            "--target=rhel-8",
            "--summary",
            "--format=json",
        ])
        .arg(&app_tree)
        .output()
        .unwrap();
    assert_eq!(tree_sum.status.code(), Some(1));
    let tree_json = String::from_utf8(tree_sum.stdout).unwrap();
    validate_strict_json(&tree_json).unwrap();
    assert!(tree_json.contains("\"tree_mode\": true"));
    assert!(tree_json.contains("\"total_binaries\": 2"));
    assert!(tree_json.contains("\"missing_libraries\": 1"));
    assert!(tree_json.contains("\"libmissing.so.9\""));
    assert!(tree_json.contains("stat64@GLIBC_2.34"));

    // 4. Hostile path RFC 4180 CSV round-trip in top_offending_binaries
    let bad_analysis = analyze_bytes(&fs::read(&app_fail).unwrap()).unwrap();
    let mut pol = Policy::default();
    pol.apply_distro_target("rhel-8").unwrap();
    let eval = pol.evaluate(&bad_analysis);
    let hostile_path = "fleet, \"prod\"\nbin/app";
    let fleet = summarize_check(
        &[BatchCheckEntry {
            path: hostile_path.to_string(),
            analysis: bad_analysis,
            evaluation: eval,
        }],
        0,
        0,
    );
    let fleet_csv = render_fleet_summary(OutputFormat::Csv, &fleet).unwrap();
    let fleet_rows = parse_rfc4180_csv(&fleet_csv);
    assert!(fleet_rows.contains(&vec![
        "offending_binary".to_string(),
        hostile_path.to_string(),
        "1".to_string()
    ]));

    // 5. Incompatible --summary format combinations return exit code 2
    for args in [
        vec![
            "scan",
            "--summary",
            "--format=sarif",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "scan",
            "--summary",
            "--format=html",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "scan",
            "--summary",
            "--format=junit",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "scan",
            "--summary",
            "--format=dot",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "check",
            "--target=rhel-8",
            "--summary",
            "--format=github",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "check",
            "--target=rhel-8",
            "--summary",
            "--format=html",
            app_ok_1.to_str().unwrap(),
        ],
        vec![
            "check",
            "--target=rhel-8",
            "--summary",
            "--format=dot",
            app_ok_1.to_str().unwrap(),
        ],
    ] {
        let res = Command::new(BINCOMPAT).args(&args).output().unwrap();
        assert_eq!(res.status.code(), Some(2), "expected exit 2 for {args:?}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cyclonedx_sbom_scan_batch_tree_and_cli_gates() {
    let dir = make_temp_dir("cyclonedx-sbom");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();

    let libfoo = lib_dir.join("libfoo.so.1");
    fs::write(
        &libfoo,
        build_elf(
            Some("libfoo.so.1"),
            &["libmissing.so.9"],
            None,
            None,
            &[("libc.so.6", "GLIBC_2.28", "memcpy")],
            true,
            false,
        ),
    )
    .unwrap();

    let app = dir.join("app");
    fs::write(
        &app,
        build_elf(
            None,
            &["libfoo.so.1", "libc.so.6"],
            None,
            Some("$ORIGIN/lib"),
            &[("libc.so.6", "GLIBC_2.31", "clock_gettime")],
            true,
            false,
        ),
    )
    .unwrap();

    // 1. Single-file scan --format=cyclonedx emits valid deterministic CycloneDX 1.5 JSON with SHA-256 hash
    let scan1 = Command::new(BINCOMPAT)
        .args(["scan", "--format=cyclonedx", app.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        scan1.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&scan1.stderr)
    );
    let sbom1 = String::from_utf8(scan1.stdout).unwrap();
    validate_strict_json(&sbom1).expect("single scan CycloneDX must be strict JSON");
    assert!(sbom1.contains("\"bomFormat\": \"CycloneDX\""));
    assert!(sbom1.contains("\"specVersion\": \"1.5\""));
    assert!(sbom1.contains("\"alg\": \"SHA-256\""));
    assert!(sbom1.contains("\"name\": \"bincompat:max_version:GLIBC\", \"value\": \"2.31\""));
    assert!(sbom1.contains("\"dt-needed:libfoo.so.1\""));
    assert!(sbom1.contains("\"dt-needed:libc.so.6\""));

    let scan2 = Command::new(BINCOMPAT)
        .args(["scan", "--format=cdx", app.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(scan2.status.code(), Some(0));
    assert_eq!(
        sbom1,
        String::from_utf8(scan2.stdout).unwrap(),
        "--format=cdx alias must produce byte-identical output"
    );

    // 2. Recursive batch scan -r --format=sbom links scanned app -> scanned libfoo.so.1 directly
    let batch = Command::new(BINCOMPAT)
        .args(["scan", "-r", "--format=sbom", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        batch.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let batch_sbom = String::from_utf8(batch.stdout).unwrap();
    validate_strict_json(&batch_sbom).expect("batch scan CycloneDX must be strict JSON");
    let libfoo_ref = format!("elf:{}", libfoo.display().to_string().replace('\\', "\\\\"));
    assert!(batch_sbom.contains(&libfoo_ref));
    assert!(
        !batch_sbom.contains("\"bom-ref\": \"dt-needed:libfoo.so.1\""),
        "scanned libfoo.so.1 should resolve to its scanned ELF component instead of a placeholder"
    );
    assert!(batch_sbom.contains("\"bom-ref\": \"dt-needed:libc.so.6\""));

    // 3. Tree --format=cyclonedx emits resolved transitive closure + missing dependency node
    let tree_out = Command::new(BINCOMPAT)
        .args([
            "tree",
            "--no-default-paths",
            "--format=cyclonedx",
            app.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        tree_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&tree_out.stderr)
    );
    let tree_sbom = String::from_utf8(tree_out.stdout).unwrap();
    validate_strict_json(&tree_sbom).expect("tree CycloneDX must be strict JSON");
    assert!(
        tree_sbom.contains("\"name\": \"bincompat:resolution_status\", \"value\": \"resolved\"")
    );
    assert!(tree_sbom.contains("\"name\": \"bincompat:resolution_source\", \"value\": \"runpath\""));
    assert!(tree_sbom.contains("\"bom-ref\": \"missing:libmissing.so.9\""));
    assert!(tree_sbom.contains("\"name\": \"bincompat:resolution_status\", \"value\": \"missing\""));

    // 4. Unsupported commands reject --format=cyclonedx cleanly with exit code 2
    for args in [
        vec![
            "check",
            "--target=rhel-8",
            "--format=cyclonedx",
            app.to_str().unwrap(),
        ],
        vec![
            "diff",
            "--format=cyclonedx",
            app.to_str().unwrap(),
            app.to_str().unwrap(),
        ],
        vec![
            "scan",
            "--summary",
            "--format=cyclonedx",
            app.to_str().unwrap(),
        ],
        vec!["targets", "--format=cyclonedx"],
    ] {
        let res = Command::new(BINCOMPAT).args(&args).output().unwrap();
        assert_eq!(res.status.code(), Some(2), "expected exit 2 for {args:?}");
    }

    let _ = fs::remove_dir_all(&dir);
}

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    analyze_bytes, render_check, render_diff, ExportsBaseline, OutputFormat, Policy, VER_FLG_BASE,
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

#[derive(Clone)]
struct VerdefSpec<'a> {
    index: u16,
    flags: u16,
    name: &'a str,
    parents: &'a [&'a str],
}

#[derive(Clone)]
struct ExportSymSpec<'a> {
    name: &'a str,
    sym_type: u8,
    visibility: u8,
    versym: u16,
}

struct SynthElfSpec<'a> {
    is_pie_exec: bool,
    soname: Option<&'a str>,
    needed: &'a [&'a str],
    rpath: Option<&'a str>,
    runpath: Option<&'a str>,
    glibc_tag: Option<&'a str>,
    glibc_sym: Option<&'a str>,
    verdefs: &'a [VerdefSpec<'a>],
    exports: &'a [ExportSymSpec<'a>],
    full_relro: bool,
    nx: bool,
    canary: bool,
}

const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;
const VERSYM_HIDDEN: u16 = 0x8000;

fn build_elf(spec: &SynthElfSpec<'_>) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let rpath_off = spec.rpath.map(|s| dynstr.push(s));
    let runpath_off = spec.runpath.map(|s| dynstr.push(s));

    let mut verdef_bytes = Vec::new();
    for (idx, vd) in spec.verdefs.iter().enumerate() {
        let name_off = dynstr.push(vd.name);
        let parent_offs: Vec<u32> = vd.parents.iter().map(|p| dynstr.push(p)).collect();
        let cnt = u16::try_from(1 + parent_offs.len()).unwrap();
        let entry_size = 20u32 + u32::from(cnt) * 8u32;
        let vd_next = if idx + 1 < spec.verdefs.len() {
            entry_size
        } else {
            0
        };
        put_u16(&mut verdef_bytes, 1);
        put_u16(&mut verdef_bytes, vd.flags);
        put_u16(&mut verdef_bytes, vd.index);
        put_u16(&mut verdef_bytes, cnt);
        put_u32(&mut verdef_bytes, 0x1111 + u32::from(vd.index));
        put_u32(&mut verdef_bytes, 20);
        put_u32(&mut verdef_bytes, vd_next);
        put_u32(&mut verdef_bytes, name_off);
        put_u32(
            &mut verdef_bytes,
            if parent_offs.is_empty() { 0 } else { 8 },
        );
        for (p_idx, p_off) in parent_offs.iter().enumerate() {
            put_u32(&mut verdef_bytes, *p_off);
            put_u32(
                &mut verdef_bytes,
                if p_idx + 1 < parent_offs.len() { 8 } else { 0 },
            );
        }
    }

    let verneed_idx = spec
        .verdefs
        .iter()
        .map(|v| v.index)
        .max()
        .unwrap_or(1)
        .saturating_add(1);

    let mut verneed_bytes = Vec::new();
    let mut dynsym_bytes = Vec::new();
    let mut versym_bytes = Vec::new();
    dynsym_bytes.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym_bytes, 0);

    if let Some(tag) = spec.glibc_tag {
        let lib_off = dynstr.push("libc.so.6");
        let tag_off = dynstr.push(tag);
        put_u16(&mut verneed_bytes, 1);
        put_u16(&mut verneed_bytes, 1);
        put_u32(&mut verneed_bytes, lib_off);
        put_u32(&mut verneed_bytes, 16);
        put_u32(&mut verneed_bytes, 0);
        put_u32(&mut verneed_bytes, 0x1234_5678);
        put_u16(&mut verneed_bytes, 0);
        put_u16(&mut verneed_bytes, verneed_idx);
        put_u32(&mut verneed_bytes, tag_off);
        put_u32(&mut verneed_bytes, 0);

        let sym_off = dynstr.push(spec.glibc_sym.unwrap_or("getrandom"));
        put_u32(&mut dynsym_bytes, sym_off);
        dynsym_bytes.push((1 << 4) | STT_FUNC);
        dynsym_bytes.push(STV_DEFAULT);
        put_u16(&mut dynsym_bytes, 0); // SHN_UNDEF
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, verneed_idx);
    }

    if spec.canary {
        let canary_off = dynstr.push("__stack_chk_fail");
        put_u32(&mut dynsym_bytes, canary_off);
        dynsym_bytes.push((1 << 4) | STT_FUNC);
        dynsym_bytes.push(STV_DEFAULT);
        put_u16(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, 1);
    }

    for sym in spec.exports {
        let sym_off = dynstr.push(sym.name);
        put_u32(&mut dynsym_bytes, sym_off);
        dynsym_bytes.push((1 << 4) | (sym.sym_type & 0x0f));
        dynsym_bytes.push(sym.visibility & 0x03);
        put_u16(&mut dynsym_bytes, 1); // defined section
        put_u64(&mut dynsym_bytes, 0x1000);
        put_u64(&mut dynsym_bytes, 32);
        put_u16(&mut versym_bytes, sym.versym);
    }

    let mut dynamic_bytes = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic_bytes, 1);
        put_u64(&mut dynamic_bytes, u64::from(*off));
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic_bytes, 14);
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic_bytes, 15);
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic_bytes, 29);
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    let mut flags_1: u64 = 0;
    if spec.is_pie_exec {
        flags_1 |= 0x0800_0000;
    }
    if spec.full_relro {
        flags_1 |= 0x0000_0001;
    }
    if flags_1 != 0 {
        put_i64(&mut dynamic_bytes, 0x6fff_fffb);
        put_u64(&mut dynamic_bytes, flags_1);
    }
    put_i64(&mut dynamic_bytes, 0);
    put_u64(&mut dynamic_bytes, 0);

    let mut shstrtab = StrTab::new();
    let sh_dynstr = shstrtab.push(".dynstr");
    let sh_dynsym = shstrtab.push(".dynsym");
    let sh_versym = shstrtab.push(".gnu.version");
    let sh_verdef = shstrtab.push(".gnu.version_d");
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

    let verdef_off = body.len();
    body.extend_from_slice(&verdef_bytes);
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
        info: u32,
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
            info: 0,
            align: 0,
            entsize: 0,
        },
        Sh {
            name: sh_dynstr,
            ty: 3,
            off: dynstr_off as u64,
            sz: dynstr.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        Sh {
            name: sh_dynsym,
            ty: 11,
            off: dynsym_off as u64,
            sz: dynsym_bytes.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 24,
        },
        Sh {
            name: sh_versym,
            ty: 0x6fff_ffff,
            off: versym_off as u64,
            sz: versym_bytes.len() as u64,
            link: 2,
            info: 0,
            align: 2,
            entsize: 2,
        },
        Sh {
            name: sh_dynamic,
            ty: 6,
            off: dynamic_off as u64,
            sz: dynamic_bytes.len() as u64,
            link: 1,
            info: 0,
            align: 8,
            entsize: 16,
        },
    ];
    if !verdef_bytes.is_empty() {
        shdrs.push(Sh {
            name: sh_verdef,
            ty: 0x6fff_fffd,
            off: verdef_off as u64,
            sz: verdef_bytes.len() as u64,
            link: 1,
            info: u32::try_from(spec.verdefs.len()).unwrap(),
            align: 8,
            entsize: 0,
        });
    }
    if !verneed_bytes.is_empty() {
        shdrs.push(Sh {
            name: sh_verneed,
            ty: 0x6fff_fffe,
            off: verneed_off as u64,
            sz: verneed_bytes.len() as u64,
            link: 1,
            info: 1,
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
        info: 0,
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
        put_u32(&mut body, sh.info);
        put_u64(&mut body, sh.align);
        put_u64(&mut body, sh.entsize);
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3);
    put_u16(&mut ehdr, 62);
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
    push_phdr(&mut phdrs, 1, 5, 0, load_end as u64);
    push_phdr(
        &mut phdrs,
        2,
        6,
        dynamic_off as u64,
        dynamic_bytes.len() as u64,
    );
    push_phdr(&mut phdrs, 0x6474_e551, if spec.nx { 6 } else { 7 }, 0, 0);
    if spec.full_relro {
        push_phdr(&mut phdrs, 0x6474_e552, 4, 0, 64);
    }
    if spec.is_pie_exec {
        push_phdr(&mut phdrs, 3, 4, interp_off as u64, interp_len as u64);
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);
    body
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_r6p1_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Verifies XML 1.0 well-formedness, absence of illegal control characters, and exact
/// JUnit `<testsuites>` / `<testsuite>` count attributes.
fn assert_valid_junit_xml(
    xml: &str,
    expected_tests: usize,
    expected_failures: usize,
    expected_skipped: usize,
) {
    assert!(
        xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
        "missing XML prolog:\n{xml}"
    );
    for ch in xml.chars() {
        let code = ch as u32;
        assert!(
            matches!(code, 0x09 | 0x0a | 0x0d | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff),
            "illegal XML 1.0 character U+{code:04X} found in:\n{xml}"
        );
    }

    // Minimal strict tag-stack validator + attribute check
    let mut stack: Vec<String> = Vec::new();
    let mut testcase_count = 0usize;
    let mut failure_count = 0usize;
    let mut skipped_count = 0usize;
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut end = i + 1;
            let mut in_quote: Option<u8> = None;
            while end < bytes.len() {
                let b = bytes[end];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                end += 1;
            }
            assert!(end < bytes.len(), "unclosed XML tag in:\n{xml}");
            assert!(
                in_quote.is_none(),
                "unclosed XML attribute quote in:\n{xml}"
            );
            let raw_tag = &xml[i + 1..end];
            if !raw_tag.starts_with('?') {
                if let Some(closing) = raw_tag.strip_prefix('/') {
                    let top = stack.pop().expect("unexpected closing XML tag");
                    assert_eq!(top, closing.trim(), "mismatched XML tags in:\n{xml}");
                } else {
                    let self_closing = raw_tag.ends_with('/');
                    let inner = raw_tag.trim_end_matches('/').trim();
                    let name = inner.split_whitespace().next().unwrap().to_string();
                    match name.as_str() {
                        "testcase" => testcase_count += 1,
                        "failure" => failure_count += 1,
                        "skipped" => skipped_count += 1,
                        _ => {}
                    }
                    if !self_closing {
                        stack.push(name);
                    }
                }
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    assert!(stack.is_empty(), "unclosed XML tags {stack:?} in:\n{xml}");
    assert_eq!(
        testcase_count, expected_tests,
        "testcase count mismatch in:\n{xml}"
    );
    assert_eq!(
        failure_count, expected_failures,
        "failure count mismatch in:\n{xml}"
    );
    assert_eq!(
        skipped_count, expected_skipped,
        "skipped count mismatch in:\n{xml}"
    );
    let expected_attrs = format!(
        "tests=\"{expected_tests}\" failures=\"{expected_failures}\" errors=\"0\" skipped=\"{expected_skipped}\""
    );
    assert!(
        xml.contains(&expected_attrs),
        "missing {expected_attrs} in:\n{xml}"
    );

    // Also validate with Python's xml.etree.ElementTree when python3 is installed
    if let Ok(mut child) = Command::new("python3")
        .args([
            "-c",
            "import sys, xml.etree.ElementTree as ET; ET.fromstring(sys.stdin.read())",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::Write as _;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(xml.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "xml.etree.ElementTree rejected JUnit XML:\n{}\nXML:\n{xml}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn check_exports_baseline_passes_compatible_dso_and_catches_bc201_bc202_bc203_with_runtime_policy()
{
    let dir = temp_dir("exports_baseline_single");

    let v1_verdefs = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libwidget.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "WIDGET_1.0",
            parents: &[],
        },
        VerdefSpec {
            index: 3,
            flags: 0,
            name: "WIDGET_LEGACY",
            parents: &[],
        },
    ];
    let v1_exports = [
        ExportSymSpec {
            name: "widget_keep",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        },
        ExportSymSpec {
            name: "widget_removed",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        },
        ExportSymSpec {
            name: "widget_type_flip",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        },
        ExportSymSpec {
            name: "widget_demoted",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        },
    ];

    let v1_so = dir.join("libwidget_v1.so");
    fs::write(
        &v1_so,
        build_elf(&SynthElfSpec {
            is_pie_exec: false,
            soname: Some("libwidget.so.1"),
            needed: &["libc.so.6"],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            verdefs: &v1_verdefs,
            exports: &v1_exports,
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();

    // Compatible v2: adds WIDGET_2.0 -> WIDGET_1.0 and widget_added@@WIDGET_2.0
    let v2_compat_verdefs = [
        v1_verdefs[0].clone(),
        v1_verdefs[1].clone(),
        v1_verdefs[2].clone(),
        VerdefSpec {
            index: 4,
            flags: 0,
            name: "WIDGET_2.0",
            parents: &["WIDGET_1.0"],
        },
    ];
    let mut v2_compat_exports = v1_exports.to_vec();
    v2_compat_exports.push(ExportSymSpec {
        name: "widget_added",
        sym_type: STT_FUNC,
        visibility: STV_DEFAULT,
        versym: 4,
    });
    let v2_compat_so = dir.join("libwidget_v2_compat.so");
    fs::write(
        &v2_compat_so,
        build_elf(&SynthElfSpec {
            is_pie_exec: false,
            soname: Some("libwidget.so.1"),
            needed: &["libc.so.6"],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            verdefs: &v2_compat_verdefs,
            exports: &v2_compat_exports,
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();

    // Breaking v2: removes widget_removed (BC201), drops WIDGET_LEGACY (BC202),
    // flips widget_type_flip FUNC->OBJECT & demotes widget_demoted @@->@ (BC203),
    // AND bumps GLIBC_2.36 (BC001) + drops NX (BC006)
    let v2_break_verdefs = [v1_verdefs[0].clone(), v1_verdefs[1].clone()];
    let v2_break_exports = [
        ExportSymSpec {
            name: "widget_keep",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        },
        ExportSymSpec {
            name: "widget_type_flip",
            sym_type: STT_OBJECT,
            visibility: STV_PROTECTED,
            versym: 2,
        },
        ExportSymSpec {
            name: "widget_demoted",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2 | VERSYM_HIDDEN,
        },
    ];
    let v2_break_so = dir.join("libwidget_v2_break.so");
    fs::write(
        &v2_break_so,
        build_elf(&SynthElfSpec {
            is_pie_exec: false,
            soname: Some("libwidget.so.1"),
            needed: &["libc.so.6"],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.36"),
            glibc_sym: Some("arc4random"),
            verdefs: &v2_break_verdefs,
            exports: &v2_break_exports,
            full_relro: true,
            nx: false,
            canary: true,
        }),
    )
    .unwrap();

    // Save baselines from BOTH `bincompat exports --format json` AND `bincompat scan --format json`
    let exp_baseline = dir.join("v1_exports.json");
    let scan_baseline = dir.join("v1_scan.json");
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["exports", "--format=json", "-o"])
            .arg(&exp_baseline)
            .arg(&v1_so)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["scan", "--format=json", "-o"])
            .arg(&scan_baseline)
            .arg(&v1_so)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );

    // 1. Compatible v2 passes standalone and combined with --target=rhel-8 --require-hardening
    for base in [&exp_baseline, &scan_baseline] {
        let pass = Command::new(BINCOMPAT)
            .args([
                "check",
                "--target=rhel-8",
                "--require-hardening",
                "--exports-baseline",
            ])
            .arg(base)
            .arg(&v2_compat_so)
            .output()
            .unwrap();
        assert_eq!(
            pass.status.code(),
            Some(0),
            "compatible v2 should pass against {}:\n{}",
            base.display(),
            String::from_utf8_lossy(&pass.stdout)
        );
    }

    // 2. Breaking v2 fails unified gate with BOTH BC001/BC006 AND BC201/BC202/BC203 across all 7 formats
    for fmt in [
        "text", "json", "markdown", "sarif", "github", "html", "junit",
    ] {
        let out = Command::new(BINCOMPAT)
            .args([
                "check",
                "--target=rhel-8",
                "--require-nx",
                "--exports-baseline",
            ])
            .arg(&exp_baseline)
            .args(["--format", fmt])
            .arg(&v2_break_so)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 in format {fmt}"
        );
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(
            body.contains("arc4random"),
            "missing arc4random in {fmt}:\n{body}"
        );
        assert!(
            body.contains("widget_removed@@WIDGET_1.0"),
            "missing BC201 sym in {fmt}:\n{body}"
        );
        assert!(
            body.contains("WIDGET_LEGACY"),
            "missing BC202 verdef in {fmt}:\n{body}"
        );
        assert!(
            body.contains("widget_demoted@@WIDGET_1.0"),
            "missing BC203 demotion in {fmt}:\n{body}"
        );
        if fmt != "text" {
            for code in ["BC001", "BC006", "BC201", "BC202", "BC203"] {
                assert!(body.contains(code), "missing {code} in {fmt}:\n{body}");
            }
        }
        if fmt == "junit" {
            // BC001 + BC006 + BC202 + BC201 + BC203(type) + BC203(vis) + BC203(demoted) = 7 failures
            assert_valid_junit_xml(&body, 7, 7, 0);
        }
    }

    // 3. Direct library API check with Policy::exports_baseline
    let policy = Policy {
        exports_baseline: Some(ExportsBaseline::load(&exp_baseline).unwrap()),
        ..Policy::default()
    };
    assert!(!policy.is_empty());
    let cand = analyze_bytes(&fs::read(&v2_break_so).unwrap()).unwrap();
    let eval = policy.evaluate(&cand);
    assert!(!eval.passed);
    let junit = render_check(OutputFormat::Junit, "libwidget.so.1", &cand, &policy, &eval);
    assert_valid_junit_xml(&junit, 5, 5, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_exports_baseline_supports_toml_config_batch_soname_matching_tree_mode_and_error_diagnostics(
) {
    let dir = temp_dir("exports_baseline_batch_tree");
    let v1_dir = dir.join("v1");
    let v2_dir = dir.join("v2");
    let app_dir = dir.join("bundle");
    let lib_dir = app_dir.join("lib");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    let vd = [
        VerdefSpec {
            index: 1,
            flags: VER_FLG_BASE,
            name: "libalpha.so.1",
            parents: &[],
        },
        VerdefSpec {
            index: 2,
            flags: 0,
            name: "ALPHA_1.0",
            parents: &[],
        },
    ];
    let v1_alpha_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: false,
        soname: Some("libalpha.so.1"),
        needed: &[],
        rpath: None,
        runpath: None,
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        verdefs: &vd,
        exports: &[
            ExportSymSpec {
                name: "alpha_init",
                sym_type: STT_FUNC,
                visibility: STV_DEFAULT,
                versym: 2,
            },
            ExportSymSpec {
                name: "alpha_run",
                sym_type: STT_FUNC,
                visibility: STV_DEFAULT,
                versym: 2,
            },
        ],
        full_relro: true,
        nx: true,
        canary: true,
    });
    let v2_alpha_break_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: false,
        soname: Some("libalpha.so.1"),
        needed: &[],
        rpath: None,
        runpath: None,
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        verdefs: &vd,
        exports: &[ExportSymSpec {
            name: "alpha_init",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 2,
        }],
        full_relro: true,
        nx: true,
        canary: true,
    });
    let v1_nosoname_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: false,
        soname: None,
        needed: &[],
        rpath: None,
        runpath: None,
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        verdefs: &[],
        exports: &[ExportSymSpec {
            name: "beta_fn",
            sym_type: STT_FUNC,
            visibility: STV_DEFAULT,
            versym: 1,
        }],
        full_relro: true,
        nx: true,
        canary: true,
    });
    let exec_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: true,
        soname: None,
        needed: &["libalpha.so.1"],
        rpath: None,
        runpath: Some("$ORIGIN/lib"),
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        verdefs: &[],
        exports: &[],
        full_relro: true,
        nx: true,
        canary: true,
    });

    // v1 directory: libalpha.so.1.0 (SONAME libalpha.so.1) + libbeta.so (no SONAME)
    fs::write(v1_dir.join("libalpha.so.1.0"), &v1_alpha_bytes).unwrap();
    fs::write(v1_dir.join("libbeta.so"), &v1_nosoname_bytes).unwrap();

    // v2 directory: renamed libalpha.so.1.2 (same SONAME libalpha.so.1, missing alpha_run!)
    //               + libbeta.so (unchanged, matched by basename) + unrelated app binary
    fs::write(v2_dir.join("libalpha.so.1.2"), &v2_alpha_break_bytes).unwrap();
    fs::write(v2_dir.join("libbeta.so"), &v1_nosoname_bytes).unwrap();
    fs::write(v2_dir.join("tool_exec"), &exec_bytes).unwrap();

    // Save batch baseline JSON
    let batch_baseline = dir.join("batch_v1_exports.json");
    assert_eq!(
        Command::new(BINCOMPAT)
            .args(["exports", "-r", "--format=json", "-o"])
            .arg(&batch_baseline)
            .arg(&v1_dir)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );

    // 1. Batch directory check matches renamed libalpha.so.1.2 via SONAME and catches BC201
    let batch_out = Command::new(BINCOMPAT)
        .args([
            "check",
            "-r",
            "--target=rhel-8",
            "--format=json",
            "--exports-baseline",
        ])
        .arg(&batch_baseline)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(batch_out.status.code(), Some(1));
    let batch_s = String::from_utf8_lossy(&batch_out.stdout);
    assert!(
        batch_s.contains("BC201"),
        "expected BC201 in batch output:\n{batch_s}"
    );
    assert!(batch_s.contains("alpha_run@@ALPHA_1.0"));

    // 2. TOML config `exports_baseline = "batch_v1_exports.json"` resolved relative to config dir
    let cfg_path = dir.join("bincompat.toml");
    fs::write(
        &cfg_path,
        "target = \"rhel-8\"\nexports_baseline = \"batch_v1_exports.json\"\n",
    )
    .unwrap();
    let cfg_out = Command::new(BINCOMPAT)
        .args(["check", "-r", "-c"])
        .arg(&cfg_path)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(cfg_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&cfg_out.stdout).contains("alpha_run@@ALPHA_1.0"));

    // 3. check --tree catches exported ABI break on transitive dependency libalpha.so.1
    let app_path = app_dir.join("app");
    fs::write(&app_path, &exec_bytes).unwrap();
    fs::write(lib_dir.join("libalpha.so.1"), &v2_alpha_break_bytes).unwrap();
    let tree_out = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--target=rhel-8",
            "--format=junit",
            "--exports-baseline",
        ])
        .arg(&batch_baseline)
        .arg(&app_path)
        .output()
        .unwrap();
    assert_eq!(tree_out.status.code(), Some(1));
    let tree_xml = String::from_utf8_lossy(&tree_out.stdout);
    assert!(tree_xml.contains("BC201"));
    assert!(tree_xml.contains("alpha_run@@ALPHA_1.0"));
    assert_valid_junit_xml(&tree_xml, 2, 1, 0);

    // 4. Error diagnostics (exit code 2):
    // 4a. Corrupt baseline JSON
    let corrupt_json = dir.join("corrupt.json");
    fs::write(&corrupt_json, "{not valid json").unwrap();
    let bad_corrupt = Command::new(BINCOMPAT)
        .args(["check", "--exports-baseline"])
        .arg(&corrupt_json)
        .arg(v2_dir.join("libalpha.so.1.2"))
        .output()
        .unwrap();
    assert_eq!(bad_corrupt.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_corrupt.stderr).contains("invalid exports baseline"));

    // 4b. Unmatched single binary against batch baseline
    let unmatched_so = dir.join("libunknown.so");
    fs::write(
        &unmatched_so,
        build_elf(&SynthElfSpec {
            is_pie_exec: false,
            soname: Some("libunknown.so.9"),
            needed: &[],
            rpath: None,
            runpath: None,
            glibc_tag: Some("GLIBC_2.28"),
            glibc_sym: Some("getrandom"),
            verdefs: &[],
            exports: &[],
            full_relro: true,
            nx: true,
            canary: true,
        }),
    )
    .unwrap();
    let bad_unmatched = Command::new(BINCOMPAT)
        .args(["check", "--exports-baseline"])
        .arg(&batch_baseline)
        .arg(&unmatched_so)
        .output()
        .unwrap();
    assert_eq!(bad_unmatched.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_unmatched.stderr).contains("did not match any entry"));

    // 4c. Batch directory where zero binaries match any baseline entry
    let unmatched_dir = dir.join("unmatched_dir");
    fs::create_dir_all(&unmatched_dir).unwrap();
    fs::write(
        unmatched_dir.join("libunknown.so"),
        fs::read(&unmatched_so).unwrap(),
    )
    .unwrap();
    let bad_batch_unmatched = Command::new(BINCOMPAT)
        .args(["check", "-r", "--exports-baseline"])
        .arg(&batch_baseline)
        .arg(&unmatched_dir)
        .output()
        .unwrap();
    assert_eq!(bad_batch_unmatched.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_batch_unmatched.stderr).contains("no checked binary matched")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn junit_xml_format_renders_valid_escaped_xml_across_scan_check_tree_and_diff() {
    let dir = temp_dir("junit_all_commands");
    let v1_dir = dir.join("v1");
    let v2_dir = dir.join("v2");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();

    // Inject hostile XML characters (&, <, >, ", ', and illegal XML 1.0 BEL 0x07) into RPATH and symbol names
    let hostile_rpath = "/opt/<evil>&\"'dir\x07/lib";
    let clean_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: true,
        soname: None,
        needed: &["libmissing_dep.so.1"],
        rpath: None,
        runpath: None,
        glibc_tag: Some("GLIBC_2.28"),
        glibc_sym: Some("getrandom"),
        verdefs: &[],
        exports: &[],
        full_relro: true,
        nx: true,
        canary: true,
    });
    let hostile_bytes = build_elf(&SynthElfSpec {
        is_pie_exec: true,
        soname: None,
        needed: &["lib<extra>&\"'.so"],
        rpath: Some(hostile_rpath),
        runpath: None,
        glibc_tag: Some("GLIBC_2.36"),
        glibc_sym: Some("sym_<a&b>\"'\x07"),
        verdefs: &[],
        exports: &[],
        full_relro: true,
        nx: true,
        canary: true,
    });

    let p_clean = v1_dir.join("app");
    let p_hostile = v2_dir.join("app");
    let p_added = v2_dir.join("extra_app");
    fs::write(&p_clean, &clean_bytes).unwrap();
    fs::write(&p_hostile, &hostile_bytes).unwrap();
    fs::write(&p_added, &clean_bytes).unwrap();

    // 1. Single and batch scan --format junit
    let scan_one = Command::new(BINCOMPAT)
        .args(["scan", "--format=junit"])
        .arg(&p_clean)
        .output()
        .unwrap();
    assert_eq!(scan_one.status.code(), Some(0));
    assert_valid_junit_xml(&String::from_utf8_lossy(&scan_one.stdout), 1, 0, 0);

    let scan_batch = Command::new(BINCOMPAT)
        .args(["scan", "-r", "--format=junit"])
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(scan_batch.status.code(), Some(0));
    assert_valid_junit_xml(&String::from_utf8_lossy(&scan_batch.stdout), 2, 0, 0);

    // 2. Single check --format junit (pass + hostile fail escaping)
    let check_pass = Command::new(BINCOMPAT)
        .args(["check", "--target=rhel-8", "--format=junit"])
        .arg(&p_clean)
        .output()
        .unwrap();
    assert_eq!(check_pass.status.code(), Some(0));
    assert_valid_junit_xml(&String::from_utf8_lossy(&check_pass.stdout), 1, 0, 0);

    let check_fail = Command::new(BINCOMPAT)
        .args([
            "check",
            "--target=rhel-8",
            "--forbid-rpath",
            "--format=junit",
        ])
        .arg(&p_hostile)
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(1));
    let check_fail_xml = String::from_utf8_lossy(&check_fail.stdout);
    assert_valid_junit_xml(&check_fail_xml, 2, 2, 0);
    assert!(check_fail_xml.contains("&lt;evil&gt;&amp;&quot;&apos;dir/lib"));
    assert!(check_fail_xml.contains("sym_&lt;a&amp;b&gt;&quot;&apos;"));

    // 3. check --tree --format junit with and without --fail-on-missing
    let tree_skip_missing = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--target=rhel-8",
            "--format=junit",
        ])
        .arg(&p_clean)
        .output()
        .unwrap();
    assert_eq!(tree_skip_missing.status.code(), Some(0));
    assert_valid_junit_xml(&String::from_utf8_lossy(&tree_skip_missing.stdout), 2, 0, 1);

    let tree_fail_missing = Command::new(BINCOMPAT)
        .args([
            "check",
            "--tree",
            "--no-default-paths",
            "--target=rhel-8",
            "--fail-on-missing",
            "--format=junit",
        ])
        .arg(&p_clean)
        .output()
        .unwrap();
    assert_eq!(tree_fail_missing.status.code(), Some(1));
    let tree_fail_xml = String::from_utf8_lossy(&tree_fail_missing.stdout);
    assert_valid_junit_xml(&tree_fail_xml, 2, 1, 0);
    assert!(tree_fail_xml.contains("type=\"MissingDependency\""));

    // 4. Single and batch diff --format junit (pass + hostile fail + added inventory skipped)
    let diff_pass = Command::new(BINCOMPAT)
        .args(["diff", "--format=junit"])
        .arg(&p_clean)
        .arg(&p_clean)
        .output()
        .unwrap();
    assert_eq!(diff_pass.status.code(), Some(0));
    assert_valid_junit_xml(&String::from_utf8_lossy(&diff_pass.stdout), 1, 0, 0);

    let diff_fail = Command::new(BINCOMPAT)
        .args(["diff", "--format=junit"])
        .arg(&p_clean)
        .arg(&p_hostile)
        .output()
        .unwrap();
    assert_eq!(diff_fail.status.code(), Some(1));
    let diff_fail_xml = String::from_utf8_lossy(&diff_fail.stdout);
    // BC101 (added needed) + BC102 (GLIBC bumped) + BC104 (added DT_RPATH) = 3 failures
    assert_valid_junit_xml(&diff_fail_xml, 3, 3, 0);
    assert!(diff_fail_xml.contains("lib&lt;extra&gt;&amp;&quot;&apos;.so"));

    let diff_batch = Command::new(BINCOMPAT)
        .args(["diff", "-r", "--format=junit"])
        .arg(&v1_dir)
        .arg(&v2_dir)
        .output()
        .unwrap();
    assert_eq!(diff_batch.status.code(), Some(1));
    let diff_batch_xml = String::from_utf8_lossy(&diff_batch.stdout);
    // 3 failures on matched `app` + 1 skipped inventory entry for `extra_app` = 4 tests
    assert_valid_junit_xml(&diff_batch_xml, 4, 3, 1);

    // Direct library render_diff JUnit test
    let a1 = analyze_bytes(&clean_bytes).unwrap();
    let a2 = analyze_bytes(&hostile_bytes).unwrap();
    let d = bincompat::diff_analyses(&a1, &a2);
    let rendered = render_diff(OutputFormat::Junit, "v1/app", "v2/app", &d);
    assert_valid_junit_xml(&rendered, 3, 3, 0);

    let _ = fs::remove_dir_all(&dir);
}

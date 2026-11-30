use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    all_matrix_targets, analyze_bytes, evaluate_matrix, render_matrix, HtmlTheme, MatrixMetadata,
    MatrixRenderOptions, OutputFormat, Policy,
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

struct ImportSym<'a> {
    name: &'a str,
    tag: &'a str,
    weak: bool,
}

struct SynthElfSpec<'a> {
    is_static: bool,
    is_pie_or_dso: bool,
    interpreter: Option<&'a str>,
    soname: Option<&'a str>,
    needed: &'a [&'a str],
    runpath: Option<&'a str>,
    imports: &'a [ImportSym<'a>],
    full_relro: bool,
    nx_enabled: bool,
    has_canary: bool,
}

fn build_synthetic_elf(spec: &SynthElfSpec<'_>) -> Vec<u8> {
    if spec.is_static {
        // Minimal static ELF64 binary (no PT_DYNAMIC, no PT_INTERP).
        let phnum: u16 = 2; // PT_LOAD, PT_GNU_STACK
        let phoff = 64usize;
        let total = align_up(phoff + usize::from(phnum) * 56 + 64, 16);
        let mut body = vec![0u8; total];
        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, if spec.is_pie_or_dso { 3 } else { 2 }); // ET_DYN / ET_EXEC
        put_u16(&mut ehdr, 62); // EM_X86_64
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x1000);
        put_u64(&mut ehdr, phoff as u64);
        put_u64(&mut ehdr, 0);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, phnum);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 0);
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
        push_phdr(&mut phdrs, 1, 5, 0, total as u64); // PT_LOAD
        let stack_flags = if spec.nx_enabled { 6 } else { 7 }; // RW vs RWX
        push_phdr(&mut phdrs, 0x6474_e551, stack_flags, 0, 0); // PT_GNU_STACK
        body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);
        return body;
    }

    let mut dynstr = StrTab::new();
    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let runpath_off = spec.runpath.map(|s| dynstr.push(s));

    // Deduplicate version tags for SHT_GNU_VERNEED (under libc.so.6)
    let mut unique_tags: Vec<&str> = Vec::new();
    for imp in spec.imports {
        if !unique_tags.contains(&imp.tag) {
            unique_tags.push(imp.tag);
        }
    }

    let mut verneed_bytes = Vec::new();
    if !unique_tags.is_empty() {
        let lib_off = dynstr.push("libc.so.6");
        let cnt = u16::try_from(unique_tags.len()).unwrap();
        put_u16(&mut verneed_bytes, 1); // vn_version
        put_u16(&mut verneed_bytes, cnt); // vn_cnt
        put_u32(&mut verneed_bytes, lib_off); // vn_file
        put_u32(&mut verneed_bytes, 16); // vn_aux
        put_u32(&mut verneed_bytes, 0); // vn_next
        for (i, tag) in unique_tags.iter().enumerate() {
            let tag_off = dynstr.push(tag);
            let vna_other = u16::try_from(i + 2).unwrap();
            let vna_next = if i + 1 < unique_tags.len() { 16u32 } else { 0 };
            put_u32(&mut verneed_bytes, 0); // vna_hash
            put_u16(&mut verneed_bytes, 0); // vna_flags
            put_u16(&mut verneed_bytes, vna_other); // vna_other
            put_u32(&mut verneed_bytes, tag_off); // vna_name
            put_u32(&mut verneed_bytes, vna_next); // vna_next
        }
    }

    // Build .dynsym and .gnu.version
    let mut dynsym_bytes = Vec::new();
    let mut versym_bytes = Vec::new();
    dynsym_bytes.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    put_u16(&mut versym_bytes, 0);
    for imp in spec.imports {
        let name_off = dynstr.push(imp.name);
        let ver_idx = unique_tags
            .iter()
            .position(|&t| t == imp.tag)
            .map(|p| u16::try_from(p + 2).unwrap())
            .unwrap();
        let bind = if imp.weak { 2u8 } else { 1u8 }; // STB_WEAK vs STB_GLOBAL
        put_u32(&mut dynsym_bytes, name_off);
        dynsym_bytes.push((bind << 4) | 2); // STT_FUNC
        dynsym_bytes.push(0); // STV_DEFAULT
        put_u16(&mut dynsym_bytes, 0); // SHN_UNDEF
        put_u64(&mut dynsym_bytes, 0);
        put_u64(&mut dynsym_bytes, 0);
        put_u16(&mut versym_bytes, ver_idx);
    }
    if spec.has_canary {
        let canary_off = dynstr.push("__stack_chk_fail");
        put_u32(&mut dynsym_bytes, canary_off);
        dynsym_bytes.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        dynsym_bytes.push(0);
        put_u16(&mut dynsym_bytes, 0); // SHN_UNDEF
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

    let mut phnum: u16 = 3; // PT_LOAD, PT_DYNAMIC, PT_GNU_STACK
    if spec.interpreter.is_some() {
        phnum += 1;
    }
    if spec.full_relro {
        phnum += 1;
    }
    let phoff = 64usize;
    let payload_start = align_up(phoff + usize::from(phnum) * 56, 16);
    let mut body = vec![0u8; payload_start];

    let (interp_off, interp_len) = if let Some(interp) = spec.interpreter {
        let off = body.len();
        body.extend_from_slice(interp.as_bytes());
        body.push(0);
        let len = interp.len() + 1;
        pad_to(&mut body, 8);
        (off, len)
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

    let mut dynamic_bytes = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic_bytes, 1); // DT_NEEDED
        put_u64(&mut dynamic_bytes, u64::from(*off));
    }
    if let Some(off) = soname_off {
        put_i64(&mut dynamic_bytes, 14); // DT_SONAME
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if let Some(off) = runpath_off {
        put_i64(&mut dynamic_bytes, 29); // DT_RUNPATH
        put_u64(&mut dynamic_bytes, u64::from(off));
    }
    if spec.full_relro {
        put_i64(&mut dynamic_bytes, 24); // DT_BIND_NOW
        put_u64(&mut dynamic_bytes, 0);
    }
    if spec.is_pie_or_dso && spec.soname.is_none() {
        put_i64(&mut dynamic_bytes, 0x6fff_fffb); // DT_FLAGS_1
        let df1 = if spec.full_relro {
            0x0800_0001u64 // DF_1_PIE | DF_1_NOW
        } else {
            0x0800_0000u64 // DF_1_PIE
        };
        put_u64(&mut dynamic_bytes, df1);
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

    struct ShdrEntry {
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
        ShdrEntry {
            name: 0,
            ty: 0,
            off: 0,
            sz: 0,
            link: 0,
            info: 0,
            align: 0,
            entsize: 0,
        },
        ShdrEntry {
            name: sh_dynstr,
            ty: 3,
            off: dynstr_off as u64,
            sz: dynstr.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        ShdrEntry {
            name: sh_dynsym,
            ty: 11,
            off: dynsym_off as u64,
            sz: dynsym_bytes.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 24,
        },
        ShdrEntry {
            name: sh_versym,
            ty: 0x6fff_ffff,
            off: versym_off as u64,
            sz: versym_bytes.len() as u64,
            link: 2,
            info: 0,
            align: 2,
            entsize: 2,
        },
        ShdrEntry {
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
    if !verneed_bytes.is_empty() {
        shdrs.push(ShdrEntry {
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
    let shstr_idx = u16::try_from(shdrs.len()).unwrap();
    shdrs.push(ShdrEntry {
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
    put_u16(&mut ehdr, if spec.is_pie_or_dso { 3 } else { 2 }); // ET_DYN / ET_EXEC
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, if spec.soname.is_some() { 0 } else { 0x1000 });
    put_u64(&mut ehdr, phoff as u64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phnum);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, shstr_idx);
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
    let stack_flags = if spec.nx_enabled { 6 } else { 7 };
    push_phdr(&mut phdrs, 0x6474_e551, stack_flags, 0, 0); // PT_GNU_STACK
    if spec.interpreter.is_some() {
        push_phdr(&mut phdrs, 3, 4, interp_off as u64, interp_len as u64); // PT_INTERP
    }
    if spec.full_relro {
        push_phdr(&mut phdrs, 0x6474_e552, 4, dynamic_off as u64, 64); // PT_GNU_RELRO
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    body
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_matrix_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn matrix_evaluates_glibc_floors_static_musl_dynamic_musl_and_hardening_blockers() {
    let targets = all_matrix_targets();
    assert_eq!(targets.len(), 15);

    // 1. GLIBC 2.17 binary -> oldest glibc = centos-7, all 14 glibc pass, alpine fails BC008.
    let g217 = analyze_bytes(&build_synthetic_elf(&SynthElfSpec {
        is_static: false,
        is_pie_or_dso: true,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        soname: None,
        needed: &["libc.so.6"],
        runpath: None,
        imports: &[ImportSym {
            name: "clock_gettime",
            tag: "GLIBC_2.17",
            weak: false,
        }],
        full_relro: true,
        nx_enabled: true,
        has_canary: true,
    }))
    .unwrap();
    let r217 = evaluate_matrix(
        &[("app_217".to_string(), g217)],
        &Policy::default(),
        &targets,
        MatrixMetadata::default(),
    );
    assert_eq!(
        r217.overall_oldest_glibc_target.as_deref(),
        Some("centos-7")
    );
    assert_eq!(r217.overall_supported_targets.len(), 14);
    assert!(!r217.overall_supported_targets.iter().any(|t| t == "alpine"));
    let alpine_cell = r217.entries[0]
        .results
        .iter()
        .find(|r| r.target_id == "alpine")
        .unwrap();
    assert!(!alpine_cell.passed);
    assert_eq!(alpine_cell.blocking_rules, vec!["BC008"]);

    // 2. GLIBC 2.28 binary -> oldest glibc = rhel-8; centos-7 & amazon-linux-2 fail BC001.
    let g228 = analyze_bytes(&build_synthetic_elf(&SynthElfSpec {
        is_static: false,
        is_pie_or_dso: true,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        soname: None,
        needed: &["libc.so.6"],
        runpath: None,
        imports: &[ImportSym {
            name: "fcntl64",
            tag: "GLIBC_2.28",
            weak: false,
        }],
        full_relro: true,
        nx_enabled: true,
        has_canary: true,
    }))
    .unwrap();
    let r228 = evaluate_matrix(
        &[("app_228".to_string(), g228)],
        &Policy::default(),
        &targets,
        MatrixMetadata::default(),
    );
    assert_eq!(r228.overall_oldest_glibc_target.as_deref(), Some("rhel-8"));
    let c7 = r228.entries[0]
        .results
        .iter()
        .find(|r| r.target_id == "centos-7")
        .unwrap();
    assert!(!c7.passed);
    assert_eq!(c7.blocking_rules, vec!["BC001"]);
    assert!(c7.reasons[0].contains("GLIBC_2.28"));

    // 3. Static musl binary -> passes ALL 15 targets including alpine!
    let static_musl = analyze_bytes(&build_synthetic_elf(&SynthElfSpec {
        is_static: true,
        is_pie_or_dso: true,
        interpreter: None,
        soname: None,
        needed: &[],
        runpath: None,
        imports: &[],
        full_relro: false,
        nx_enabled: true,
        has_canary: false,
    }))
    .unwrap();
    let r_static = evaluate_matrix(
        &[("static_musl".to_string(), static_musl)],
        &Policy::default(),
        &targets,
        MatrixMetadata::default(),
    );
    assert_eq!(r_static.overall_supported_targets.len(), 15);
    assert!(r_static
        .overall_supported_targets
        .iter()
        .any(|t| t == "alpine"));
    assert_eq!(
        r_static.overall_oldest_glibc_target.as_deref(),
        Some("centos-7")
    );

    // 4. Dynamic musl binary -> passes ONLY alpine, fails every glibc target with BC008.
    let dyn_musl = analyze_bytes(&build_synthetic_elf(&SynthElfSpec {
        is_static: false,
        is_pie_or_dso: true,
        interpreter: Some("/lib/ld-musl-x86_64.so.1"),
        soname: None,
        needed: &["libc.musl-x86_64.so.1"],
        runpath: None,
        imports: &[],
        full_relro: true,
        nx_enabled: true,
        has_canary: true,
    }))
    .unwrap();
    let r_dyn_musl = evaluate_matrix(
        &[("dyn_musl".to_string(), dyn_musl)],
        &Policy::default(),
        &targets,
        MatrixMetadata::default(),
    );
    assert_eq!(r_dyn_musl.overall_supported_targets, vec!["alpine"]);
    assert_eq!(r_dyn_musl.overall_oldest_glibc_target, None);
    let u24 = r_dyn_musl.entries[0]
        .results
        .iter()
        .find(|r| r.target_id == "ubuntu-24.04")
        .unwrap();
    assert!(!u24.passed);
    assert_eq!(u24.blocking_rules, vec!["BC008"]);

    // 5. Missing RELRO and NX under --require-hardening -> fails ALL targets with BC005, BC006, BC007.
    let unhardened = analyze_bytes(&build_synthetic_elf(&SynthElfSpec {
        is_static: false,
        is_pie_or_dso: true,
        interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
        soname: None,
        needed: &["libc.so.6"],
        runpath: None,
        imports: &[ImportSym {
            name: "clock_gettime",
            tag: "GLIBC_2.17",
            weak: false,
        }],
        full_relro: false,
        nx_enabled: false,
        has_canary: false,
    }))
    .unwrap();
    let mut hard_policy = Policy::default();
    hard_policy.enable_standard_hardening();
    let r_hard = evaluate_matrix(
        &[("unhardened".to_string(), unhardened)],
        &hard_policy,
        &targets,
        MatrixMetadata::default(),
    );
    assert!(r_hard.overall_supported_targets.is_empty());
    assert_eq!(r_hard.overall_oldest_glibc_target, None);
    let rhel8 = r_hard.entries[0]
        .results
        .iter()
        .find(|r| r.target_id == "rhel-8")
        .unwrap();
    assert!(!rhel8.passed);
    assert!(rhel8.blocking_rules.contains(&"BC005".to_string()));
    assert!(rhel8.blocking_rules.contains(&"BC006".to_string()));
    assert!(rhel8.blocking_rules.contains(&"BC007".to_string()));
}

#[test]
fn cli_matrix_supports_targets_suppressions_config_recursive_and_all_four_formats() {
    let dir = temp_test_dir("cli_formats");
    let sub = dir.join("bin");
    fs::create_dir_all(&sub).unwrap();

    // Binary A: GLIBC_2.28
    let app_a = sub.join("app_228.elf");
    fs::write(
        &app_a,
        build_synthetic_elf(&SynthElfSpec {
            is_static: false,
            is_pie_or_dso: true,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            soname: None,
            needed: &["libc.so.6"],
            runpath: None,
            imports: &[ImportSym {
                name: "fcntl64",
                tag: "GLIBC_2.28",
                weak: false,
            }],
            full_relro: true,
            nx_enabled: true,
            has_canary: true,
        }),
    )
    .unwrap();

    // Binary B: strong GLIBC_2.34 + weak GLIBC_2.36
    let app_b = sub.join("app_234_weak.elf");
    fs::write(
        &app_b,
        build_synthetic_elf(&SynthElfSpec {
            is_static: false,
            is_pie_or_dso: true,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            soname: None,
            needed: &["libc.so.6"],
            runpath: None,
            imports: &[
                ImportSym {
                    name: "pthread_create",
                    tag: "GLIBC_2.34",
                    weak: false,
                },
                ImportSym {
                    name: "arc4random_weak",
                    tag: "GLIBC_2.36",
                    weak: true,
                },
            ],
            full_relro: true,
            nx_enabled: true,
            has_canary: true,
        }),
    )
    .unwrap();

    // Non-ELF file and excluded file
    fs::write(sub.join("README.txt"), b"not an elf\n").unwrap();
    fs::write(sub.join("skip.debug"), b"not an elf\n").unwrap();

    // 1. Single binary with --ignore-weak-symbols moves oldest_glibc_target from debian-12 to rhel-9
    let out_default = Command::new(BINCOMPAT)
        .args(["matrix", "--format=json"])
        .arg(&app_b)
        .output()
        .unwrap();
    assert_eq!(out_default.status.code(), Some(0));
    let json_default = String::from_utf8(out_default.stdout).unwrap();
    assert!(json_default.contains("\"oldest_glibc_target\": \"debian-12\""));

    let out_weak = Command::new(BINCOMPAT)
        .args(["matrix", "--ignore-weak-symbols", "--format=json"])
        .arg(&app_b)
        .output()
        .unwrap();
    assert_eq!(out_weak.status.code(), Some(0));
    let json_weak = String::from_utf8(out_weak.stdout).unwrap();
    assert!(json_weak.contains("\"oldest_glibc_target\": \"rhel-9\""));
    assert!(json_weak.contains("arc4random_weak@GLIBC_2.36"));

    // 2. --allow-symbol also suppresses arc4random_weak@GLIBC_2.36
    let out_allow = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "--allow-symbol=arc4random_weak@GLIBC_2.36",
            "--format=json",
        ])
        .arg(&app_b)
        .output()
        .unwrap();
    assert_eq!(out_allow.status.code(), Some(0));
    let json_allow = String::from_utf8(out_allow.stdout).unwrap();
    assert!(json_allow.contains("\"oldest_glibc_target\": \"rhel-9\""));

    // 3. --targets subset with aliases out of chronological order still finds oldest glibc = rhel-8
    let out_subset = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "--targets=ubuntu-22.04,rocky-8,musl",
            "--format=json",
        ])
        .arg(&app_a)
        .output()
        .unwrap();
    assert_eq!(out_subset.status.code(), Some(0));
    let json_subset = String::from_utf8(out_subset.stdout).unwrap();
    assert!(json_subset.contains("\"target_count\": 3"));
    assert!(json_subset.contains("\"oldest_glibc_target\": \"rhel-8\""));
    assert!(json_subset.contains("\"supported_targets\": [\"ubuntu-22.04\", \"rhel-8\"]"));

    // 4. --config TOML with hardening + exclude + ignore_weak_symbols
    let cfg_path = dir.join("bincompat.toml");
    fs::write(
        &cfg_path,
        "target = \"centos-7\"\nrequire_hardening = true\nignore_weak_symbols = true\nexclude = [\"*.debug\"]\n",
    )
    .unwrap();
    let html_out = dir.join("matrix_dark.html");
    let out_rec = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "-r",
            "--config",
            cfg_path.to_str().unwrap(),
            "--targets=centos-7,rhel-8,rhel-9,ubuntu-24.04,alpine",
            "--format=html",
            "--theme=dark",
            "-o",
            html_out.to_str().unwrap(),
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        out_rec.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_rec.stderr)
    );
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("color-scheme: dark;"));
    assert!(!html.contains("<script"));
    assert!(html.contains("rhel-9"));
    assert!(html.contains("BC001"));
    assert!(html.contains("BC008"));

    // 5. Text and Markdown formats on recursive directory
    for fmt in ["text", "markdown"] {
        let out = Command::new(BINCOMPAT)
            .args([
                "matrix",
                "-r",
                "--ignore-weak-symbols",
                "--targets=centos-7,rhel-8,rhel-9,alpine",
                "--format",
                fmt,
            ])
            .arg(&sub)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let rendered = String::from_utf8(out.stdout).unwrap();
        assert!(rendered.contains("rhel-9"), "{fmt} missing oldest target");
        assert!(rendered.contains("BC001"), "{fmt} missing BC001");
        assert!(rendered.contains("BC008"), "{fmt} missing BC008");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_matrix_tree_evaluates_transitive_dependency_closure_and_escapes_html_xss() {
    let dir = temp_test_dir("tree_and_xss");
    let bin_dir = dir.join("bin");
    let lib_dir = dir.join("lib");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    // Root binary requires only GLIBC_2.17, but links libhelper.so.1 via $ORIGIN/../lib
    // plus an unresolved libmissing.so.9.
    let app_path = bin_dir.join("myapp");
    fs::write(
        &app_path,
        build_synthetic_elf(&SynthElfSpec {
            is_static: false,
            is_pie_or_dso: true,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            soname: None,
            needed: &["libhelper.so.1", "libmissing.so.9"],
            runpath: Some("$ORIGIN/../lib"),
            imports: &[ImportSym {
                name: "clock_gettime",
                tag: "GLIBC_2.17",
                weak: false,
            }],
            full_relro: true,
            nx_enabled: true,
            has_canary: true,
        }),
    )
    .unwrap();

    // Transitive dependency pulls in GLIBC_2.34 and carries an XSS payload in SONAME.
    let helper_path = lib_dir.join("libhelper.so.1");
    fs::write(
        &helper_path,
        build_synthetic_elf(&SynthElfSpec {
            is_static: false,
            is_pie_or_dso: true,
            interpreter: None,
            soname: Some("libhelper.so.1<script>alert(1)</script>"),
            needed: &[],
            runpath: None,
            imports: &[ImportSym {
                name: "pthread_create",
                tag: "GLIBC_2.34",
                weak: false,
            }],
            full_relro: true,
            nx_enabled: true,
            has_canary: true,
        }),
    )
    .unwrap();

    // Without --tree: app alone supports centos-7
    let out_direct = Command::new(BINCOMPAT)
        .args(["matrix", "--format=json"])
        .arg(&app_path)
        .output()
        .unwrap();
    assert_eq!(out_direct.status.code(), Some(0));
    let json_direct = String::from_utf8(out_direct.stdout).unwrap();
    assert!(json_direct.contains("\"oldest_glibc_target\": \"centos-7\""));

    // With --tree --no-default-paths: closure includes libhelper.so.1 (GLIBC_2.34),
    // raising overall oldest_glibc_target from centos-7 to rhel-9 and noting libmissing.so.9!
    let out_tree = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "--tree",
            "--no-default-paths",
            "--targets=centos-7,rhel-8,rhel-9,ubuntu-24.04",
            "--format=json",
        ])
        .arg(&app_path)
        .output()
        .unwrap();
    assert_eq!(
        out_tree.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_tree.stderr)
    );
    let json_tree = String::from_utf8(out_tree.stdout).unwrap();
    assert!(json_tree.contains("\"tree_mode\": true"));
    assert!(json_tree.contains("\"scanned\": 2"));
    assert!(json_tree.contains("\"oldest_glibc_target\": \"rhel-9\""));
    assert!(json_tree.contains("\"missing_libraries\": [\"libmissing.so.9\"]"));

    // HTML output with --theme=light must escape the XSS payload in SONAME and in-memory path!
    let out_html = Command::new(BINCOMPAT)
        .args([
            "matrix",
            "--tree",
            "--no-default-paths",
            "--targets=centos-7,rhel-9",
            "--format=html",
            "--theme=light",
        ])
        .arg(&app_path)
        .output()
        .unwrap();
    assert_eq!(out_html.status.code(), Some(0));
    let html = String::from_utf8(out_html.stdout).unwrap();
    assert!(html.contains("color-scheme: light;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // In-memory HTML escaping test for XSS inside path string as well (NTFS-safe!)
    let analysis = analyze_bytes(&fs::read(&helper_path).unwrap()).unwrap();
    let report = evaluate_matrix(
        &[("<img src=x onerror=alert('xss')>".to_string(), analysis)],
        &Policy::default(),
        &all_matrix_targets()[..3],
        MatrixMetadata::default(),
    );
    let mem_html = render_matrix(
        OutputFormat::Html,
        &report,
        MatrixRenderOptions {
            theme: HtmlTheme::Auto,
        },
    )
    .unwrap();
    assert!(mem_html.contains("prefers-color-scheme: dark"));
    assert!(!mem_html.contains("<img "));
    assert!(mem_html.contains("&lt;img src=x onerror=alert(&#39;xss&#39;)&gt;"));

    // Reject unsupported formats and tree-only flags without --tree
    for bad_args in [
        vec!["matrix", "--format=sarif"],
        vec!["matrix", "--format=junit"],
        vec!["matrix", "--no-default-paths"],
    ] {
        let out = Command::new(BINCOMPAT)
            .args(&bad_args)
            .arg(&app_path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {:?}",
            bad_args
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{analyze_bytes, CheckBaseline, Policy, RelroStatus};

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

#[derive(Clone, Copy)]
struct SymReq<'a> {
    name: &'a str,
    tag: &'a str,
}

#[derive(Clone)]
struct SynthElf<'a> {
    is_pie: bool,
    soname: Option<&'a str>,
    needed: &'a [&'a str],
    rpath: Option<&'a str>,
    reqs: &'a [SymReq<'a>],
    relro: RelroStatus,
    nx: bool,
    canary: bool,
    x86_isa_level: Option<u8>,
}

fn build_elf(spec: &SynthElf<'_>) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let rpath_off = spec.rpath.map(|s| dynstr.push(s));

    // Assign version indices starting at 2 for each unique tag.
    let mut tags: Vec<&str> = Vec::new();
    for req in spec.reqs {
        if !tags.contains(&req.tag) {
            tags.push(req.tag);
        }
    }
    let mut tag_offs: Vec<(u16, u32)> = Vec::new();
    for (i, tag) in tags.iter().enumerate() {
        tag_offs.push((u16::try_from(2 + i).unwrap(), dynstr.push(tag)));
    }
    let libc_name_off = if !tags.is_empty() {
        Some(dynstr.push("libc.so.6"))
    } else {
        None
    };

    // Build .dynsym and .gnu.version
    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    // Null symbol (index 0)
    dynsym.resize(24, 0);
    put_u16(&mut versym, 0);

    for req in spec.reqs {
        let name_off = dynstr.push(req.name);
        let ver_idx = tags
            .iter()
            .position(|t| *t == req.tag)
            .map(|i| u16::try_from(2 + i).unwrap())
            .unwrap();
        put_u32(&mut dynsym, name_off);
        dynsym.push((1u8 << 4) | 2u8); // STB_GLOBAL | STT_FUNC
        dynsym.push(0);
        put_u16(&mut dynsym, 0); // SHN_UNDEF
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, ver_idx);
    }
    if spec.canary {
        let name_off = dynstr.push("__stack_chk_fail");
        put_u32(&mut dynsym, name_off);
        dynsym.push((1u8 << 4) | 2u8);
        dynsym.push(0);
        put_u16(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u64(&mut dynsym, 0);
        put_u16(&mut versym, 1);
    }

    // Build .gnu.version_r if any tags
    let mut verneed = Vec::new();
    if let Some(lib_off) = libc_name_off {
        let cnt = u16::try_from(tag_offs.len()).unwrap();
        put_u16(&mut verneed, 1); // vn_version
        put_u16(&mut verneed, cnt); // vn_cnt
        put_u32(&mut verneed, lib_off); // vn_file
        put_u32(&mut verneed, 16); // vn_aux
        put_u32(&mut verneed, 0); // vn_next
        for (idx, (ver_idx, name_off)) in tag_offs.iter().enumerate() {
            let next = if idx + 1 < tag_offs.len() { 16u32 } else { 0 };
            put_u32(&mut verneed, 0x1234 + u32::from(*ver_idx));
            put_u16(&mut verneed, 0);
            put_u16(&mut verneed, *ver_idx);
            put_u32(&mut verneed, *name_off);
            put_u32(&mut verneed, next);
        }
    }

    // Optional .note.gnu.property for x86-64 ISA level
    let mut gnu_prop = Vec::new();
    if let Some(level) = spec.x86_isa_level {
        let mask: u32 = match level {
            1 => 1,
            2 => 1 | 2,
            3 => 1 | 2 | 4,
            _ => 1 | 2 | 4 | 8,
        };
        // Note header: namesz=4 ("GNU\0"), descsz=16, type=5 (NT_GNU_PROPERTY_TYPE_0)
        put_u32(&mut gnu_prop, 4);
        put_u32(&mut gnu_prop, 16);
        put_u32(&mut gnu_prop, 5);
        gnu_prop.extend_from_slice(b"GNU\0");
        // Property: GNU_PROPERTY_X86_ISA_1_NEEDED = 0xc0008002, datasz=4, mask, 4 bytes pad
        put_u32(&mut gnu_prop, 0xc000_8002);
        put_u32(&mut gnu_prop, 4);
        put_u32(&mut gnu_prop, mask);
        put_u32(&mut gnu_prop, 0);
    }

    // Build .dynamic entries
    let mut dynamic = Vec::new();
    if let Some(off) = soname_off {
        put_i64(&mut dynamic, 14); // DT_SONAME
        put_u64(&mut dynamic, u64::from(off));
    }
    for off in &needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(*off));
    }
    if let Some(off) = rpath_off {
        put_i64(&mut dynamic, 15); // DT_RPATH
        put_u64(&mut dynamic, u64::from(off));
    }
    if spec.relro == RelroStatus::Full {
        put_i64(&mut dynamic, 24); // DT_BIND_NOW
        put_u64(&mut dynamic, 0);
    }
    put_i64(&mut dynamic, 0); // DT_NULL
    put_u64(&mut dynamic, 0);

    let mut shstrtab = StrTab::new();
    let s_dynstr = shstrtab.push(".dynstr");
    let s_dynsym = shstrtab.push(".dynsym");
    let s_dynamic = shstrtab.push(".dynamic");
    let s_versym = shstrtab.push(".gnu.version");
    let s_verneed = shstrtab.push(".gnu.version_r");
    let s_prop = shstrtab.push(".note.gnu.property");
    let s_shstrtab = shstrtab.push(".shstrtab");

    // Program headers: PT_LOAD + PT_GNU_STACK + optional PT_GNU_RELRO
    type PhdrTuple = (u32, u32, u64, u64, u64, u64, u64, u64);
    let stack_flags = if spec.nx { 6 } else { 7 }; // PF_R|PF_W vs PF_R|PF_W|PF_X
    let mut phdrs: Vec<PhdrTuple> = vec![
        (1, 5, 0, 0x40_0000, 0x40_0000, 0x1000, 0x1000, 0x1000), // PT_LOAD
        (0x6474_e551, stack_flags, 0, 0, 0, 0, 0, 16),           // PT_GNU_STACK
    ];
    if spec.relro != RelroStatus::None {
        phdrs.push((0x6474_e552, 4, 0, 0x40_0000, 0x40_0000, 0x100, 0x100, 8)); // PT_GNU_RELRO
    }

    let phoff = 64u64;
    let phnum = u16::try_from(phdrs.len()).unwrap();
    let mut buf = vec![0u8; 64 + phdrs.len() * 56];

    // Write sections sequentially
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
    let prop_off = buf.len() as u64;
    buf.extend_from_slice(&gnu_prop);

    pad_to(&mut buf, 8);
    let shstr_off = buf.len() as u64;
    buf.extend_from_slice(&shstrtab.bytes);

    pad_to(&mut buf, 8);
    let shoff = buf.len() as u64;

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
    let mut shdrs = vec![
        // 0: NULL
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
        // 1: .dynstr
        Shdr {
            name: s_dynstr,
            sh_type: 3, // SHT_STRTAB
            flags: 2,
            addr: 0x40_0000 + dynstr_off,
            offset: dynstr_off,
            size: dynstr.bytes.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        // 2: .dynsym
        Shdr {
            name: s_dynsym,
            sh_type: 11, // SHT_DYNSYM
            flags: 2,
            addr: 0x40_0000 + dynsym_off,
            offset: dynsym_off,
            size: dynsym.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 24,
        },
        // 3: .dynamic
        Shdr {
            name: s_dynamic,
            sh_type: 6, // SHT_DYNAMIC
            flags: 3,
            addr: 0x40_0000 + dynamic_off,
            offset: dynamic_off,
            size: dynamic.len() as u64,
            link: 1,
            info: 0,
            align: 8,
            entsize: 16,
        },
        // 4: .gnu.version
        Shdr {
            name: s_versym,
            sh_type: 0x6fff_ffff, // SHT_GNU_VERSYM
            flags: 2,
            addr: 0x40_0000 + versym_off,
            offset: versym_off,
            size: versym.len() as u64,
            link: 2,
            info: 0,
            align: 2,
            entsize: 2,
        },
    ];
    // 5: optional .gnu.version_r
    if !verneed.is_empty() {
        shdrs.push(Shdr {
            name: s_verneed,
            sh_type: 0x6fff_fffe, // SHT_GNU_VERNEED
            flags: 2,
            addr: 0x40_0000 + verneed_off,
            offset: verneed_off,
            size: verneed.len() as u64,
            link: 1,
            info: 1,
            align: 8,
            entsize: 0,
        });
    }
    // optional .note.gnu.property
    if !gnu_prop.is_empty() {
        shdrs.push(Shdr {
            name: s_prop,
            sh_type: 7, // SHT_NOTE
            flags: 2,
            addr: 0x40_0000 + prop_off,
            offset: prop_off,
            size: gnu_prop.len() as u64,
            link: 0,
            info: 0,
            align: 8,
            entsize: 0,
        });
    }
    let shstrndx = u16::try_from(shdrs.len()).unwrap();
    shdrs.push(Shdr {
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
    });

    for sh in &shdrs {
        put_u32(&mut buf, sh.name);
        put_u32(&mut buf, sh.sh_type);
        put_u64(&mut buf, sh.flags);
        put_u64(&mut buf, sh.addr);
        put_u64(&mut buf, sh.offset);
        put_u64(&mut buf, sh.size);
        put_u32(&mut buf, sh.link);
        put_u32(&mut buf, sh.info);
        put_u64(&mut buf, sh.align);
        put_u64(&mut buf, sh.entsize);
    }

    // Write ELF64 header
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.resize(16, 0);
    put_u16(&mut ehdr, if spec.is_pie { 3 } else { 2 }); // ET_DYN vs ET_EXEC
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x40_1000);
    put_u64(&mut ehdr, phoff);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, phnum);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, u16::try_from(shdrs.len()).unwrap());
    put_u16(&mut ehdr, shstrndx);
    buf[..64].copy_from_slice(&ehdr);

    // Write program headers
    let mut ph_buf = Vec::with_capacity(phdrs.len() * 56);
    for (p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align) in phdrs {
        put_u32(&mut ph_buf, p_type);
        put_u32(&mut ph_buf, p_flags);
        put_u64(&mut ph_buf, p_off);
        put_u64(&mut ph_buf, p_vaddr);
        put_u64(&mut ph_buf, p_paddr);
        put_u64(&mut ph_buf, p_filesz);
        put_u64(&mut ph_buf, p_memsz);
        put_u64(&mut ph_buf, p_align);
    }
    buf[64..64 + ph_buf.len()].copy_from_slice(&ph_buf);
    buf
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bincompat_check_baseline_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn single_binary_baseline_ratchets_versions_symbols_hardening_and_isa() {
    let dir = temp_dir("single");
    let legacy_spec = SynthElf {
        is_pie: false,
        soname: None,
        needed: &["libc.so.6"],
        rpath: Some("/opt/legacy"),
        reqs: &[SymReq {
            name: "close_range",
            tag: "GLIBC_2.34",
        }],
        relro: RelroStatus::Partial,
        nx: true,
        canary: false,
        x86_isa_level: Some(3),
    };
    let legacy_path = dir.join("app");
    fs::write(&legacy_path, build_elf(&legacy_spec)).unwrap();

    // Baseline captured from `bincompat scan --format json`.
    let scan_baseline = dir.join("scan-baseline.json");
    let scan_out = Command::new(BINCOMPAT)
        .args([
            "scan",
            legacy_path.to_str().unwrap(),
            "--format=json",
            "-o",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(scan_out.status.code(), Some(0));

    // Also capture a failing `bincompat check --format json` baseline.
    let check_baseline = dir.join("check-baseline.json");
    let check_fail = Command::new(BINCOMPAT)
        .args([
            "check",
            legacy_path.to_str().unwrap(),
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--max-x86-isa=v2",
            "--format=json",
            "-o",
            check_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(check_fail.status.code(), Some(1));

    // Both scan and check JSON baselines suppress all pre-existing debt and pass (exit 0).
    for base in [&scan_baseline, &check_baseline] {
        let out = Command::new(BINCOMPAT)
            .args([
                "check",
                legacy_path.to_str().unwrap(),
                "--target=rhel-8",
                "--require-hardening",
                "--forbid-rpath",
                "--max-x86-isa=v2",
                "--baseline",
                base.to_str().unwrap(),
                "--format=json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("\"passed\": true"));
        assert!(stdout.contains("\"suppressed_baseline_violations\": 6"));
    }

    // Text output mentions baseline-suppressed count.
    let text_out = Command::new(BINCOMPAT)
        .args([
            "check",
            legacy_path.to_str().unwrap(),
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--max-x86-isa=v2",
            "--baseline",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let text_stdout = String::from_utf8(text_out.stdout).unwrap();
    assert!(text_stdout.contains("Policy Status: PASS"));
    assert!(text_stdout.contains("baseline-suppressed: 6"));

    // 1. Adding a NEW offending symbol on the SAME GLIBC_2.34 tag must FAIL, reporting only the new symbol.
    let mut new_sym_spec = legacy_spec.clone();
    new_sym_spec.reqs = &[
        SymReq {
            name: "close_range",
            tag: "GLIBC_2.34",
        },
        SymReq {
            name: "pthread_mutex_lock",
            tag: "GLIBC_2.34",
        },
    ];
    let new_sym_path = dir.join("app_new_sym");
    fs::write(&new_sym_path, build_elf(&new_sym_spec)).unwrap();
    let out_new_sym = Command::new(BINCOMPAT)
        .args([
            "check",
            new_sym_path.to_str().unwrap(),
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--max-x86-isa=v2",
            "--baseline",
            scan_baseline.to_str().unwrap(),
            "--format=json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_new_sym.status.code(), Some(1));
    let new_sym_json = String::from_utf8(out_new_sym.stdout).unwrap();
    assert!(new_sym_json.contains("\"passed\": false"));
    assert!(new_sym_json.contains("\"pthread_mutex_lock\""));
    assert!(new_sym_json.contains("\"suppressed_baseline_violations\": 5"));

    // 2. Bumping to a HIGHER GLIBC tag (2.36) must FAIL.
    let mut higher_tag_spec = legacy_spec.clone();
    higher_tag_spec.reqs = &[
        SymReq {
            name: "close_range",
            tag: "GLIBC_2.34",
        },
        SymReq {
            name: "arc4random",
            tag: "GLIBC_2.36",
        },
    ];
    let higher_tag_path = dir.join("app_higher");
    fs::write(&higher_tag_path, build_elf(&higher_tag_spec)).unwrap();
    let out_higher = Command::new(BINCOMPAT)
        .args([
            "check",
            higher_tag_path.to_str().unwrap(),
            "--target=rhel-8",
            "--baseline",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_higher.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_higher.stdout).contains("GLIBC_2.36"));

    // 3. Regressing RELRO from Partial -> None must FAIL.
    let mut worse_relro_spec = legacy_spec.clone();
    worse_relro_spec.relro = RelroStatus::None;
    let worse_relro_path = dir.join("app_relro_none");
    fs::write(&worse_relro_path, build_elf(&worse_relro_spec)).unwrap();
    let out_relro = Command::new(BINCOMPAT)
        .args([
            "check",
            worse_relro_path.to_str().unwrap(),
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--max-x86-isa=v2",
            "--baseline",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_relro.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_relro.stdout).contains("RELRO"));

    // 4. Bumping x86-64 ISA note from v3 -> v4 must FAIL.
    let mut worse_isa_spec = legacy_spec.clone();
    worse_isa_spec.x86_isa_level = Some(4);
    let worse_isa_path = dir.join("app_isa_v4");
    fs::write(&worse_isa_path, build_elf(&worse_isa_spec)).unwrap();
    let out_isa = Command::new(BINCOMPAT)
        .args([
            "check",
            worse_isa_path.to_str().unwrap(),
            "--target=rhel-8",
            "--require-hardening",
            "--forbid-rpath",
            "--max-x86-isa=v2",
            "--baseline",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_isa.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_isa.stdout).contains("x86-64-v4"));

    // 5. Adding a new forbidden DT_NEEDED must FAIL.
    let mut needed_spec = legacy_spec.clone();
    needed_spec.needed = &["libc.so.6", "libssl.so.3"];
    let needed_path = dir.join("app_needed");
    fs::write(&needed_path, build_elf(&needed_spec)).unwrap();
    let out_needed = Command::new(BINCOMPAT)
        .args([
            "check",
            needed_path.to_str().unwrap(),
            "--target=rhel-8",
            "--forbid-needed=libssl.so",
            "--baseline",
            scan_baseline.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_needed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_needed.stdout).contains("libssl.so.3"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batch_directory_baseline_handles_new_binaries_and_duplicate_basenames() {
    let dir = temp_dir("batch");
    let sub_a = dir.join("dist").join("a");
    let sub_b = dir.join("dist").join("b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();

    // `a/worker` lacks PIE; `b/worker` is PIE-clean.
    let legacy_a = SynthElf {
        is_pie: false,
        soname: None,
        needed: &["libc.so.6"],
        rpath: None,
        reqs: &[],
        relro: RelroStatus::Full,
        nx: true,
        canary: true,
        x86_isa_level: None,
    };
    let clean_b = SynthElf {
        is_pie: true,
        ..legacy_a.clone()
    };
    fs::write(sub_a.join("worker"), build_elf(&legacy_a)).unwrap();
    fs::write(sub_b.join("worker"), build_elf(&clean_b)).unwrap();

    let baseline_json = dir.join("dist-baseline.json");
    let scan = Command::new(BINCOMPAT)
        .args([
            "scan",
            "-r",
            dir.join("dist").to_str().unwrap(),
            "--format=json",
            "-o",
            baseline_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0));

    // Unchanged tree passes under --require-hardening with --baseline.
    let ok = Command::new(BINCOMPAT)
        .args([
            "check",
            "-r",
            dir.join("dist").to_str().unwrap(),
            "--require-hardening",
            "--baseline",
            baseline_json.to_str().unwrap(),
            "--format=json",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let ok_json = String::from_utf8(ok.stdout).unwrap();
    assert!(ok_json.contains("\"passed\": true"));
    assert!(ok_json.contains("\"suppressed_baseline_violations\": 1"));

    // Regressing `b/worker` to non-PIE MUST FAIL (must not match `a/worker` via basename!).
    fs::write(sub_b.join("worker"), build_elf(&legacy_a)).unwrap();
    let reg = Command::new(BINCOMPAT)
        .args([
            "check",
            "-r",
            dir.join("dist").to_str().unwrap(),
            "--require-hardening",
            "--baseline",
            baseline_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(reg.status.code(), Some(1));

    // Restore `b/worker`, then add a brand-new violating binary `dist/new_tool` -> must FAIL.
    fs::write(sub_b.join("worker"), build_elf(&clean_b)).unwrap();
    fs::write(dir.join("dist").join("new_tool"), build_elf(&legacy_a)).unwrap();
    let new_bin = Command::new(BINCOMPAT)
        .args([
            "check",
            "-r",
            dir.join("dist").to_str().unwrap(),
            "--require-hardening",
            "--baseline",
            baseline_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(new_bin.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_baseline_path_cli_override_and_error_cases() {
    let dir = temp_dir("config");
    let app = dir.join("app");
    let legacy = SynthElf {
        is_pie: false,
        soname: Some("libdemo.so.1"),
        needed: &["libc.so.6"],
        rpath: None,
        reqs: &[],
        relro: RelroStatus::Full,
        nx: true,
        canary: true,
        x86_isa_level: None,
    };
    fs::write(&app, build_elf(&legacy)).unwrap();

    let base_path = dir.join("saved-baseline.json");
    let scan = Command::new(BINCOMPAT)
        .args([
            "scan",
            app.to_str().unwrap(),
            "--format=json",
            "-o",
            base_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0));

    let cfg_path = dir.join("bincompat.toml");
    fs::write(
        &cfg_path,
        "require_pie = true\nbaseline = \"saved-baseline.json\"\n",
    )
    .unwrap();

    // Config relative `baseline` suppresses pre-existing MissingPie.
    let via_cfg = Command::new(BINCOMPAT)
        .args([
            "check",
            "-c",
            cfg_path.to_str().unwrap(),
            app.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(via_cfg.status.code(), Some(0));

    // Exports-only JSON snapshot must be rejected with exit code 2 and helpful hint.
    let exports_json = dir.join("exports-only.json");
    let exp = Command::new(BINCOMPAT)
        .args([
            "exports",
            app.to_str().unwrap(),
            "--format=json",
            "-o",
            exports_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp.status.code(), Some(0));

    let bad_exports = Command::new(BINCOMPAT)
        .args([
            "check",
            app.to_str().unwrap(),
            "--require-pie",
            "--baseline",
            exports_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_exports.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_exports.stderr).contains("exports-only"));

    // `--baseline` alone without any enforceable constraint must be rejected (exit 2).
    let no_rules = Command::new(BINCOMPAT)
        .args([
            "check",
            app.to_str().unwrap(),
            "--baseline",
            base_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(no_rules.status.code(), Some(2));

    // Empty `--baseline=` rejected (exit 2).
    let empty_flag = Command::new(BINCOMPAT)
        .args([
            "check",
            "--baseline=",
            "--require-pie",
            app.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(empty_flag.status.code(), Some(2));

    // `bincompat init --stdout` documents `baseline`.
    let init_out = Command::new(BINCOMPAT)
        .args(["init", "--stdout"])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    assert!(String::from_utf8(init_out.stdout)
        .unwrap()
        .contains("# baseline = \"baseline.json\""));

    // Library API sanity check.
    let analysis = analyze_bytes(&build_elf(&legacy)).unwrap();
    let mut policy = Policy {
        require_pie: true,
        check_baseline: Some(CheckBaseline::load(&base_path).unwrap()),
        ..Policy::default()
    };
    let eval = policy.evaluate(&analysis);
    assert!(eval.passed);
    assert_eq!(eval.suppressed_baseline_violations, 1);

    policy.require_fortify = false;
    let _ = fs::remove_dir_all(&dir);
}

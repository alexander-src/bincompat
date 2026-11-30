use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    all_rule_ids, analyze_bytes, diff_analyses, lookup_rule, parse_scan_snapshot, render_check,
    render_diff, render_explain_list, render_explain_rule, render_scan, OutputFormat, Policy,
    ScanSnapshot,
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
struct ElfSpec {
    e_type: u16,
    needed: Vec<&'static str>,
    runpath: Option<&'static str>,
    interpreter: Option<&'static str>,
    glibc_tag: &'static str,
    glibc_sym: &'static str,
    dt_relr: bool,
    full_relro: bool,
    nx_enabled: bool,
    canary: bool,
    x86_isa_mask: u32,
}

impl Default for ElfSpec {
    fn default() -> Self {
        Self {
            e_type: 3, // ET_DYN (PIE)
            needed: vec!["libc.so.6"],
            runpath: None,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2"),
            glibc_tag: "GLIBC_2.28",
            glibc_sym: "fcntl64",
            dt_relr: false,
            full_relro: true,
            nx_enabled: true,
            canary: true,
            x86_isa_mask: 0x1, // v1
        }
    }
}

fn build_elf(spec: &ElfSpec) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let s_libc = dynstr.push("libc.so.6");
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

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);

    let push_sym = |buf: &mut Vec<u8>, name: u32| {
        put_u32(buf, name);
        buf.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        buf.push(0);
        put_u16(buf, 0);
        put_u64(buf, 0);
        put_u64(buf, 0);
    };

    push_sym(&mut dynsym, s_glibc_sym);
    put_u16(&mut versym, 2);

    if let Some(off) = s_canary {
        push_sym(&mut dynsym, off);
        put_u16(&mut versym, 0);
    }

    let mut verneed = Vec::new();
    let aux_count: u16 = if s_relr_tag.is_some() { 2 } else { 1 };
    put_u16(&mut verneed, 1);
    put_u16(&mut verneed, aux_count);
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

    // Optional PT_GNU_PROPERTY note for x86-64 ISA level
    let mut prop_note = Vec::new();
    if spec.x86_isa_mask != 0 {
        put_u32(&mut prop_note, 4); // namesz ("GNU\0")
        put_u32(&mut prop_note, 16); // descsz (1 property + padding to 8 bytes)
        put_u32(&mut prop_note, 5); // NT_GNU_PROPERTY_TYPE_0
        prop_note.extend_from_slice(b"GNU\0");
        put_u32(&mut prop_note, 0xc000_8002); // GNU_PROPERTY_X86_ISA_1_NEEDED
        put_u32(&mut prop_note, 4); // pr_datasz
        put_u32(&mut prop_note, spec.x86_isa_mask);
        put_u32(&mut prop_note, 0); // pad to 8-byte alignment
    }

    let mut ph_count = 2usize; // PT_GNU_RELRO + PT_GNU_STACK
    if spec.interpreter.is_some() {
        ph_count += 1;
    }
    if !prop_note.is_empty() {
        ph_count += 1;
    }

    let mut elf = vec![0u8; 64 + ph_count * 56];

    let interp_slice = spec.interpreter.map(|s| {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        let off = elf.len() as u64;
        elf.extend_from_slice(&b);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        (off, b.len() as u64)
    });

    let note_slice = if prop_note.is_empty() {
        None
    } else {
        let off = elf.len() as u64;
        elf.extend_from_slice(&prop_note);
        while elf.len() % 8 != 0 {
            elf.push(0);
        }
        Some((off, prop_note.len() as u64))
    };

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
    put_u16(&mut ehdr, 62); // EM_X86_64
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1000);
    put_u64(&mut ehdr, 64);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, ph_count as u16);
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

    if let Some((off, len)) = interp_slice {
        write_phdr(3, 4, off, len); // PT_INTERP
    }
    write_phdr(0x6474_e552, 4, 0, 0); // PT_GNU_RELRO
    write_phdr(0x6474_e551, if spec.nx_enabled { 6 } else { 7 }, 0, 0); // PT_GNU_STACK
    if let Some((off, len)) = note_slice {
        write_phdr(0x6474_e553, 4, off, len); // PT_GNU_PROPERTY
    }

    elf
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bincompat"))
}

fn assert_valid_zero_js_html(html: &str, context: &str) {
    assert!(
        html.starts_with("<!DOCTYPE html>"),
        "{context}: missing DOCTYPE"
    );
    assert!(
        html.contains("prefers-color-scheme: dark"),
        "{context}: missing dark/light theme media query"
    );
    assert!(html.contains("<style>"), "{context}: missing inline CSS");
    assert!(
        !html.to_ascii_lowercase().contains("<script"),
        "{context}: HTML report must be zero-JS and never contain <script"
    );
}

#[test]
fn cli_diff_accepts_single_json_snapshot_on_either_or_both_sides() {
    let dir = temp_dir("snap_single");
    let old_elf = dir.join("old.elf");
    let new_elf = dir.join("new.elf");
    let old_json = dir.join("old.json");
    let new_json = dir.join("new.json");

    fs::write(&old_elf, build_elf(&ElfSpec::default())).unwrap();
    let regressed = ElfSpec {
        e_type: 2,                                     // non-PIE (BC106)
        needed: vec!["libc.so.6", "libz.so.1"],        // added needed (BC103)
        runpath: Some("/opt/private/lib"),             // added runpath (BC104)
        interpreter: Some("/lib/ld-musl-x86_64.so.1"), // interp changed (BC105)
        glibc_tag: "GLIBC_2.36",                       // version raised (BC101)
        glibc_sym: "arc4random",
        dt_relr: true,     // ABI tag added (BC102)
        full_relro: false, // RELRO weakened (BC106)
        nx_enabled: false, // NX weakened (BC106)
        canary: false,     // canary removed (BC106)
        x86_isa_mask: 0x7, // v3 raised from v1 (BC107)
    };
    fs::write(&new_elf, build_elf(&regressed)).unwrap();

    // 1. Capture single-binary JSON snapshots with `bincompat scan --format json`.
    let s1 = bin()
        .args([
            "scan",
            old_elf.to_str().unwrap(),
            "--format=json",
            "-o",
            old_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));

    let s2 = bin()
        .args([
            "scan",
            new_elf.to_str().unwrap(),
            "--format=json",
            "-o",
            new_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));

    // 2. Clean pass: JSON snapshot vs identical live ELF64 binary.
    let pass = bin()
        .args([
            "diff",
            old_json.to_str().unwrap(),
            old_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(pass.status.code(), Some(0));
    let pass_out = String::from_utf8(pass.stdout).unwrap();
    assert!(pass_out.contains("Diff Status: PASS (regressions: 0)"));

    // 3. Baseline JSON snapshot vs regressed live ELF64 binary detects all BC101..BC107 regressions.
    let reg = bin()
        .args([
            "diff",
            old_json.to_str().unwrap(),
            new_elf.to_str().unwrap(),
            "--format=sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(reg.status.code(), Some(1));
    let sarif = String::from_utf8(reg.stdout).unwrap();
    for rule in [
        "BC101", "BC102", "BC103", "BC104", "BC105", "BC106", "BC107",
    ] {
        assert!(
            sarif.contains(&format!("\"ruleId\": \"{rule}\"")),
            "expected {rule} in SARIF diff against JSON snapshot:\n{sarif}"
        );
    }

    // 4. Live ELF64 baseline vs regressed JSON snapshot candidate.
    let rev = bin()
        .args([
            "diff",
            old_elf.to_str().unwrap(),
            new_json.to_str().unwrap(),
            "--format=json",
        ])
        .output()
        .unwrap();
    assert_eq!(rev.status.code(), Some(1));
    let rev_json = String::from_utf8(rev.stdout).unwrap();
    assert!(rev_json.contains("\"passed\": false"));
    assert!(rev_json.contains("arc4random"));
    assert!(rev_json.contains("GLIBC_ABI_DT_RELR"));
    assert!(rev_json.contains("libz.so.1"));

    // 5. JSON snapshot vs JSON snapshot with selective ignore flags.
    let ignored = bin()
        .args([
            "diff",
            old_json.to_str().unwrap(),
            new_json.to_str().unwrap(),
            "--ignore-needed",
            "--ignore-rpath",
            "--ignore-interp",
            "--ignore-hardening",
            "--format=sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(ignored.status.code(), Some(1));
    let ignored_sarif = String::from_utf8(ignored.stdout).unwrap();
    assert!(ignored_sarif.contains("\"ruleId\": \"BC102\""));
    assert!(ignored_sarif.contains("\"ruleId\": \"BC103\""));
    assert!(!ignored_sarif.contains("\"ruleId\": \"BC101\""));
    assert!(!ignored_sarif.contains("\"ruleId\": \"BC104\""));
    assert!(!ignored_sarif.contains("\"ruleId\": \"BC105\""));
    assert!(!ignored_sarif.contains("\"ruleId\": \"BC106\""));
    assert!(!ignored_sarif.contains("\"ruleId\": \"BC107\""));

    // 6. Malformed JSON snapshot exits with code 2.
    let bad_json = dir.join("broken.json");
    fs::write(&bad_json, "{ not valid json").unwrap();
    let err = bin()
        .args([
            "diff",
            bad_json.to_str().unwrap(),
            new_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(err.status.code(), Some(2));
    assert!(String::from_utf8(err.stderr).unwrap().contains("error:"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_diff_accepts_batch_json_snapshot_against_directory_or_snapshot() {
    let dir = temp_dir("snap_batch");
    let v1 = dir.join("release-v1");
    let v2 = dir.join("release-v2");
    fs::create_dir_all(v1.join("bin")).unwrap();
    fs::create_dir_all(v1.join("lib")).unwrap();
    fs::create_dir_all(v2.join("bin")).unwrap();
    fs::create_dir_all(v2.join("lib")).unwrap();

    // Common binary: app (clean in v1, regressed in v2)
    fs::write(v1.join("bin/app"), build_elf(&ElfSpec::default())).unwrap();
    let v2_app = ElfSpec {
        glibc_tag: "GLIBC_2.38",
        glibc_sym: "strlcpy",
        ..ElfSpec::default()
    };
    fs::write(v2.join("bin/app"), build_elf(&v2_app)).unwrap();

    // Common library: libok.so (unchanged)
    fs::write(v1.join("lib/libok.so"), build_elf(&ElfSpec::default())).unwrap();
    fs::write(v2.join("lib/libok.so"), build_elf(&ElfSpec::default())).unwrap();

    // Removed binary only in v1, added binary only in v2
    fs::write(v1.join("bin/legacy"), build_elf(&ElfSpec::default())).unwrap();
    fs::write(v2.join("bin/newtool"), build_elf(&ElfSpec::default())).unwrap();

    let v1_json = dir.join("v1.json");
    let v2_json = dir.join("v2.json");

    let s1 = bin()
        .args([
            "scan",
            "-r",
            v1.to_str().unwrap(),
            "--format=json",
            "-o",
            v1_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));

    let s2 = bin()
        .args([
            "scan",
            "-r",
            v2.to_str().unwrap(),
            "--format=json",
            "-o",
            v2_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));

    // 1. Batch JSON snapshot vs live directory: matches relative paths accurately.
    let snap_vs_dir = bin()
        .args([
            "diff",
            "-r",
            v1_json.to_str().unwrap(),
            v2.to_str().unwrap(),
            "--format=json",
        ])
        .output()
        .unwrap();
    assert_eq!(snap_vs_dir.status.code(), Some(1));
    let out = String::from_utf8(snap_vs_dir.stdout).unwrap();
    assert!(out.contains("\"matched\": 2"));
    assert!(out.contains("\"passed\": 1"));
    assert!(out.contains("\"failed\": 1"));
    assert!(out.contains("\"added\": [\"bin/newtool\"]"));
    assert!(out.contains("\"removed\": [\"bin/legacy\"]"));
    assert!(out.contains("strlcpy"));

    // 2. Excluding the regressed binary (`bin/app`) makes batch JSON vs directory PASS.
    let excluded = bin()
        .args([
            "diff",
            "-r",
            "--exclude=bin/app",
            v1_json.to_str().unwrap(),
            v2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(excluded.status.code(), Some(0));

    // 3. Live directory vs batch JSON snapshot.
    let dir_vs_snap = bin()
        .args([
            "diff",
            "-r",
            v1.to_str().unwrap(),
            v2_json.to_str().unwrap(),
            "--format=html",
        ])
        .output()
        .unwrap();
    assert_eq!(dir_vs_snap.status.code(), Some(1));
    let html = String::from_utf8(dir_vs_snap.stdout).unwrap();
    assert_valid_zero_js_html(&html, "batch diff dir vs snapshot html");
    assert!(html.contains("bin/app"));
    assert!(html.contains("BC102"));

    // 4. Batch JSON snapshot vs batch JSON snapshot (without needing -r).
    let snap_vs_snap = bin()
        .args(["diff", v1_json.to_str().unwrap(), v2_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(snap_vs_snap.status.code(), Some(1));
    let text = String::from_utf8(snap_vs_snap.stdout).unwrap();
    assert!(text.contains("bin/app"));
    assert!(text.contains("FAIL"));

    // 5. Bare JSON array snapshot format parses as Batch and diffs cleanly.
    let bare_array_json = dir.join("bare.json");
    fs::write(
        &bare_array_json,
        r#"[{"path":"bin/app","elf_type":"ET_DYN","machine":"x86-64","is_dynamic":true,"interpreter":"/lib64/ld-linux-x86-64.so.2","needed":["libc.so.6"],"hardening":{"pie":"pie","relro":"full","nx":"enabled","stack_canary":true},"gnu_properties":{"x86_isa_level":1},"max_versions":{"GLIBC":"2.28"}}]"#,
    )
    .unwrap();
    let parsed = parse_scan_snapshot(&fs::read_to_string(&bare_array_json).unwrap()).unwrap();
    assert!(matches!(parsed, ScanSnapshot::Batch { .. }));
    let bare_diff = bin()
        .args([
            "diff",
            bare_array_json.to_str().unwrap(),
            v2_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bare_diff.status.code(), Some(1));

    // 6. Mismatched single vs batch / directory inputs return exit code 2.
    let single_json = dir.join("single.json");
    bin()
        .args([
            "scan",
            v1.join("bin/app").to_str().unwrap(),
            "--format=json",
            "-o",
            single_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let dir_vs_single_snap = bin()
        .args(["diff", v1.to_str().unwrap(), single_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(dir_vs_single_snap.status.code(), Some(2));
    assert!(String::from_utf8(dir_vs_single_snap.stderr)
        .unwrap()
        .contains("cannot diff a directory against a single file"));

    let single_vs_batch_snap = bin()
        .args([
            "diff",
            v1.join("bin/app").to_str().unwrap(),
            v2_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(single_vs_batch_snap.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn html_reports_render_across_all_commands_and_escape_xss_payloads() {
    let dir = temp_dir("html_xss");
    let clean_elf = dir.join("clean.elf");
    // NTFS forbids `<`, `>`, `"`, `|`, `?`, `*`, `:` in on-disk filenames;
    // `&` and `'` are valid on Linux, macOS, and Windows, while `<`/`>`/`"` path
    // escaping is additionally verified below via JSON snapshot paths and in-memory renders.
    let xss_name = "xss_&'q.elf";
    let xss_elf = dir.join(xss_name);

    let clean_bytes = build_elf(&ElfSpec::default());
    fs::write(&clean_elf, &clean_bytes).unwrap();
    let payload = "<script>alert(\"x&'y\")</script>";
    let xss_spec = ElfSpec {
        needed: vec!["libc.so.6", payload],
        runpath: Some(payload),
        glibc_tag: "GLIBC_2.36",
        glibc_sym: "arc4random",
        ..ElfSpec::default()
    };
    let xss_bytes = build_elf(&xss_spec);
    fs::write(&xss_elf, &xss_bytes).unwrap();

    // 1. Single scan --format html --all-symbols
    let scan_out = bin()
        .args([
            "scan",
            xss_elf.to_str().unwrap(),
            "--format=html",
            "--all-symbols",
        ])
        .output()
        .unwrap();
    assert_eq!(scan_out.status.code(), Some(0));
    let scan_html = String::from_utf8(scan_out.stdout).unwrap();
    assert_valid_zero_js_html(&scan_html, "single scan html");
    assert!(scan_html.contains("&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"));
    assert!(scan_html.contains("xss_&amp;&#39;q.elf"));
    assert!(scan_html.contains("Distribution Compatibility"));
    assert!(scan_html.contains("arc4random"));

    // 2. Batch scan -r --format html
    let batch_scan_out = bin()
        .args(["scan", "-r", dir.to_str().unwrap(), "--format=html"])
        .output()
        .unwrap();
    assert_eq!(batch_scan_out.status.code(), Some(0));
    let batch_scan_html = String::from_utf8(batch_scan_out.stdout).unwrap();
    assert_valid_zero_js_html(&batch_scan_html, "batch scan html");
    assert!(batch_scan_html.contains("xss_&amp;&#39;q.elf"));

    // 3. Single check --format html (FAIL with BC001, BC003, BC009 remediation hints)
    let check_html_file = dir.join("check.html");
    let check_out = bin()
        .args([
            "check",
            xss_elf.to_str().unwrap(),
            "--target=rhel-8",
            "--forbid-rpath",
            "--forbid-needed",
            payload,
            "--format=html",
            "-o",
            check_html_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(1));
    let check_html = fs::read_to_string(&check_html_file).unwrap();
    assert_valid_zero_js_html(&check_html, "single check html");
    assert!(check_html.contains("FAIL"));
    assert!(check_html.contains("BC001"));
    assert!(check_html.contains("BC003"));
    assert!(check_html.contains("BC009"));
    assert!(check_html.contains("Remediation"));
    assert!(check_html.contains("&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"));

    // 4. Single check PASS --format html
    let check_pass = bin()
        .args([
            "check",
            clean_elf.to_str().unwrap(),
            "--target=rhel-8",
            "--format=html",
        ])
        .output()
        .unwrap();
    assert_eq!(check_pass.status.code(), Some(0));
    let check_pass_html = String::from_utf8(check_pass.stdout).unwrap();
    assert_valid_zero_js_html(&check_pass_html, "single check pass html");
    assert!(check_pass_html.contains("PASS"));

    // 5. Batch check -r --format html
    let batch_check = bin()
        .args([
            "check",
            "-r",
            dir.to_str().unwrap(),
            "--target=rhel-8",
            "--forbid-rpath",
            "--format=html",
        ])
        .output()
        .unwrap();
    assert_eq!(batch_check.status.code(), Some(1));
    let batch_check_html = String::from_utf8(batch_check.stdout).unwrap();
    assert_valid_zero_js_html(&batch_check_html, "batch check html");
    assert!(batch_check_html.contains("BC001"));
    assert!(batch_check_html.contains("BC003"));
    assert!(batch_check_html.contains("xss_&amp;&#39;q.elf"));

    // 6. Single diff --format html
    let diff_out = bin()
        .args([
            "diff",
            clean_elf.to_str().unwrap(),
            xss_elf.to_str().unwrap(),
            "--format=html",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_html = String::from_utf8(diff_out.stdout).unwrap();
    assert_valid_zero_js_html(&diff_html, "single diff html");
    assert!(diff_html.contains("BC101"));
    assert!(diff_html.contains("BC102"));
    assert!(diff_html.contains("BC104"));
    assert!(diff_html.contains("&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"));

    // 7. Cross-platform XSS escaping for `<`, `>`, `"`, `&`, `'` in path strings
    //    via both JSON snapshot batch diff and in-memory HTML renderers.
    let snap_a = dir.join("snap_a.json");
    let snap_b = dir.join("snap_b.json");
    fs::write(
        &snap_a,
        r#"[{"path":"bin/<svg onload=\"a&'1\">.elf","elf_type":"ET_DYN","machine":"x86-64","is_dynamic":true,"needed":["libc.so.6"],"max_versions":{"GLIBC":"2.28"}}]"#,
    )
    .unwrap();
    fs::write(
        &snap_b,
        r#"[{"path":"bin/<svg onload=\"a&'1\">.elf","elf_type":"ET_DYN","machine":"x86-64","is_dynamic":true,"needed":["libc.so.6"],"max_versions":{"GLIBC":"2.36"}}]"#,
    )
    .unwrap();
    let snap_diff_out = bin()
        .args([
            "diff",
            snap_a.to_str().unwrap(),
            snap_b.to_str().unwrap(),
            "--format=html",
        ])
        .output()
        .unwrap();
    assert_eq!(snap_diff_out.status.code(), Some(1));
    let snap_diff_html = String::from_utf8(snap_diff_out.stdout).unwrap();
    assert_valid_zero_js_html(&snap_diff_html, "snapshot path xss html");
    assert!(!snap_diff_html.contains("<svg"));
    assert!(snap_diff_html.contains("&lt;svg onload=&quot;a&amp;&#39;1&quot;&gt;.elf"));

    let clean_analysis = analyze_bytes(&clean_bytes).unwrap();
    let xss_analysis = analyze_bytes(&xss_bytes).unwrap();
    let xss_path_label = "dir/<script>\"path&'x\"</script>.elf";
    let escaped_path_label = "dir/&lt;script&gt;&quot;path&amp;&#39;x&quot;&lt;/script&gt;.elf";

    let mem_scan = render_scan(OutputFormat::Html, xss_path_label, &xss_analysis);
    assert_valid_zero_js_html(&mem_scan, "in-memory scan path xss html");
    assert!(mem_scan.contains(escaped_path_label));

    let mut policy = Policy::default();
    policy.apply_distro_target("rhel-8").unwrap();
    let eval = policy.evaluate(&xss_analysis);
    let mem_check = render_check(
        OutputFormat::Html,
        xss_path_label,
        &xss_analysis,
        &policy,
        &eval,
    );
    assert_valid_zero_js_html(&mem_check, "in-memory check path xss html");
    assert!(mem_check.contains(escaped_path_label));

    let mem_diff = render_diff(
        OutputFormat::Html,
        xss_path_label,
        xss_path_label,
        &diff_analyses(&clean_analysis, &xss_analysis),
    );
    assert_valid_zero_js_html(&mem_diff, "in-memory diff path xss html");
    assert!(mem_diff.contains(escaped_path_label));

    // 8. Targets --format html
    let targets_out = bin().args(["targets", "--format=html"]).output().unwrap();
    assert_eq!(targets_out.status.code(), Some(0));
    let targets_html = String::from_utf8(targets_out.stdout).unwrap();
    assert_valid_zero_js_html(&targets_html, "targets html");
    assert!(targets_html.contains("rhel-8"));
    assert!(targets_html.contains("ubuntu-22.04"));
    assert!(targets_html.contains("alpine"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn explain_subcommand_covers_all_23_rules_and_rejects_invalid_inputs() {
    let ids = all_rule_ids();
    assert_eq!(ids.len(), 23);

    // Library API + CLI verification for every single rule (BC001..BC016 and BC101..BC107)
    for (idx, rule_id) in ids.iter().enumerate() {
        let doc = lookup_rule(rule_id).expect("rule must exist");
        assert_eq!(doc.id, *rule_id);
        assert!(!doc.elf_surface.is_empty());
        assert!(!doc.why.is_empty());
        assert!(!doc.remediation.is_empty());
        assert!(!doc.cli_flags.is_empty());

        let text = render_explain_rule(OutputFormat::Text, doc).unwrap();
        assert!(text.contains(rule_id));
        assert!(text.contains("ELF Surface:"));
        assert!(text.contains("Why It Matters:"));
        assert!(text.contains("How To Fix:"));

        let json = render_explain_rule(OutputFormat::Json, doc).unwrap();
        assert!(json.contains(&format!("\"id\": \"{rule_id}\"")));
        assert!(json.contains("\"elf_surface\":"));
        assert!(json.contains("\"remediation\":"));

        // Exercise CLI with alternating uppercase/lowercase and text/json formats
        let arg = if idx % 2 == 0 {
            (*rule_id).to_string()
        } else {
            rule_id.to_ascii_lowercase()
        };
        let fmt = if idx % 3 == 0 { "json" } else { "text" };
        let out = bin()
            .args(["explain", &arg, &format!("--format={fmt}")])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "explain failed for {arg} ({fmt}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(rule_id));
    }

    // explain --list (text, json, and -o file output)
    let dir = temp_dir("explain_list");
    let list_file = dir.join("rules.json");
    let list_json_out = bin()
        .args([
            "explain",
            "--list",
            "--format=json",
            "-o",
            list_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(list_json_out.status.code(), Some(0));
    let list_json = fs::read_to_string(&list_file).unwrap();
    assert!(list_json.contains("\"rules\": ["));
    for rule_id in &ids {
        assert!(list_json.contains(&format!("\"id\": \"{rule_id}\"")));
    }

    let list_text = render_explain_list(OutputFormat::Text).unwrap();
    for rule_id in &ids {
        assert!(list_text.contains(rule_id));
    }

    // explain --help and help explain
    for args in [&["explain", "--help"][..], &["help", "explain"][..]] {
        let out = bin().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8(out.stdout)
            .unwrap()
            .contains("bincompat explain"));
    }

    // Invalid invocations return exit code 2
    for bad_args in [
        &["explain", "BC999"][..],
        &["explain"][..],
        &["explain", "--list", "BC001"][..],
        &["explain", "--format=html", "BC001"][..],
    ] {
        let out = bin().args(bad_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for {bad_args:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

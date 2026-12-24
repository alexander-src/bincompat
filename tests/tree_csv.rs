use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const BINCOMPAT: &str = env!("CARGO_BIN_EXE_bincompat");
static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "bincompat_tree_csv_{label}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn push_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn build_elf64_with_needed(
    is_dso: bool,
    needed: &[&str],
    soname: Option<&str>,
    rpath: Option<&str>,
) -> Vec<u8> {
    let mut dynstr = vec![0u8];
    let mut add_str = |s: &str| -> u64 {
        let off = dynstr.len() as u64;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };

    let mut dyn_entries: Vec<(u64, u64)> = Vec::new();
    for n in needed {
        dyn_entries.push((1, add_str(n))); // DT_NEEDED
    }
    if let Some(sn) = soname {
        dyn_entries.push((14, add_str(sn))); // DT_SONAME
    }
    if let Some(rp) = rpath {
        dyn_entries.push((15, add_str(rp))); // DT_RPATH
    }

    let shstrtab = b"\0.dynstr\0.dynamic\0.shstrtab\0".to_vec();
    let dynstr_off = 64usize;
    let dyn_off_unaligned = dynstr_off + dynstr.len();
    let dyn_off = (dyn_off_unaligned + 7) & !7;
    // DT_STRTAB (5), DT_STRSZ (10), DT_NULL (0)
    dyn_entries.push((5, dynstr_off as u64));
    dyn_entries.push((10, dynstr.len() as u64));
    dyn_entries.push((0, 0));

    let dyn_size = dyn_entries.len() * 16;
    let shstr_off = dyn_off + dyn_size;
    let shoff = ((shstr_off + shstrtab.len()) + 7) & !7;

    let mut buf = Vec::with_capacity(shoff + 4 * 64);
    buf.extend_from_slice(b"\x7fELF");
    buf.push(2); // ELFCLASS64
    buf.push(1); // ELFDATA2LSB
    buf.push(1);
    buf.extend_from_slice(&[0u8; 9]);
    push_u16(&mut buf, if is_dso { 3 } else { 2 }); // ET_DYN / ET_EXEC
    push_u16(&mut buf, 62); // EM_X86_64
    push_u32(&mut buf, 1);
    push_u64(&mut buf, 0);
    push_u64(&mut buf, 0);
    push_u64(&mut buf, shoff as u64);
    push_u32(&mut buf, 0);
    push_u16(&mut buf, 64);
    push_u16(&mut buf, 0);
    push_u16(&mut buf, 0);
    push_u16(&mut buf, 64);
    push_u16(&mut buf, 4);
    push_u16(&mut buf, 3);

    buf.extend_from_slice(&dynstr);
    while buf.len() < dyn_off {
        buf.push(0);
    }
    for (tag, val) in dyn_entries {
        push_u64(&mut buf, tag);
        push_u64(&mut buf, val);
    }
    buf.extend_from_slice(&shstrtab);
    while buf.len() < shoff {
        buf.push(0);
    }

    let push_sh = |b: &mut Vec<u8>,
                   name: u32,
                   ty: u32,
                   flags: u64,
                   off: u64,
                   sz: u64,
                   link: u32,
                   entsz: u64| {
        push_u32(b, name);
        push_u32(b, ty);
        push_u64(b, flags);
        push_u64(b, off);
        push_u64(b, off);
        push_u64(b, sz);
        push_u32(b, link);
        push_u32(b, 0);
        push_u64(b, 8);
        push_u64(b, entsz);
    };
    push_sh(&mut buf, 0, 0, 0, 0, 0, 0, 0);
    push_sh(
        &mut buf,
        1,
        3,
        2,
        dynstr_off as u64,
        dynstr.len() as u64,
        0,
        0,
    );
    push_sh(&mut buf, 9, 6, 3, dyn_off as u64, dyn_size as u64, 1, 16);
    push_sh(
        &mut buf,
        18,
        3,
        0,
        shstr_off as u64,
        shstrtab.len() as u64,
        0,
        0,
    );
    buf
}

fn parse_csv(csv: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {}
                _ => field.push(c),
            }
        }
    }
    rows
}

fn write_file(p: &Path, bytes: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

#[test]
fn cli_tree_csv_transitive_missing_and_out_file() {
    let dir = temp_dir("e2e");
    let app = dir.join("bin/app");
    let lib_dir = dir.join("lib");
    write_file(
        &app,
        &build_elf64_with_needed(false, &["libfoo.so.1"], None, Some("$ORIGIN/../lib")),
    );
    write_file(
        &lib_dir.join("libfoo.so.1"),
        &build_elf64_with_needed(
            true,
            &["libbar.so.2", "libghost.so"],
            Some("libfoo.so.1"),
            None,
        ),
    );
    write_file(
        &lib_dir.join("libbar.so.2"),
        &build_elf64_with_needed(true, &[], Some("libbar.so.2"), None),
    );

    let out_csv = dir.join("reports/tree.csv");
    fs::create_dir_all(out_csv.parent().unwrap()).unwrap();
    let res = Command::new(BINCOMPAT)
        .args([
            "tree",
            app.to_str().unwrap(),
            "--no-default-paths",
            "--format=csv",
            "--fail-on-missing",
            "--out",
            out_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(1));

    let raw = fs::read_to_string(&out_csv).unwrap();
    let rows = parse_csv(&raw);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0][0], "root");
    assert_eq!(rows[1][4], "root");
    assert_eq!(rows[2][3], "libfoo.so.1");
    assert_eq!(rows[2][4], "resolved");
    assert_eq!(rows[2][5], "rpath");
    assert_eq!(rows[3][1], "libfoo.so.1");
    assert_eq!(rows[3][2], "2");
    assert_eq!(rows[3][3], "libbar.so.2");
    assert_eq!(rows[3][4], "resolved");
    assert_eq!(rows[4][3], "libghost.so");
    assert_eq!(rows[4][4], "missing");

    let _ = fs::remove_dir_all(&dir);
}

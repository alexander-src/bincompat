use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bincompat::{
    render_tree, resolve_dependency_tree, DependencyStatus, OutputFormat, ResolutionSource,
    TreeOptions, Version,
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
struct ElfLibSpec<'a> {
    e_machine: u16,
    soname: Option<&'a str>,
    needed: Vec<&'a str>,
    rpath: Option<&'a str>,
    runpath: Option<&'a str>,
    glibc_tag: Option<&'a str>,
    dt_relr_tag: bool,
    is_dynamic: bool,
}

impl<'a> Default for ElfLibSpec<'a> {
    fn default() -> Self {
        Self {
            e_machine: 62, // EM_X86_64
            soname: None,
            needed: Vec::new(),
            rpath: None,
            runpath: None,
            glibc_tag: None,
            dt_relr_tag: false,
            is_dynamic: true,
        }
    }
}

fn build_elf64(spec: &ElfLibSpec<'_>) -> Vec<u8> {
    if !spec.is_dynamic {
        let mut ehdr = Vec::with_capacity(64);
        ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr.extend_from_slice(&[0u8; 8]);
        put_u16(&mut ehdr, 2); // ET_EXEC
        put_u16(&mut ehdr, spec.e_machine);
        put_u32(&mut ehdr, 1);
        put_u64(&mut ehdr, 0x40_1000);
        put_u64(&mut ehdr, 0);
        put_u64(&mut ehdr, 0);
        put_u32(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 56);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 64);
        put_u16(&mut ehdr, 0);
        put_u16(&mut ehdr, 0);
        return ehdr;
    }

    let mut dynstr = StrTab::new();
    let needed_offs: Vec<u32> = spec.needed.iter().map(|s| dynstr.push(s)).collect();
    let soname_off = spec.soname.map(|s| dynstr.push(s));
    let rpath_off = spec.rpath.map(|s| dynstr.push(s));
    let runpath_off = spec.runpath.map(|s| dynstr.push(s));
    let s_libc = dynstr.push("libc.so.6");
    let s_glibc_tag = spec.glibc_tag.map(|t| dynstr.push(t));
    let s_relr_tag = spec.dt_relr_tag.then(|| dynstr.push("GLIBC_ABI_DT_RELR"));
    let s_sym = dynstr.push("sample_sym");

    let mut dynamic = Vec::new();
    for off in &needed_offs {
        put_i64(&mut dynamic, 1); // DT_NEEDED
        put_u64(&mut dynamic, u64::from(*off));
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
    put_i64(&mut dynamic, 0);
    put_u64(&mut dynamic, 0);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0);

    let mut verneed = Vec::new();
    let has_verneed = s_glibc_tag.is_some() || s_relr_tag.is_some();
    if has_verneed {
        let aux_count = u16::from(s_glibc_tag.is_some()) + u16::from(s_relr_tag.is_some());
        put_u16(&mut verneed, 1);
        put_u16(&mut verneed, aux_count);
        put_u32(&mut verneed, s_libc);
        put_u32(&mut verneed, 16);
        put_u32(&mut verneed, 0);

        let mut next_idx: u16 = 2;
        if let Some(tag_off) = s_glibc_tag {
            put_u32(&mut dynsym, s_sym);
            dynsym.push((1 << 4) | 2);
            dynsym.push(0);
            put_u16(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u64(&mut dynsym, 0);
            put_u16(&mut versym, next_idx);

            put_u32(&mut verneed, 0);
            put_u16(&mut verneed, 0);
            put_u16(&mut verneed, next_idx);
            put_u32(&mut verneed, tag_off);
            put_u32(&mut verneed, if s_relr_tag.is_some() { 16 } else { 0 });
            next_idx += 1;
        }
        if let Some(relr_off) = s_relr_tag {
            put_u32(&mut verneed, 0);
            put_u16(&mut verneed, 0);
            put_u16(&mut verneed, next_idx);
            put_u32(&mut verneed, relr_off);
            put_u32(&mut verneed, 0);
        }
    }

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
    let shnum: u16 = if has_verneed { 6 } else { 3 };
    push_shdr(&mut elf, 0, 0, 0, 0, 0);
    push_shdr(&mut elf, 3, dynstr_off, dynstr.bytes.len() as u64, 0, 0);
    push_shdr(&mut elf, 6, dynamic_off, dynamic.len() as u64, 1, 16);
    if has_verneed {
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
    }

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3); // ET_DYN
    put_u16(&mut ehdr, spec.e_machine);
    put_u32(&mut ehdr, 1);
    put_u64(&mut ehdr, 0x1000);
    put_u64(&mut ehdr, 0);
    put_u64(&mut ehdr, shoff);
    put_u32(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, 56);
    put_u16(&mut ehdr, 0);
    put_u16(&mut ehdr, 64);
    put_u16(&mut ehdr, shnum);
    put_u16(&mut ehdr, 0);
    elf[0..64].copy_from_slice(&ehdr);
    elf
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bincompat_tree_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bincompat"))
}

#[test]
fn resolves_origin_runpath_search_path_sysroot_dedup_and_transitive_abi_summary() {
    let dir = temp_dir("full_closure");
    let rootfs = dir.join("rootfs");
    let bin_dir = rootfs.join("usr/bin");
    let usr_lib = rootfs.join("usr/lib");
    let multiarch_lib = rootfs.join("lib/x86_64-linux-gnu");
    let extra_dir = dir.join("extra");

    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&usr_lib).unwrap();
    fs::create_dir_all(&multiarch_lib).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();

    let app_path = bin_dir.join("app");
    fs::write(
        &app_path,
        build_elf64(&ElfLibSpec {
            needed: vec!["libalpha.so.1", "libshared.so.1"],
            runpath: Some("$ORIGIN/../lib"),
            glibc_tag: Some("GLIBC_2.28"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    fs::write(
        usr_lib.join("libalpha.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libalpha.so.1"),
            needed: vec!["libbeta.so.1", "libshared.so.1"],
            runpath: Some("$ORIGIN"),
            glibc_tag: Some("GLIBC_2.31"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    fs::write(
        usr_lib.join("libshared.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libshared.so.1"),
            needed: Vec::new(),
            glibc_tag: Some("GLIBC_2.17"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    fs::write(
        extra_dir.join("libbeta.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libbeta.so.1"),
            needed: vec!["libc.so.6"],
            glibc_tag: Some("GLIBC_2.36"),
            dt_relr_tag: true,
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    fs::write(
        multiarch_lib.join("libc.so.6"),
        build_elf64(&ElfLibSpec {
            soname: Some("libc.so.6"),
            needed: Vec::new(),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    // Library API verification
    let opts = TreeOptions {
        search_paths: vec![extra_dir.clone()],
        sysroot: Some(rootfs.clone()),
        use_env: false,
        no_default_paths: false,
        max_depth: 32,
    };
    let tree = resolve_dependency_tree(&app_path, &opts).unwrap();
    assert_eq!(tree.summary.unique_resolved, 4);
    assert_eq!(tree.summary.missing_count, 0);
    assert_eq!(tree.summary.cycle_count, 0);
    assert_eq!(
        tree.summary.max_versions.get("GLIBC"),
        Version::parse("2.36").as_ref()
    );
    assert!(tree
        .summary
        .abi_tags
        .iter()
        .any(|t| t.tag == "GLIBC_ABI_DT_RELR"));

    // Transitive distro matrix reflects libbeta.so.1's GLIBC_2.36 + GLIBC_ABI_DT_RELR
    let rhel8 = tree
        .summary
        .distro_matrix
        .iter()
        .find(|d| d.baseline.id == "rhel-8")
        .unwrap();
    assert!(!rhel8.compatible);
    let deb12 = tree
        .summary
        .distro_matrix
        .iter()
        .find(|d| d.baseline.id == "debian-12")
        .unwrap();
    assert!(deb12.compatible);

    // Resolution sources & deduplication ([seen])
    let alpha = &tree.root_children[0];
    assert_eq!(alpha.needed, "libalpha.so.1");
    assert_eq!(alpha.status, DependencyStatus::Resolved);
    assert_eq!(alpha.source, Some(ResolutionSource::Runpath));

    let beta = &alpha.children[0];
    assert_eq!(beta.needed, "libbeta.so.1");
    assert_eq!(beta.status, DependencyStatus::Resolved);
    assert_eq!(beta.source, Some(ResolutionSource::SearchPath));

    let libc = &beta.children[0];
    assert_eq!(libc.needed, "libc.so.6");
    assert_eq!(libc.status, DependencyStatus::Resolved);
    assert_eq!(libc.source, Some(ResolutionSource::DefaultPath));

    // libshared.so.1 is expanded under libalpha.so.1 first (DFS), then seen at root level
    let shared_first = &alpha.children[1];
    assert_eq!(shared_first.needed, "libshared.so.1");
    assert_eq!(shared_first.status, DependencyStatus::Resolved);
    let shared_dup = &tree.root_children[1];
    assert_eq!(shared_dup.needed, "libshared.so.1");
    assert_eq!(shared_dup.status, DependencyStatus::Seen);

    // CLI verification across all 4 formats (text, json, markdown, html) + -o + -q
    for fmt in ["text", "json", "markdown", "html"] {
        let out = bin()
            .args([
                "tree",
                app_path.to_str().unwrap(),
                "--search-path",
                extra_dir.to_str().unwrap(),
                "--sysroot",
                rootfs.to_str().unwrap(),
                "--fail-on-missing",
                &format!("--format={fmt}"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "tree --format={fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("libalpha.so.1"));
        assert!(stdout.contains("libbeta.so.1"));
        assert!(stdout.contains("libc.so.6"));
        if fmt == "json" {
            assert!(stdout.contains("\"command\": \"tree\""));
            assert!(stdout.contains("\"unique_resolved\": 4"));
            assert!(stdout.contains("\"GLIBC\": \"2.36\""));
        } else if fmt == "html" {
            assert!(stdout.starts_with("<!DOCTYPE html>"));
            assert!(stdout.contains("prefers-color-scheme: dark"));
            assert!(!stdout.to_ascii_lowercase().contains("<script"));
            assert!(stdout.contains("GLIBC_2.36"));
        }
    }

    // --quiet suppresses stdout when no dependencies are missing
    let quiet_out = bin()
        .args([
            "tree",
            app_path.to_str().unwrap(),
            "--search-path",
            extra_dir.to_str().unwrap(),
            "--sysroot",
            rootfs.to_str().unwrap(),
            "--fail-on-missing",
            "-q",
        ])
        .output()
        .unwrap();
    assert_eq!(quiet_out.status.code(), Some(0));
    assert!(quiet_out.stdout.is_empty());

    // --no-default-paths hides sysroot libc.so.6 -> [MISSING] and exit 1 with --fail-on-missing
    let missing_out = bin()
        .args([
            "tree",
            app_path.to_str().unwrap(),
            "--search-path",
            extra_dir.to_str().unwrap(),
            "--no-default-paths",
            "--fail-on-missing",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(1));
    let missing_stdout = String::from_utf8(missing_out.stdout).unwrap();
    assert!(missing_stdout.contains("libc.so.6 => [MISSING]"));
    assert!(missing_stdout.contains("1 missing"));

    // Without --fail-on-missing, missing dependencies still exit 0
    let missing_ok = bin()
        .args([
            "tree",
            app_path.to_str().unwrap(),
            "--search-path",
            extra_dir.to_str().unwrap(),
            "--no-default-paths",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_ok.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inherits_dt_rpath_unless_runpath_present_and_gates_ld_library_path_behind_use_env() {
    let dir = temp_dir("rpath_env");
    let bin_dir = dir.join("bin");
    let rpath_dir = dir.join("rpath_libs");
    let runpath_other = dir.join("other_libs");
    let env_dir = dir.join("env_libs");

    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&rpath_dir).unwrap();
    fs::create_dir_all(&runpath_other).unwrap();
    fs::create_dir_all(&env_dir).unwrap();

    // Case 1: app has DT_RPATH -> libmid (no rpath/runpath) inherits app's DT_RPATH to find libleaf
    let app_rpath = bin_dir.join("app_rpath");
    fs::write(
        &app_rpath,
        build_elf64(&ElfLibSpec {
            needed: vec!["libmid.so.1"],
            rpath: Some("${ORIGIN}/../rpath_libs"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    fs::write(
        rpath_dir.join("libmid.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libmid.so.1"),
            needed: vec!["libleaf.so.1"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    fs::write(
        rpath_dir.join("libleaf.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libleaf.so.1"),
            needed: Vec::new(),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    let tree = resolve_dependency_tree(
        &app_rpath,
        &TreeOptions {
            no_default_paths: true,
            ..TreeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(tree.summary.unique_resolved, 2);
    assert_eq!(tree.summary.missing_count, 0);
    assert_eq!(tree.root_children[0].source, Some(ResolutionSource::Rpath));
    assert_eq!(
        tree.root_children[0].children[0].source,
        Some(ResolutionSource::Rpath)
    );

    // Case 2: app_runpath has DT_RUNPATH -> libmid does NOT inherit DT_RUNPATH, so libleaf is missing
    let app_runpath = bin_dir.join("app_runpath");
    fs::write(
        &app_runpath,
        build_elf64(&ElfLibSpec {
            needed: vec!["libmid.so.1"],
            runpath: Some("$ORIGIN/../rpath_libs"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    let tree_rp = resolve_dependency_tree(
        &app_runpath,
        &TreeOptions {
            no_default_paths: true,
            ..TreeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(tree_rp.root_children[0].status, DependencyStatus::Resolved);
    assert_eq!(
        tree_rp.root_children[0].children[0].status,
        DependencyStatus::Missing
    );
    assert_eq!(tree_rp.summary.missing_libraries, vec!["libleaf.so.1"]);

    // Case 3: LD_LIBRARY_PATH is ignored by default and honored only with --use-env
    let app_env = bin_dir.join("app_env");
    fs::write(
        &app_env,
        build_elf64(&ElfLibSpec {
            needed: vec!["libenvonly.so.1"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    fs::write(
        env_dir.join("libenvonly.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libenvonly.so.1"),
            needed: Vec::new(),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    let no_env = bin()
        .env("LD_LIBRARY_PATH", &env_dir)
        .args([
            "tree",
            app_env.to_str().unwrap(),
            "--no-default-paths",
            "--fail-on-missing",
        ])
        .output()
        .unwrap();
    assert_eq!(no_env.status.code(), Some(1));
    assert!(String::from_utf8(no_env.stdout)
        .unwrap()
        .contains("libenvonly.so.1 => [MISSING]"));

    let with_env = bin()
        .env("LD_LIBRARY_PATH", &env_dir)
        .args([
            "tree",
            app_env.to_str().unwrap(),
            "--no-default-paths",
            "--use-env",
            "--fail-on-missing",
        ])
        .output()
        .unwrap();
    assert_eq!(with_env.status.code(), Some(0));
    assert!(String::from_utf8(with_env.stdout)
        .unwrap()
        .contains("[LD_LIBRARY_PATH]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_cycles_respects_max_depth_and_skips_wrong_arch_and_non_elf_candidates() {
    let dir = temp_dir("cycle_arch");
    let wrong_arch_dir = dir.join("wrong_arch");
    let elf32_dir = dir.join("elf32");
    let script_dir = dir.join("ld_script");
    let right_dir = dir.join("right_arch");

    fs::create_dir_all(&wrong_arch_dir).unwrap();
    fs::create_dir_all(&elf32_dir).unwrap();
    fs::create_dir_all(&script_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();

    // Incompatible candidates for libarch.so.1 that must be skipped cleanly:
    // 1. AArch64 ELF64 (e_machine = 183)
    fs::write(
        wrong_arch_dir.join("libarch.so.1"),
        build_elf64(&ElfLibSpec {
            e_machine: 183,
            soname: Some("libarch.so.1"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    // 2. ELF32 header (ei_class = 1)
    let mut elf32_bytes = vec![0u8; 52];
    elf32_bytes[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1]);
    fs::write(elf32_dir.join("libarch.so.1"), elf32_bytes).unwrap();
    // 3. GNU ld ASCII linker script
    fs::write(
        script_dir.join("libarch.so.1"),
        b"/* GNU ld script */\nGROUP ( /lib64/libc.so.6 )\n",
    )
    .unwrap();
    // 4. Valid matching x86-64 ELF64 library
    fs::write(
        right_dir.join("libarch.so.1"),
        build_elf64(&ElfLibSpec {
            e_machine: 62,
            soname: Some("libarch.so.1"),
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    // Circular chain: app -> liba.so.1 -> libb.so.1 -> liba.so.1
    let app_path = dir.join("app");
    fs::write(
        &app_path,
        build_elf64(&ElfLibSpec {
            needed: vec!["liba.so.1", "libarch.so.1"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    fs::write(
        right_dir.join("liba.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("liba.so.1"),
            needed: vec!["libb.so.1"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    fs::write(
        right_dir.join("libb.so.1"),
        build_elf64(&ElfLibSpec {
            soname: Some("libb.so.1"),
            needed: vec!["liba.so.1"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();

    let opts = TreeOptions {
        search_paths: vec![
            wrong_arch_dir.clone(),
            elf32_dir.clone(),
            script_dir.clone(),
            right_dir.clone(),
        ],
        sysroot: None,
        use_env: false,
        no_default_paths: true,
        max_depth: 32,
    };
    let tree = resolve_dependency_tree(&app_path, &opts).unwrap();
    assert_eq!(tree.summary.unique_resolved, 3);
    assert_eq!(tree.summary.missing_count, 0);
    assert_eq!(tree.summary.cycle_count, 1);

    // liba -> libb -> liba [cycle]
    let liba = &tree.root_children[0];
    assert_eq!(liba.status, DependencyStatus::Resolved);
    let libb = &liba.children[0];
    assert_eq!(libb.status, DependencyStatus::Resolved);
    let cycle_node = &libb.children[0];
    assert_eq!(cycle_node.needed, "liba.so.1");
    assert_eq!(cycle_node.status, DependencyStatus::Cycle);

    // libarch resolved from right_dir (skipped AArch64, ELF32, and ld script)
    let libarch = &tree.root_children[1];
    assert_eq!(libarch.status, DependencyStatus::Resolved);
    assert_eq!(
        libarch.resolved_path.as_deref(),
        Some(right_dir.join("libarch.so.1").as_path())
    );

    // Text output shows [cycle]
    let text = render_tree(OutputFormat::Text, &tree).unwrap();
    assert!(text.contains("[cycle]"));

    // --max-depth=1 stops expanding liba.so.1 (which has transitive dep libb.so.1)
    let shallow_opts = TreeOptions {
        max_depth: 1,
        ..opts
    };
    let shallow = resolve_dependency_tree(&app_path, &shallow_opts).unwrap();
    assert_eq!(shallow.summary.depth_limited_count, 1);
    assert_eq!(
        shallow.root_children[0].status,
        DependencyStatus::DepthLimit
    );
    assert!(shallow.root_children[0].children.is_empty());
    // libarch.so.1 has no transitive deps so it is still cleanly Resolved at depth 1
    assert_eq!(shallow.root_children[1].status, DependencyStatus::Resolved);

    // Static binary has 0 dependencies and passes --fail-on-missing cleanly
    let static_elf = dir.join("static_app");
    fs::write(
        &static_elf,
        build_elf64(&ElfLibSpec {
            is_dynamic: false,
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    let static_out = bin()
        .args([
            "tree",
            static_elf.to_str().unwrap(),
            "--no-default-paths",
            "--fail-on-missing",
        ])
        .output()
        .unwrap();
    assert_eq!(static_out.status.code(), Some(0));
    assert!(String::from_utf8(static_out.stdout)
        .unwrap()
        .contains("(no DT_NEEDED dependencies)"));

    // HTML escapes XSS payloads in unresolved DT_NEEDED names safely on all platforms
    let xss_elf = dir.join("xss_dep.elf");
    fs::write(
        &xss_elf,
        build_elf64(&ElfLibSpec {
            needed: vec!["<script>alert(\"x&'y\")</script>.so"],
            ..ElfLibSpec::default()
        }),
    )
    .unwrap();
    let xss_html_file = dir.join("tree_xss.html");
    let xss_out = bin()
        .args([
            "tree",
            xss_elf.to_str().unwrap(),
            "--no-default-paths",
            "--format=html",
            "-o",
            xss_html_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(xss_out.status.code(), Some(0));
    let xss_html = fs::read_to_string(&xss_html_file).unwrap();
    assert!(xss_html.starts_with("<!DOCTYPE html>"));
    assert!(!xss_html.to_ascii_lowercase().contains("<script"));
    assert!(xss_html.contains("&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;.so"));

    // Help and error exit codes
    for help_args in [&["tree", "--help"][..], &["help", "tree"][..]] {
        let out = bin().args(help_args).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8(out.stdout)
            .unwrap()
            .contains("bincompat tree"));
    }
    for bad_args in [
        &["tree"][..],
        &["tree", "--format=sarif", app_path.to_str().unwrap()][..],
        &["tree", "--format=github", app_path.to_str().unwrap()][..],
        &["tree", "--max-depth=0", app_path.to_str().unwrap()][..],
    ] {
        let out = bin().args(bad_args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn resolves_live_linux_system_binary_without_executing_ldd() {
    let target = std::path::Path::new("/usr/bin/env");
    if !target.is_file() {
        return;
    }
    let tree = resolve_dependency_tree(target, &TreeOptions::default()).unwrap();
    if tree.root_analysis.is_dynamic {
        assert!(tree.summary.unique_resolved >= 1);
        assert_eq!(tree.summary.missing_count, 0);
        assert_eq!(tree.summary.cycle_count, 0);
    }
}

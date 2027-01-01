use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::distro::{lookup_distro, TargetLibc, DISTRO_BASELINES};
use crate::elf::{try_analyze_elf64_file_for_exports, BinaryAnalysis, VersionDefinition};
use crate::error::{BincompatError, Result};
use crate::policy::Policy;
use crate::report::{md_escape, push_csv_field, push_json_str, OutputFormat};
use crate::version::{Version, VersionTag};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");

/// Canonical `--target` identifier for native Linux host ABI detection.
pub const HOST_TARGET_ID: &str = "host";

/// Returns true when `--target` or `bincompat.toml` selects the native host (`host` or `native`).
pub fn is_host_target_spec(spec: &str) -> bool {
    let normalized = spec.trim().to_ascii_lowercase();
    matches!(normalized.as_str(), "host" | "native")
}

/// Subset of fields parsed from `/etc/os-release` (or `/usr/lib/os-release`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    pub id: Option<String>,
    pub version_id: Option<String>,
    pub pretty_name: Option<String>,
    pub id_like: Vec<String>,
}

/// Detected Linux host (or sysroot) C/C++ runtime ABI ceiling derived directly
/// from ELF64 `.gnu.version_d` (`SHT_GNU_VERDEF` / `DT_VERDEF`) tables and
/// musl dynamic linker presence without invoking external tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAbi {
    /// Operating system name (always `"linux"` for detected Linux root filesystems).
    pub os: String,
    /// Detected architecture name (for example `x86_64`, `aarch64`, or `riscv64`).
    pub arch: String,
    /// Explicit sysroot directory inspected, or `None` when probing `/`.
    pub sysroot: Option<PathBuf>,
    /// Metadata parsed from `etc/os-release` or `usr/lib/os-release`, when present.
    pub os_release: OsRelease,
    /// Kernel release string read from `proc/sys/kernel/osrelease`, when available.
    pub kernel_release: Option<String>,
    /// Detected primary C library family (`glibc` or `musl`).
    pub libc: TargetLibc,
    /// Path to the inspected `libc.so.6` or `ld-musl-*.so.1`.
    pub libc_path: Option<PathBuf>,
    /// Path to the inspected `libstdc++.so.6`, if present.
    pub libstdcxx_path: Option<PathBuf>,
    /// Path to the inspected `libgcc_s.so.1`, if present.
    pub libgcc_path: Option<PathBuf>,
    /// Highest non-base numeric symbol version per family across inspected runtime libraries.
    pub max_versions: BTreeMap<String, Version>,
    /// Sorted public non-numeric ABI tags (excluding `*_PRIVATE` entries).
    pub abi_tags: BTreeSet<String>,
    /// True when the inspected glibc supports `DT_RELR` (`GLIBC_ABI_DT_RELR` or `glibc >= 2.36`).
    pub supports_dt_relr: bool,
    /// Highest `GLIBC` version exported by `libc.so.6`, if detected.
    pub glibc: Option<Version>,
    /// Highest `GLIBCXX` version exported by `libstdc++.so.6`, if detected.
    pub glibcxx: Option<Version>,
    /// Exact built-in `--target` preset matching `os-release`, if any.
    pub matched_target: Option<&'static str>,
    /// Newest built-in `--target` preset whose ABI ceiling fits within this host
    /// (when `libstdc++.so.6` is absent, only `glibc` and `DT_RELR` are compared).
    pub highest_compatible_target: Option<&'static str>,
    /// All built-in `--target` presets whose ABI ceiling fits within this host.
    pub compatible_targets: Vec<&'static str>,
}

/// Parses standard `os-release(5)` key/value content into an [`OsRelease`].
pub fn parse_os_release(raw: &str) -> OsRelease {
    let mut info = OsRelease::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = unquote_os_release_value(raw_val.trim());
        if val.is_empty() {
            continue;
        }
        match key {
            "ID" => info.id = Some(val.to_ascii_lowercase()),
            "VERSION_ID" => info.version_id = Some(val),
            "PRETTY_NAME" => info.pretty_name = Some(val),
            "ID_LIKE" => {
                info.id_like = val
                    .split_whitespace()
                    .map(|part| part.to_ascii_lowercase())
                    .collect();
            }
            _ => {}
        }
    }
    info
}

fn unquote_os_release_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    match next {
                        'n' | 'r' => out.push(' '),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                } else {
                    out.push('\\');
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

/// Extracts the trimmed kernel release string from `/proc/sys/kernel/osrelease` content.
pub fn parse_kernel_release(raw: &str) -> Option<String> {
    let trimmed = raw.lines().next().map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Extracts the highest numeric version per family and public non-numeric ABI tags
/// from parsed ELF64 `.gnu.version_d` entries.
pub fn extract_verdef_abi(
    verdefs: &[VersionDefinition],
) -> (BTreeMap<String, Version>, BTreeSet<String>) {
    let mut max_versions: BTreeMap<String, Version> = BTreeMap::new();
    let mut abi_tags: BTreeSet<String> = BTreeSet::new();

    for vd in verdefs {
        if vd.is_base || vd.name.is_empty() {
            continue;
        }
        match VersionTag::parse(&vd.name) {
            VersionTag::Versioned { family, version } => match max_versions.get(&family) {
                Some(existing) if existing >= &version => {}
                _ => {
                    max_versions.insert(family, version);
                }
            },
            VersionTag::AbiTag { raw } => {
                if !raw.ends_with("_PRIVATE") {
                    abi_tags.insert(raw);
                }
            }
        }
    }

    (max_versions, abi_tags)
}

fn merge_verdef_abi(
    dest_versions: &mut BTreeMap<String, Version>,
    dest_tags: &mut BTreeSet<String>,
    verdefs: &[VersionDefinition],
) {
    let (versions, tags) = extract_verdef_abi(verdefs);
    for (family, version) in versions {
        match dest_versions.get(&family) {
            Some(existing) if existing >= &version => {}
            _ => {
                dest_versions.insert(family, version);
            }
        }
    }
    dest_tags.extend(tags);
}

fn candidate_lib_dirs(sysroot: &Path, arch_hint: &str) -> Vec<PathBuf> {
    let primary_multiarch: &[&str] = match arch_hint {
        "x86_64" | "x86-64" | "amd64" => &["lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu"],
        "aarch64" | "arm64" => &["lib/aarch64-linux-gnu", "usr/lib/aarch64-linux-gnu"],
        "riscv64" | "riscv" => &["lib/riscv64-linux-gnu", "usr/lib/riscv64-linux-gnu"],
        "powerpc64" | "powerpc64le" => &[
            "lib/powerpc64le-linux-gnu",
            "usr/lib/powerpc64le-linux-gnu",
            "lib/powerpc64-linux-gnu",
            "usr/lib/powerpc64-linux-gnu",
        ],
        "s390x" => &["lib/s390x-linux-gnu", "usr/lib/s390x-linux-gnu"],
        "loongarch64" | "loongarch" => {
            &["lib/loongarch64-linux-gnu", "usr/lib/loongarch64-linux-gnu"]
        }
        _ => &[],
    };

    let standard = ["lib64", "usr/lib64", "lib", "usr/lib"];
    let fallback_multiarch = [
        "lib/x86_64-linux-gnu",
        "usr/lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "lib/riscv64-linux-gnu",
        "usr/lib/riscv64-linux-gnu",
        "lib/powerpc64le-linux-gnu",
        "usr/lib/powerpc64le-linux-gnu",
        "lib/s390x-linux-gnu",
        "usr/lib/s390x-linux-gnu",
        "lib/loongarch64-linux-gnu",
        "usr/lib/loongarch64-linux-gnu",
    ];

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut dirs = Vec::new();
    for rel in primary_multiarch
        .iter()
        .chain(standard.iter())
        .chain(fallback_multiarch.iter())
    {
        if seen.insert(*rel) {
            dirs.push(sysroot.join(rel));
        }
    }
    dirs
}

fn find_elf64_library<F>(
    dirs: &[PathBuf],
    filename: &str,
    canonicalize_found: bool,
    accept: F,
) -> Option<(PathBuf, BinaryAnalysis)>
where
    F: Fn(&BinaryAnalysis) -> bool,
{
    for dir in dirs {
        let candidate = dir.join(filename);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(Some(analysis)) = try_analyze_elf64_file_for_exports(&candidate, false) else {
            continue;
        };
        if accept(&analysis) {
            let reported = if canonicalize_found {
                fs::canonicalize(&candidate).unwrap_or(candidate)
            } else {
                candidate
            };
            return Some((reported, analysis));
        }
    }
    None
}

fn find_musl_loader(
    dirs: &[PathBuf],
    arch_hint: &str,
    canonicalize_found: bool,
) -> Option<(PathBuf, Option<String>)> {
    let preferred_name = format!("ld-musl-{arch_hint}.so.1");
    for dir in dirs {
        let preferred = dir.join(&preferred_name);
        if let Ok(meta) = fs::metadata(&preferred) {
            if meta.is_file() {
                let reported = if canonicalize_found {
                    fs::canonicalize(&preferred).unwrap_or(preferred)
                } else {
                    preferred
                };
                return Some((reported, Some(arch_hint.to_string())));
            }
        }
    }

    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with("ld-musl-") && name.ends_with(".so.1") {
                names.push(name.to_string());
            }
        }
        names.sort();
        for name in names {
            let candidate = dir.join(&name);
            let Ok(meta) = fs::metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let arch = name
                .strip_prefix("ld-musl-")
                .and_then(|rest| rest.strip_suffix(".so.1"))
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let reported = if canonicalize_found {
                fs::canonicalize(&candidate).unwrap_or(candidate)
            } else {
                candidate
            };
            return Some((reported, arch));
        }
    }

    None
}

fn normalize_elf_machine_arch(machine: &str, fallback: &str) -> String {
    match machine {
        "x86-64" => "x86_64".to_string(),
        "aarch64" => "aarch64".to_string(),
        "riscv" => "riscv64".to_string(),
        "powerpc64" => "powerpc64".to_string(),
        "s390x" => "s390x".to_string(),
        "loongarch" => "loongarch64".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => fallback.to_string(),
    }
}

fn match_os_release_target(os_release: &OsRelease, libc: TargetLibc) -> Option<&'static str> {
    let id = os_release.id.as_deref()?;
    if libc == TargetLibc::Musl {
        if id == "alpine" || os_release.id_like.iter().any(|item| item == "alpine") {
            return Some("alpine");
        }
        return None;
    }

    let mapped_id = match id {
        "almalinux" => "alma",
        other => other,
    };
    let version_id = os_release.version_id.as_deref()?.trim();
    if version_id.is_empty() {
        return None;
    }

    let full = format!("{mapped_id}-{version_id}");
    if let Some(baseline) = lookup_distro(&full) {
        return Some(baseline.id);
    }
    let compact = format!("{mapped_id}{version_id}");
    if let Some(baseline) = lookup_distro(&compact) {
        return Some(baseline.id);
    }
    if let Some((major, _)) = version_id.split_once('.') {
        let major_spec = format!("{mapped_id}-{major}");
        if let Some(baseline) = lookup_distro(&major_spec) {
            return Some(baseline.id);
        }
    }
    None
}

fn has_glibc_verdefs(analysis: &BinaryAnalysis) -> bool {
    analysis.verdefs.iter().any(|vd| {
        !vd.is_base
            && matches!(
                VersionTag::parse(&vd.name),
                VersionTag::Versioned { ref family, .. } if family == "GLIBC"
            )
    })
}

/// Inspects a Linux root filesystem at `sysroot` and returns its detected ABI ceilings.
///
/// Works on all platforms so non-Linux hosts can inspect extracted container or
/// target root filesystems with `bincompat host --sysroot <DIR>`.
pub fn detect_host_from_sysroot(sysroot: &Path, arch_hint: &str) -> Result<HostAbi> {
    let meta = fs::metadata(sysroot).map_err(|_| {
        BincompatError::InvalidArgument(format!("sysroot '{}' does not exist", sysroot.display()))
    })?;
    if !meta.is_dir() {
        return Err(BincompatError::InvalidArgument(format!(
            "sysroot '{}' is not a directory",
            sysroot.display()
        )));
    }

    let is_root = sysroot == Path::new("/");
    let os_release = fs::read_to_string(sysroot.join("etc/os-release"))
        .or_else(|_| fs::read_to_string(sysroot.join("usr/lib/os-release")))
        .map(|raw| parse_os_release(&raw))
        .unwrap_or_default();

    let kernel_release = fs::read_to_string(sysroot.join("proc/sys/kernel/osrelease"))
        .ok()
        .and_then(|raw| parse_kernel_release(&raw));

    let dirs = candidate_lib_dirs(sysroot, arch_hint);

    let prefer_musl = os_release.id.as_deref() == Some("alpine");
    let musl_first = if prefer_musl {
        find_musl_loader(&dirs, arch_hint, is_root)
    } else {
        None
    };

    if let Some((musl_path, musl_arch)) = musl_first {
        return Ok(build_musl_host(
            sysroot,
            is_root,
            musl_arch.unwrap_or_else(|| arch_hint.to_string()),
            os_release,
            kernel_release,
            musl_path,
        ));
    }

    if let Some((libc_path, libc_analysis)) =
        find_elf64_library(&dirs, "libc.so.6", is_root, has_glibc_verdefs)
    {
        let mut max_versions = BTreeMap::new();
        let mut abi_tags = BTreeSet::new();
        merge_verdef_abi(&mut max_versions, &mut abi_tags, &libc_analysis.verdefs);

        let libstdcxx =
            find_elf64_library(&dirs, "libstdc++.so.6", is_root, |a| !a.verdefs.is_empty());
        let libstdcxx_path = if let Some((path, analysis)) = libstdcxx {
            merge_verdef_abi(&mut max_versions, &mut abi_tags, &analysis.verdefs);
            Some(path)
        } else {
            None
        };

        let libgcc = find_elf64_library(&dirs, "libgcc_s.so.1", is_root, |a| !a.verdefs.is_empty());
        let libgcc_path = if let Some((path, analysis)) = libgcc {
            merge_verdef_abi(&mut max_versions, &mut abi_tags, &analysis.verdefs);
            Some(path)
        } else {
            None
        };

        let glibc = max_versions.get("GLIBC").cloned();
        let glibcxx = max_versions.get("GLIBCXX").cloned();
        let dt_relr_floor = Version::parse("2.36").expect("valid static version");
        let supports_dt_relr = abi_tags.contains("GLIBC_ABI_DT_RELR")
            || match &glibc {
                Some(v) => v >= &dt_relr_floor,
                None => false,
            };

        let compatible_targets: Vec<&'static str> = DISTRO_BASELINES
            .iter()
            .filter(|b| {
                let b_glibc = Version::parse(b.glibc).expect("valid static glibc version");
                let b_glibcxx = Version::parse(b.glibcxx).expect("valid static glibcxx version");
                let glibc_ok = match &glibc {
                    Some(v) => v >= &b_glibc,
                    None => false,
                };
                let glibcxx_ok = match &glibcxx {
                    Some(v) => v >= &b_glibcxx,
                    None => true,
                };
                let relr_ok = !b.supports_dt_relr || supports_dt_relr;
                glibc_ok && glibcxx_ok && relr_ok
            })
            .map(|b| b.id)
            .collect();

        let highest_compatible_target = compatible_targets.last().copied();
        let matched_target = match_os_release_target(&os_release, TargetLibc::Glibc);
        let arch = if is_root {
            arch_hint.to_string()
        } else {
            normalize_elf_machine_arch(&libc_analysis.machine, arch_hint)
        };

        return Ok(HostAbi {
            os: "linux".to_string(),
            arch,
            sysroot: if is_root {
                None
            } else {
                Some(sysroot.to_path_buf())
            },
            os_release,
            kernel_release,
            libc: TargetLibc::Glibc,
            libc_path: Some(libc_path),
            libstdcxx_path,
            libgcc_path,
            max_versions,
            abi_tags,
            supports_dt_relr,
            glibc,
            glibcxx,
            matched_target,
            highest_compatible_target,
            compatible_targets,
        });
    }

    if let Some((musl_path, musl_arch)) = find_musl_loader(&dirs, arch_hint, is_root) {
        return Ok(build_musl_host(
            sysroot,
            is_root,
            musl_arch.unwrap_or_else(|| arch_hint.to_string()),
            os_release,
            kernel_release,
            musl_path,
        ));
    }

    Err(BincompatError::InvalidArgument(format!(
        "could not detect a Linux glibc (libc.so.6) or musl (ld-musl-*.so.1) runtime under '{}'",
        sysroot.display()
    )))
}

fn build_musl_host(
    sysroot: &Path,
    is_root: bool,
    arch: String,
    os_release: OsRelease,
    kernel_release: Option<String>,
    musl_path: PathBuf,
) -> HostAbi {
    let matched_target = match_os_release_target(&os_release, TargetLibc::Musl);
    HostAbi {
        os: "linux".to_string(),
        arch,
        sysroot: if is_root {
            None
        } else {
            Some(sysroot.to_path_buf())
        },
        os_release,
        kernel_release,
        libc: TargetLibc::Musl,
        libc_path: Some(musl_path),
        libstdcxx_path: None,
        libgcc_path: None,
        max_versions: BTreeMap::new(),
        abi_tags: BTreeSet::new(),
        supports_dt_relr: false,
        glibc: None,
        glibcxx: None,
        matched_target,
        highest_compatible_target: Some("alpine"),
        compatible_targets: vec!["alpine"],
    }
}

/// Detects the running Linux host's native ELF64 runtime ABI ceilings.
///
/// Returns an [`BincompatError::InvalidArgument`] on non-Linux platforms; use
/// [`detect_host_from_sysroot`] (or `bincompat host --sysroot <DIR>`) to inspect
/// an extracted Linux root filesystem there.
pub fn detect_host() -> Result<HostAbi> {
    #[cfg(target_os = "linux")]
    {
        detect_host_from_sysroot(Path::new("/"), std::env::consts::ARCH)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(BincompatError::InvalidArgument(format!(
            "native host Linux ABI detection requires Linux (current OS: '{}'); pass --sysroot <DIR> to inspect a Linux root filesystem",
            std::env::consts::OS
        )))
    }
}

/// Applies a detected [`HostAbi`] onto a compatibility [`Policy`].
///
/// For glibc hosts, tightens every detected version family (never loosening a
/// stricter ceiling already set on `policy`), sets `TargetLibc::Glibc`, and
/// forbids `GLIBC_ABI_DT_RELR` when the host does not support `DT_RELR`.
/// For musl hosts, mirrors the built-in `alpine` target behavior.
pub fn apply_host_abi_to_policy(host: &HostAbi, policy: &mut Policy) {
    match host.libc {
        TargetLibc::Musl => {
            policy.target_libc = Some(TargetLibc::Musl);
            policy.require_glibc_abi = false;
            policy.max_versions.remove("GLIBC");
            policy.max_versions.remove("GLIBCXX");
            policy.forbid_abi_tags.remove("GLIBC_ABI_DT_RELR");
        }
        TargetLibc::Glibc => {
            for (family, version) in &host.max_versions {
                policy.tighten_max_version(family, version.clone());
            }
            if !host.supports_dt_relr {
                policy
                    .forbid_abi_tags
                    .insert("GLIBC_ABI_DT_RELR".to_string());
            }
            policy.require_glibc_abi = true;
            policy.target_libc = Some(TargetLibc::Glibc);
        }
    }
}

const HOST_CSV_HEADER: &str = "sysroot,os,arch,libc,distro_id,version_id,pretty_name,kernel_release,matched_target,highest_compatible_target,glibc,glibcxx,supports_dt_relr,abi_tags,compatible_targets\n";

/// Renders `bincompat host` output in `text`, `json`, `markdown`, `toml`, or `csv` format.
pub fn render_host(format: OutputFormat, host: &HostAbi) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_host_text(host)),
        OutputFormat::Json => Ok(render_host_json(host)),
        OutputFormat::Markdown => Ok(render_host_markdown(host)),
        OutputFormat::Toml => Ok(render_host_toml(host)),
        OutputFormat::Csv => Ok(render_host_csv(host)),
        other => Err(BincompatError::InvalidArgument(format!(
            "host does not support --format {} (expected text, json, markdown, toml, or csv)",
            other.as_str()
        ))),
    }
}

fn render_host_csv(host: &HostAbi) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(HOST_CSV_HEADER);
    let sysroot_s = host
        .sysroot
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let glibc_s = host
        .glibc
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let glibcxx_s = host
        .glibcxx
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let abi_tags_s = host
        .abi_tags
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(";");
    let compat_s = host.compatible_targets.join(";");

    push_csv_field(&mut out, &sysroot_s);
    out.push(',');
    push_csv_field(&mut out, &host.os);
    out.push(',');
    push_csv_field(&mut out, &host.arch);
    out.push(',');
    push_csv_field(&mut out, host.libc.as_str());
    out.push(',');
    push_csv_field(&mut out, host.os_release.id.as_deref().unwrap_or(""));
    out.push(',');
    push_csv_field(
        &mut out,
        host.os_release.version_id.as_deref().unwrap_or(""),
    );
    out.push(',');
    push_csv_field(
        &mut out,
        host.os_release.pretty_name.as_deref().unwrap_or(""),
    );
    out.push(',');
    push_csv_field(&mut out, host.kernel_release.as_deref().unwrap_or(""));
    out.push(',');
    push_csv_field(&mut out, host.matched_target.unwrap_or(""));
    out.push(',');
    push_csv_field(&mut out, host.highest_compatible_target.unwrap_or(""));
    out.push(',');
    push_csv_field(&mut out, &glibc_s);
    out.push(',');
    push_csv_field(&mut out, &glibcxx_s);
    out.push(',');
    out.push_str(if host.supports_dt_relr {
        "true,"
    } else {
        "false,"
    });
    push_csv_field(&mut out, &abi_tags_s);
    out.push(',');
    push_csv_field(&mut out, &compat_s);
    out.push('\n');
    out
}

fn sanitize_toml_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

fn push_toml_string(out: &mut String, raw: &str) {
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Renders a detected [`HostAbi`] as a portable `bincompat.toml` policy file.
pub fn render_host_toml(host: &HostAbi) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "# Captured by `bincompat host --format toml`");
    let _ = writeln!(
        out,
        "# Host: {} / {} ({})",
        sanitize_toml_comment(&host.os),
        sanitize_toml_comment(&host.arch),
        sanitize_toml_comment(&distro_label(&host.os_release))
    );
    if let Some(kernel) = &host.kernel_release {
        let _ = writeln!(out, "# Kernel: {}", sanitize_toml_comment(kernel));
    }
    if let Some(sysroot) = &host.sysroot {
        let _ = writeln!(
            out,
            "# Sysroot: {}",
            sanitize_toml_comment(&sysroot.to_string_lossy())
        );
    }
    if let Some(matched) = host.matched_target {
        let _ = writeln!(out, "# Matched distro target: {matched}");
    } else if let Some(highest) = host.highest_compatible_target {
        let _ = writeln!(out, "# Highest compatible baseline: {highest}");
    }
    let _ = writeln!(out);

    match host.libc {
        TargetLibc::Musl => {
            let _ = writeln!(out, "target = \"alpine\"");
        }
        TargetLibc::Glibc => {
            if let Some(glibc) = &host.glibc {
                let _ = writeln!(out, "max_glibc = \"{glibc}\"");
            }
            if let Some(glibcxx) = &host.glibcxx {
                let _ = writeln!(out, "max_glibcxx = \"{glibcxx}\"");
            }
            if let Some(cxxabi) = host.max_versions.get("CXXABI") {
                let _ = writeln!(out, "max_cxxabi = \"{cxxabi}\"");
            }
            if !host.supports_dt_relr {
                let _ = writeln!(out, "forbid_abi_tags = [\"GLIBC_ABI_DT_RELR\"]");
            }
            let extra: Vec<(&String, &Version)> = host
                .max_versions
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "GLIBC" | "GLIBCXX" | "CXXABI"))
                .collect();
            if !extra.is_empty() {
                let _ = writeln!(out);
                let _ = writeln!(out, "[max_versions]");
                for (family, ver) in extra {
                    let needs_quotes = !family
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                    if needs_quotes {
                        push_toml_string(&mut out, family);
                    } else {
                        out.push_str(family);
                    }
                    let _ = writeln!(out, " = \"{ver}\"");
                }
            }
        }
    }
    out
}

fn distro_label(os_release: &OsRelease) -> String {
    if let Some(pretty) = &os_release.pretty_name {
        pretty.clone()
    } else if let Some(id) = &os_release.id {
        if let Some(ver) = &os_release.version_id {
            format!("{id} {ver}")
        } else {
            id.clone()
        }
    } else {
        "unknown".to_string()
    }
}

fn render_host_text(host: &HostAbi) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "bincompat host (detected Linux runtime ABI)");
    let _ = writeln!(out, "  OS / arch:         {} / {}", host.os, host.arch);
    if let Some(sysroot) = &host.sysroot {
        let _ = writeln!(out, "  Sysroot:           {}", sysroot.display());
    }
    let _ = writeln!(
        out,
        "  Distro:            {}",
        distro_label(&host.os_release)
    );
    if let Some(kernel) = &host.kernel_release {
        let _ = writeln!(out, "  Kernel:            {kernel}");
    }
    let _ = writeln!(out, "  Libc:              {}", host.libc.as_str());
    if let Some(path) = &host.libc_path {
        let _ = writeln!(out, "  Libc path:         {}", path.display());
    }
    if let Some(path) = &host.libstdcxx_path {
        let _ = writeln!(out, "  libstdc++ path:    {}", path.display());
    }
    if let Some(path) = &host.libgcc_path {
        let _ = writeln!(out, "  libgcc_s path:     {}", path.display());
    }
    if host.libc == TargetLibc::Glibc {
        let glibc = host
            .glibc
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "none".to_string());
        let glibcxx = host
            .glibcxx
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "not found".to_string());
        let _ = writeln!(out, "  Max GLIBC:         {glibc}");
        let _ = writeln!(out, "  Max GLIBCXX:       {glibcxx}");
        let _ = writeln!(
            out,
            "  DT_RELR support:   {}",
            if host.supports_dt_relr { "yes" } else { "no" }
        );
    }
    let _ = writeln!(
        out,
        "  Matched target:    {}",
        host.matched_target.unwrap_or("none")
    );
    let _ = writeln!(
        out,
        "  Highest baseline:  {}",
        host.highest_compatible_target.unwrap_or("none")
    );
    if !host.max_versions.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Max version definitions (.gnu.version_d):");
        for (family, version) in &host.max_versions {
            let _ = writeln!(out, "  {family:<18} {version}");
        }
    }
    if !host.abi_tags.is_empty() {
        let _ = writeln!(out);
        let tags: Vec<&str> = host.abi_tags.iter().map(String::as_str).collect();
        let _ = writeln!(out, "ABI tags: {}", tags.join(", "));
    }
    out
}

fn push_json_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_json_opt_path(out: &mut String, val: Option<&Path>) {
    match val {
        Some(p) => {
            let owned = p.to_string_lossy();
            push_json_str(out, owned.as_ref());
        }
        None => out.push_str("null"),
    }
}

fn render_host_json(host: &HostAbi) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    out.push_str("  \"tool\": \"bincompat\",\n");
    out.push_str("  \"version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"os\": ");
    push_json_str(&mut out, &host.os);
    out.push_str(",\n  \"arch\": ");
    push_json_str(&mut out, &host.arch);
    out.push_str(",\n  \"sysroot\": ");
    push_json_opt_path(&mut out, host.sysroot.as_deref());
    out.push_str(",\n  \"os_release\": {\n    \"id\": ");
    push_json_opt_str(&mut out, host.os_release.id.as_deref());
    out.push_str(",\n    \"version_id\": ");
    push_json_opt_str(&mut out, host.os_release.version_id.as_deref());
    out.push_str(",\n    \"pretty_name\": ");
    push_json_opt_str(&mut out, host.os_release.pretty_name.as_deref());
    out.push_str(",\n    \"id_like\": [");
    for (idx, item) in host.os_release.id_like.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, item);
    }
    out.push_str("]\n  },\n  \"kernel_release\": ");
    push_json_opt_str(&mut out, host.kernel_release.as_deref());
    out.push_str(",\n  \"libc\": ");
    push_json_str(&mut out, host.libc.as_str());
    out.push_str(",\n  \"libc_path\": ");
    push_json_opt_path(&mut out, host.libc_path.as_deref());
    out.push_str(",\n  \"libstdcxx_path\": ");
    push_json_opt_path(&mut out, host.libstdcxx_path.as_deref());
    out.push_str(",\n  \"libgcc_path\": ");
    push_json_opt_path(&mut out, host.libgcc_path.as_deref());
    out.push_str(",\n  \"glibc\": ");
    let glibc_s = host.glibc.as_ref().map(ToString::to_string);
    push_json_opt_str(&mut out, glibc_s.as_deref());
    out.push_str(",\n  \"glibcxx\": ");
    let glibcxx_s = host.glibcxx.as_ref().map(ToString::to_string);
    push_json_opt_str(&mut out, glibcxx_s.as_deref());
    out.push_str(",\n  \"supports_dt_relr\": ");
    out.push_str(if host.supports_dt_relr {
        "true"
    } else {
        "false"
    });
    out.push_str(",\n  \"matched_target\": ");
    push_json_opt_str(&mut out, host.matched_target);
    out.push_str(",\n  \"highest_compatible_target\": ");
    push_json_opt_str(&mut out, host.highest_compatible_target);
    out.push_str(",\n  \"compatible_targets\": [");
    for (idx, target) in host.compatible_targets.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, target);
    }
    out.push_str("],\n  \"max_versions\": {");
    if !host.max_versions.is_empty() {
        out.push('\n');
        let total = host.max_versions.len();
        for (idx, (family, version)) in host.max_versions.iter().enumerate() {
            out.push_str("    ");
            push_json_str(&mut out, family);
            out.push_str(": ");
            let ver_s = version.to_string();
            push_json_str(&mut out, &ver_s);
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("},\n  \"abi_tags\": [");
    for (idx, tag) in host.abi_tags.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, tag);
    }
    out.push_str("]\n}\n");
    out
}

fn render_host_markdown(host: &HostAbi) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## Detected Linux Host ABI\n");
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(
        out,
        "| OS / arch | `{}` / `{}` |",
        md_escape(&host.os),
        md_escape(&host.arch)
    );
    if let Some(sysroot) = &host.sysroot {
        let _ = writeln!(
            out,
            "| Sysroot | `{}` |",
            md_escape(sysroot.to_string_lossy().as_ref())
        );
    }
    let _ = writeln!(
        out,
        "| Distro | {} |",
        md_escape(&distro_label(&host.os_release))
    );
    if let Some(kernel) = &host.kernel_release {
        let _ = writeln!(out, "| Kernel | `{}` |", md_escape(kernel));
    }
    let _ = writeln!(out, "| Libc | `{}` |", host.libc.as_str());
    if let Some(path) = &host.libc_path {
        let _ = writeln!(
            out,
            "| Libc path | `{}` |",
            md_escape(path.to_string_lossy().as_ref())
        );
    }
    if host.libc == TargetLibc::Glibc {
        let glibc = host
            .glibc
            .as_ref()
            .map(|v| format!("`{v}`"))
            .unwrap_or_else(|| "none".to_string());
        let glibcxx = host
            .glibcxx
            .as_ref()
            .map(|v| format!("`{v}`"))
            .unwrap_or_else(|| "not found".to_string());
        let _ = writeln!(out, "| Max GLIBC | {glibc} |");
        let _ = writeln!(out, "| Max GLIBCXX | {glibcxx} |");
        let _ = writeln!(
            out,
            "| DT_RELR | {} |",
            if host.supports_dt_relr { "yes" } else { "no" }
        );
    }
    let _ = writeln!(
        out,
        "| Matched target | {} |",
        host.matched_target
            .map(|t| format!("`{t}`"))
            .unwrap_or_else(|| "none".to_string())
    );
    let _ = writeln!(
        out,
        "| Highest baseline | {} |",
        host.highest_compatible_target
            .map(|t| format!("`{t}`"))
            .unwrap_or_else(|| "none".to_string())
    );

    if !host.max_versions.is_empty() {
        let _ = writeln!(out, "\n### Max Version Definitions\n");
        let _ = writeln!(out, "| Family | Max Version |");
        let _ = writeln!(out, "| --- | --- |");
        for (family, version) in &host.max_versions {
            let _ = writeln!(out, "| `{}` | `{version}` |", md_escape(family));
        }
    }
    if !host.abi_tags.is_empty() {
        let tags: Vec<String> = host
            .abi_tags
            .iter()
            .map(|t| format!("`{}`", md_escape(t)))
            .collect();
        let _ = writeln!(out, "\n### ABI Tags\n\n{}", tags.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_target_spec_matches_host_and_native() {
        assert!(is_host_target_spec("host"));
        assert!(is_host_target_spec("HOST"));
        assert!(is_host_target_spec(" native "));
        assert!(!is_host_target_spec("local"));
        assert!(!is_host_target_spec("rhel-8"));
    }

    #[test]
    fn parses_os_release_quotes_and_escapes() {
        let raw = r#"
# comment line
NAME="Ubuntu"
PRETTY_NAME="Ubuntu 24.04.1 LTS (\"Noble\")"
ID=ubuntu
ID_LIKE='debian linux'
VERSION_ID="24.04"
EMPTY=""
"#;
        let info = parse_os_release(raw);
        assert_eq!(info.id.as_deref(), Some("ubuntu"));
        assert_eq!(info.version_id.as_deref(), Some("24.04"));
        assert_eq!(
            info.pretty_name.as_deref(),
            Some("Ubuntu 24.04.1 LTS (\"Noble\")")
        );
        assert_eq!(info.id_like, vec!["debian", "linux"]);
    }

    #[test]
    fn parses_kernel_release() {
        assert_eq!(
            parse_kernel_release("6.12.4-arch1-1\n"),
            Some("6.12.4-arch1-1".to_string())
        );
        assert_eq!(parse_kernel_release("   \n"), None);
    }

    #[test]
    fn matches_os_release_targets_for_major_and_minor_versions() {
        let rhel94 = OsRelease {
            id: Some("almalinux".to_string()),
            version_id: Some("9.4".to_string()),
            ..OsRelease::default()
        };
        assert_eq!(
            match_os_release_target(&rhel94, TargetLibc::Glibc),
            Some("rhel-9")
        );

        let ubuntu = OsRelease {
            id: Some("ubuntu".to_string()),
            version_id: Some("24.04".to_string()),
            ..OsRelease::default()
        };
        assert_eq!(
            match_os_release_target(&ubuntu, TargetLibc::Glibc),
            Some("ubuntu-24.04")
        );

        let rolling = OsRelease {
            id: Some("cachyos".to_string()),
            id_like: vec!["arch".to_string()],
            ..OsRelease::default()
        };
        assert_eq!(match_os_release_target(&rolling, TargetLibc::Glibc), None);
    }
}

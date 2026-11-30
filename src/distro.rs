use std::sync::OnceLock;

use crate::elf::BinaryAnalysis;
use crate::version::Version;

/// Target C library ABI enforced by a policy (`--target`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetLibc {
    Glibc,
    Musl,
}

impl TargetLibc {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Glibc => "glibc",
            Self::Musl => "musl",
        }
    }
}

/// Reference Linux distribution baseline for glibc, libstdc++, and DT_RELR support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistroBaseline {
    pub id: &'static str,
    pub display_name: &'static str,
    pub glibc: &'static str,
    pub glibcxx: &'static str,
    pub supports_dt_relr: bool,
}

/// Built-in reference baselines for common LTS, cloud, and enterprise Linux distributions.
pub const DISTRO_BASELINES: &[DistroBaseline] = &[
    DistroBaseline {
        id: "centos-7",
        display_name: "CentOS / RHEL 7 (manylinux2014)",
        glibc: "2.17",
        glibcxx: "3.4.19",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "amazon-linux-2",
        display_name: "Amazon Linux 2",
        glibc: "2.26",
        glibcxx: "3.4.24",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "rhel-8",
        display_name: "RHEL / Rocky 8",
        glibc: "2.28",
        glibcxx: "3.4.25",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "ubuntu-20.04",
        display_name: "Ubuntu 20.04 LTS",
        glibc: "2.31",
        glibcxx: "3.4.28",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "debian-11",
        display_name: "Debian 11",
        glibc: "2.31",
        glibcxx: "3.4.28",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "rhel-9",
        display_name: "RHEL / Rocky 9",
        glibc: "2.34",
        glibcxx: "3.4.29",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "amazon-linux-2023",
        display_name: "Amazon Linux 2023",
        glibc: "2.34",
        glibcxx: "3.4.29",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "ubuntu-22.04",
        display_name: "Ubuntu 22.04 LTS",
        glibc: "2.35",
        glibcxx: "3.4.30",
        supports_dt_relr: false,
    },
    DistroBaseline {
        id: "debian-12",
        display_name: "Debian 12",
        glibc: "2.36",
        glibcxx: "3.4.30",
        supports_dt_relr: true,
    },
    DistroBaseline {
        id: "ubuntu-24.04",
        display_name: "Ubuntu 24.04 LTS",
        glibc: "2.39",
        glibcxx: "3.4.32",
        supports_dt_relr: true,
    },
    DistroBaseline {
        id: "rhel-10",
        display_name: "RHEL / Rocky 10",
        glibc: "2.39",
        glibcxx: "3.4.33",
        supports_dt_relr: true,
    },
    DistroBaseline {
        id: "debian-13",
        display_name: "Debian 13",
        glibc: "2.41",
        glibcxx: "3.4.33",
        supports_dt_relr: true,
    },
    DistroBaseline {
        id: "fedora-42",
        display_name: "Fedora 42",
        glibc: "2.41",
        glibcxx: "3.4.34",
        supports_dt_relr: true,
    },
    DistroBaseline {
        id: "ubuntu-26.04",
        display_name: "Ubuntu 26.04 LTS",
        glibc: "2.43",
        glibcxx: "3.4.34",
        supports_dt_relr: true,
    },
];

/// Compatibility result for one Linux distribution baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistroCompatibility {
    pub baseline: DistroBaseline,
    pub compatible: bool,
    pub reasons: Vec<String>,
}

/// Returns true when `--target` selects an Alpine / musl target (`alpine`, `musl`, `alpine-linux`).
pub fn is_musl_target_spec(spec: &str) -> bool {
    let normalized = spec.trim().to_ascii_lowercase().replace('_', "-");
    matches!(normalized.as_str(), "alpine" | "musl" | "alpine-linux")
}

/// Looks up a built-in glibc distribution target preset (case-insensitive, accepts common aliases).
pub fn lookup_distro(spec: &str) -> Option<DistroBaseline> {
    let normalized = spec.trim().to_ascii_lowercase().replace('_', "-");
    let canonical = match normalized.as_str() {
        "centos-7" | "centos7" | "rhel-7" | "rhel7" | "el7" | "manylinux2014"
        | "manylinux-2-17" => "centos-7",
        "amazon-linux-2" | "al2" | "amzn2" => "amazon-linux-2",
        "rhel-8" | "rhel8" | "rocky-8" | "rocky8" | "alma-8" | "el8" | "manylinux-2-28" => "rhel-8",
        "rhel-9" | "rhel9" | "rocky-9" | "rocky9" | "alma-9" | "el9" | "manylinux-2-34" => "rhel-9",
        "amazon-linux-2023" | "al2023" | "amzn2023" => "amazon-linux-2023",
        "rhel-10" | "rhel10" | "rocky-10" | "rocky10" | "alma-10" | "el10" | "manylinux-2-39" => {
            "rhel-10"
        }
        "ubuntu-20.04" | "ubuntu20.04" | "focal" => "ubuntu-20.04",
        "ubuntu-22.04" | "ubuntu22.04" | "jammy" | "manylinux-2-35" => "ubuntu-22.04",
        "ubuntu-24.04" | "ubuntu24.04" | "noble" => "ubuntu-24.04",
        "ubuntu-26.04" | "ubuntu26.04" | "resolute" => "ubuntu-26.04",
        "debian-11" | "debian11" | "bullseye" => "debian-11",
        "debian-12" | "debian12" | "bookworm" | "manylinux-2-36" => "debian-12",
        "debian-13" | "debian13" | "trixie" => "debian-13",
        "fedora-42" | "fedora42" | "f42" => "fedora-42",
        other => other,
    };
    DISTRO_BASELINES.iter().copied().find(|d| d.id == canonical)
}

/// Returns the canonical distribution target IDs accepted by `--target` (including `alpine`).
pub fn supported_target_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = DISTRO_BASELINES.iter().map(|d| d.id).collect();
    ids.push("alpine");
    ids
}

/// Returns accepted CLI aliases for a canonical distribution target ID.
pub fn target_aliases(id: &str) -> &'static [&'static str] {
    match id {
        "centos-7" => &[
            "centos7",
            "rhel-7",
            "rhel7",
            "el7",
            "manylinux2014",
            "manylinux-2-17",
        ],
        "amazon-linux-2" => &["al2", "amzn2"],
        "rhel-8" => &[
            "rhel8",
            "rocky-8",
            "rocky8",
            "alma-8",
            "el8",
            "manylinux-2-28",
        ],
        "rhel-9" => &[
            "rhel9",
            "rocky-9",
            "rocky9",
            "alma-9",
            "el9",
            "manylinux-2-34",
        ],
        "amazon-linux-2023" => &["al2023", "amzn2023"],
        "rhel-10" => &[
            "rhel10",
            "rocky-10",
            "rocky10",
            "alma-10",
            "el10",
            "manylinux-2-39",
        ],
        "ubuntu-20.04" => &["ubuntu20.04", "focal"],
        "ubuntu-22.04" => &["ubuntu22.04", "jammy", "manylinux-2-35"],
        "ubuntu-24.04" => &["ubuntu24.04", "noble"],
        "ubuntu-26.04" => &["ubuntu26.04", "resolute"],
        "debian-11" => &["debian11", "bullseye"],
        "debian-12" => &["debian12", "bookworm", "manylinux-2-36"],
        "debian-13" => &["debian13", "trixie"],
        "fedora-42" => &["fedora42", "f42"],
        "alpine" => &["musl", "alpine-linux"],
        _ => &[],
    }
}

/// Detects a dynamically linked musl binary from `PT_INTERP` (`ld-musl-*`) or
/// `DT_NEEDED` (`libc.musl-*`). Returns `None` for genuinely static binaries.
pub(crate) fn detect_dynamic_musl(analysis: &BinaryAnalysis) -> Option<String> {
    if let Some(interp) = &analysis.interpreter {
        let base = interp.rsplit('/').next().unwrap_or(interp.as_str());
        if base.starts_with("ld-musl-") {
            return Some(format!("PT_INTERP {interp}"));
        }
    }
    if analysis.is_dynamic {
        for lib in &analysis.needed {
            let base = lib.rsplit('/').next().unwrap_or(lib.as_str());
            if base.starts_with("libc.musl-") {
                return Some(format!("DT_NEEDED {lib}"));
            }
        }
    }
    None
}

/// Detects a glibc/libstdc++ dependency from `PT_INTERP` (`ld-linux*`/`ld64.so*`),
/// `DT_NEEDED` (`libc.so.6`), or `GLIBC`/`GLIBCXX` symbol version requirements.
/// Returns `None` for static binaries and pure dynamic musl binaries.
pub(crate) fn detect_glibc_dependency(analysis: &BinaryAnalysis) -> Option<String> {
    if let Some(interp) = &analysis.interpreter {
        let base = interp.rsplit('/').next().unwrap_or(interp.as_str());
        if base.starts_with("ld-linux") || base.starts_with("ld64.so") {
            return Some(format!("PT_INTERP {interp}"));
        }
    }
    if analysis.is_dynamic {
        for lib in &analysis.needed {
            let base = lib.rsplit('/').next().unwrap_or(lib.as_str());
            if base == "libc.so.6" || base.starts_with("libc.so.6.") {
                return Some(format!("DT_NEEDED {lib}"));
            }
        }
    }
    if let Some(ver) = analysis.max_versions.get("GLIBC") {
        return Some(format!("GLIBC_{ver} symbol version requirement"));
    }
    if let Some(ver) = analysis.max_versions.get("GLIBCXX") {
        return Some(format!("GLIBCXX_{ver} symbol version requirement"));
    }
    None
}

fn parsed_baseline_versions() -> &'static [(Version, Version)] {
    static PARSED: OnceLock<Vec<(Version, Version)>> = OnceLock::new();
    PARSED.get_or_init(|| {
        DISTRO_BASELINES
            .iter()
            .map(|b| {
                (
                    Version::parse(b.glibc).expect("valid static glibc version"),
                    Version::parse(b.glibcxx).expect("valid static glibcxx version"),
                )
            })
            .collect()
    })
}

/// Evaluates an ELF64 binary analysis against all built-in Linux distribution baselines.
pub fn evaluate_distro_matrix(analysis: &BinaryAnalysis) -> Vec<DistroCompatibility> {
    let has_dt_relr_tag = analysis
        .abi_tags
        .iter()
        .any(|t| t.tag == "GLIBC_ABI_DT_RELR");
    let has_dt_relr = has_dt_relr_tag || analysis.has_dt_relr;
    let musl_reason = detect_dynamic_musl(analysis)
        .map(|detail| format!("dynamic musl binary ({detail}) incompatible with glibc target"));
    let req_glibc = analysis.max_versions.get("GLIBC");
    let req_glibcxx = analysis.max_versions.get("GLIBCXX");
    let parsed_versions = parsed_baseline_versions();
    let mut glibc_str: Option<String> = None;
    let mut glibcxx_str: Option<String> = None;

    DISTRO_BASELINES
        .iter()
        .copied()
        .zip(parsed_versions.iter())
        .map(|(baseline, (max_glibc, max_glibcxx))| {
            let mut reasons = Vec::new();

            if let Some(reason) = &musl_reason {
                reasons.push(reason.clone());
            }
            if let Some(found) = req_glibc {
                if found > max_glibc {
                    let found_str = glibc_str.get_or_insert_with(|| found.to_string());
                    reasons.push(format!("GLIBC_{found_str} > {}", baseline.glibc));
                }
            }
            if let Some(found) = req_glibcxx {
                if found > max_glibcxx {
                    let found_str = glibcxx_str.get_or_insert_with(|| found.to_string());
                    reasons.push(format!("GLIBCXX_{found_str} > {}", baseline.glibcxx));
                }
            }
            if has_dt_relr && !baseline.supports_dt_relr {
                if has_dt_relr_tag {
                    reasons.push("requires GLIBC_ABI_DT_RELR (glibc >= 2.36)".to_string());
                } else {
                    reasons.push("requires DT_RELR (glibc >= 2.36)".to_string());
                }
            }

            DistroCompatibility {
                baseline,
                compatible: reasons.is_empty(),
                reasons,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_canonical_and_alias_targets() {
        assert_eq!(lookup_distro("centos-7").unwrap().glibc, "2.17");
        assert_eq!(lookup_distro("manylinux2014").unwrap().id, "centos-7");
        assert_eq!(lookup_distro("rhel-8").unwrap().glibc, "2.28");
        assert_eq!(lookup_distro("rocky-8").unwrap().id, "rhel-8");
        assert_eq!(lookup_distro("manylinux_2_28").unwrap().id, "rhel-8");
        assert_eq!(lookup_distro("Ubuntu-22.04").unwrap().glibc, "2.35");
        assert_eq!(lookup_distro("bookworm").unwrap().id, "debian-12");
        assert_eq!(lookup_distro("rocky-10").unwrap().id, "rhel-10");
        assert_eq!(lookup_distro("rhel-10").unwrap().glibcxx, "3.4.33");
        assert!(lookup_distro("unknown-os").is_none());

        // New cloud and modern distro baselines and aliases
        let al2 = lookup_distro("amazon-linux-2").unwrap();
        assert_eq!(al2.glibc, "2.26");
        assert_eq!(al2.glibcxx, "3.4.24");
        assert!(!al2.supports_dt_relr);
        assert_eq!(lookup_distro("al2").unwrap().id, "amazon-linux-2");
        assert_eq!(lookup_distro("amzn2").unwrap().id, "amazon-linux-2");

        let al2023 = lookup_distro("amazon-linux-2023").unwrap();
        assert_eq!(al2023.glibc, "2.34");
        assert_eq!(al2023.glibcxx, "3.4.29");
        assert!(!al2023.supports_dt_relr);
        assert_eq!(lookup_distro("AL2023").unwrap().id, "amazon-linux-2023");
        assert_eq!(lookup_distro("amzn2023").unwrap().id, "amazon-linux-2023");

        let f42 = lookup_distro("fedora-42").unwrap();
        assert_eq!(f42.glibc, "2.41");
        assert_eq!(f42.glibcxx, "3.4.34");
        assert!(f42.supports_dt_relr);
        assert_eq!(lookup_distro("f42").unwrap().id, "fedora-42");

        let u2604 = lookup_distro("ubuntu-26.04").unwrap();
        assert_eq!(u2604.glibc, "2.43");
        assert_eq!(u2604.glibcxx, "3.4.34");
        assert!(u2604.supports_dt_relr);
        assert_eq!(lookup_distro("ubuntu26.04").unwrap().id, "ubuntu-26.04");
        assert_eq!(lookup_distro("resolute").unwrap().id, "ubuntu-26.04");

        // Modern manylinux aliases
        assert_eq!(lookup_distro("manylinux_2_35").unwrap().id, "ubuntu-22.04");
        assert_eq!(lookup_distro("manylinux-2-35").unwrap().id, "ubuntu-22.04");
        assert_eq!(lookup_distro("manylinux_2_36").unwrap().id, "debian-12");
        assert_eq!(lookup_distro("manylinux-2-36").unwrap().id, "debian-12");
    }

    #[test]
    fn recognizes_musl_target_specs() {
        assert!(is_musl_target_spec("alpine"));
        assert!(is_musl_target_spec("ALPINE"));
        assert!(is_musl_target_spec("musl"));
        assert!(is_musl_target_spec("alpine-linux"));
        assert!(is_musl_target_spec("alpine_linux"));
        assert!(!is_musl_target_spec("rhel-8"));
        assert!(!is_musl_target_spec("ubuntu-24.04"));
        assert!(supported_target_ids().contains(&"alpine"));
    }
}

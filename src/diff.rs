use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::elf::{analyze_file, AttributedSymbol, BinaryAnalysis};
use crate::error::{BincompatError, Result};
use crate::version::{Version, VersionTag};
use crate::walk::{discover_targets, DiscoverOptions};

/// Selective ignore filters for `bincompat diff`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffOptions {
    /// Ignore `DT_NEEDED` library additions and removals (`BC101`).
    pub ignore_needed: bool,
    /// Ignore `DT_RPATH` and `DT_RUNPATH` additions and removals (`BC104`).
    pub ignore_rpath: bool,
    /// Ignore `PT_INTERP` dynamic linker path changes (`BC106`).
    pub ignore_interp: bool,
    /// Ignore binary hardening (`BC105`, including PIE, RELRO, NX, canary,
    /// fortify, textrel, CET, BTI, PAC) and `GNU_PROPERTY_X86_ISA_1_NEEDED`
    /// (`BC107`) regressions and improvements.
    pub ignore_hardening: bool,
}

impl DiffOptions {
    /// Returns true when no ignore filters are active.
    pub fn is_default(self) -> bool {
        !self.ignore_needed && !self.ignore_rpath && !self.ignore_interp && !self.ignore_hardening
    }
}

/// Single matched binary pair inside a directory-to-directory diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchDiffEntry {
    pub relative_path: String,
    pub baseline_path: String,
    pub candidate_path: String,
    pub diff: BinaryDiff,
}

/// Full directory-to-directory comparison result produced by `bincompat diff <DIR_A> <DIR_B>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchDiffReport {
    pub baseline_root: String,
    pub candidate_root: String,
    pub passed: bool,
    pub entries: Vec<BatchDiffEntry>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub baseline_skipped_non_elf: usize,
    pub candidate_skipped_non_elf: usize,
    pub baseline_excluded: usize,
    pub candidate_excluded: usize,
}

impl BatchDiffReport {
    pub fn passed_count(&self) -> usize {
        self.entries.iter().filter(|e| e.diff.passed).count()
    }

    pub fn failed_count(&self) -> usize {
        self.entries.len() - self.passed_count()
    }

    pub fn total_regressions(&self) -> usize {
        self.entries.iter().map(|e| e.diff.regressions.len()).sum()
    }
}

/// Single portability or hardening regression between baseline and candidate binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffRegression {
    AddedNeeded {
        library: String,
    },
    VersionBumped {
        family: String,
        baseline_max: Option<Version>,
        candidate_max: Version,
        library: String,
        raw_tag: String,
        symbols: Vec<AttributedSymbol>,
    },
    AddedAbiTag {
        library: String,
        tag: String,
        symbols: Vec<AttributedSymbol>,
    },
    AddedRpath {
        kind: String,
        value: String,
    },
    HardeningRegressed {
        control: String,
        baseline: String,
        candidate: String,
    },
    InterpreterChanged {
        baseline: Option<String>,
        candidate: Option<String>,
    },
    X86IsaNoteBumped {
        before: Option<u8>,
        after: u8,
    },
}

/// Non-failing improvements or dependency removals observed between baseline and candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffImprovements {
    pub removed_needed: Vec<String>,
    pub lowered_versions: Vec<(String, Version, Option<Version>)>,
    pub removed_abi_tags: Vec<(String, String)>,
    pub removed_rpath: Vec<(String, String)>,
    pub hardening_improved: Vec<(String, String, String)>,
    pub lowered_x86_isa_note: Option<(u8, Option<u8>)>,
}

impl DiffImprovements {
    pub fn is_empty(&self) -> bool {
        self.removed_needed.is_empty()
            && self.lowered_versions.is_empty()
            && self.removed_abi_tags.is_empty()
            && self.removed_rpath.is_empty()
            && self.hardening_improved.is_empty()
            && self.lowered_x86_isa_note.is_none()
    }
}

/// Full comparison result produced by `bincompat diff <baseline> <candidate>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryDiff {
    pub passed: bool,
    pub regressions: Vec<DiffRegression>,
    pub improvements: DiffImprovements,
}

/// Compares `baseline` and `candidate` ELF64 analyses and reports regressions and improvements.
pub fn diff_analyses(baseline: &BinaryAnalysis, candidate: &BinaryAnalysis) -> BinaryDiff {
    diff_analyses_with_options(baseline, candidate, DiffOptions::default())
}

/// Compares `baseline` and `candidate` ELF64 analyses applying selective `options` ignore filters.
pub fn diff_analyses_with_options(
    baseline: &BinaryAnalysis,
    candidate: &BinaryAnalysis,
    options: DiffOptions,
) -> BinaryDiff {
    let mut regressions = Vec::new();
    let mut improvements = DiffImprovements::default();

    // 1. DT_NEEDED library additions and removals
    if !options.ignore_needed {
        let base_needed: BTreeSet<&str> = baseline.needed.iter().map(String::as_str).collect();
        let cand_needed: BTreeSet<&str> = candidate.needed.iter().map(String::as_str).collect();
        for lib in cand_needed.difference(&base_needed) {
            regressions.push(DiffRegression::AddedNeeded {
                library: (*lib).to_string(),
            });
        }
        for lib in base_needed.difference(&cand_needed) {
            improvements.removed_needed.push((*lib).to_string());
        }
    }

    // 2. Symbol version bumps and newly introduced families
    let mut all_families: BTreeSet<&str> = BTreeSet::new();
    all_families.extend(baseline.max_versions.keys().map(String::as_str));
    all_families.extend(candidate.max_versions.keys().map(String::as_str));

    for family in all_families {
        let old_max = baseline.max_versions.get(family);
        let new_max = candidate.max_versions.get(family);
        match (old_max, new_max) {
            (Some(old_v), Some(new_v)) if new_v > old_v => {
                let entries = candidate_reqs_above(candidate, family, Some(old_v));
                for (library, raw_tag, symbols) in entries {
                    regressions.push(DiffRegression::VersionBumped {
                        family: family.to_string(),
                        baseline_max: Some(old_v.clone()),
                        candidate_max: new_v.clone(),
                        library,
                        raw_tag,
                        symbols,
                    });
                }
            }
            (None, Some(new_v)) => {
                let entries = candidate_reqs_above(candidate, family, None);
                for (library, raw_tag, symbols) in entries {
                    regressions.push(DiffRegression::VersionBumped {
                        family: family.to_string(),
                        baseline_max: None,
                        candidate_max: new_v.clone(),
                        library,
                        raw_tag,
                        symbols,
                    });
                }
            }
            (Some(old_v), Some(new_v)) if new_v < old_v => {
                improvements.lowered_versions.push((
                    family.to_string(),
                    old_v.clone(),
                    Some(new_v.clone()),
                ));
            }
            (Some(old_v), None) => {
                improvements
                    .lowered_versions
                    .push((family.to_string(), old_v.clone(), None));
            }
            _ => {}
        }
    }

    // 3. Non-numeric ABI tags in .gnu.version_r (e.g. GLIBC_ABI_DT_RELR)
    let base_tags: BTreeSet<(&str, &str)> = baseline
        .abi_tags
        .iter()
        .map(|t| (t.library.as_str(), t.tag.as_str()))
        .collect();
    let cand_tags: BTreeMap<(&str, &str), Vec<AttributedSymbol>> = candidate
        .requirements
        .iter()
        .filter_map(|req| match &req.parsed {
            VersionTag::AbiTag { raw } => {
                Some(((req.library.as_str(), raw.as_str()), req.symbols.clone()))
            }
            VersionTag::Versioned { .. } => None,
        })
        .collect();

    let mut added_glibc_dt_relr = false;
    let mut removed_glibc_dt_relr = false;
    for ((library, tag), symbols) in &cand_tags {
        if !base_tags.contains(&(*library, *tag)) {
            if *tag == "GLIBC_ABI_DT_RELR" {
                added_glibc_dt_relr = true;
            }
            regressions.push(DiffRegression::AddedAbiTag {
                library: (*library).to_string(),
                tag: (*tag).to_string(),
                symbols: symbols.clone(),
            });
        }
    }
    for (library, tag) in &base_tags {
        if !cand_tags.contains_key(&(*library, *tag)) {
            if *tag == "GLIBC_ABI_DT_RELR" {
                removed_glibc_dt_relr = true;
            }
            improvements
                .removed_abi_tags
                .push(((*library).to_string(), (*tag).to_string()));
        }
    }

    if !baseline.has_dt_relr && candidate.has_dt_relr && !added_glibc_dt_relr {
        regressions.push(DiffRegression::AddedAbiTag {
            library: "SHT_DYNAMIC".to_string(),
            tag: "DT_RELR".to_string(),
            symbols: Vec::new(),
        });
    } else if baseline.has_dt_relr && !candidate.has_dt_relr && !removed_glibc_dt_relr {
        improvements
            .removed_abi_tags
            .push(("SHT_DYNAMIC".to_string(), "DT_RELR".to_string()));
    }

    // 4. DT_RPATH / DT_RUNPATH additions and removals
    if !options.ignore_rpath {
        compare_search_path(
            "DT_RPATH",
            baseline.rpath.as_deref(),
            candidate.rpath.as_deref(),
            &mut regressions,
            &mut improvements,
        );
        compare_search_path(
            "DT_RUNPATH",
            baseline.runpath.as_deref(),
            candidate.runpath.as_deref(),
            &mut regressions,
            &mut improvements,
        );
    }

    // 5. Hardening posture comparisons
    let bg = baseline.gnu_properties;
    let cg = candidate.gnu_properties;
    if !options.ignore_hardening {
        let bh = baseline.hardening;
        let ch = candidate.hardening;
        if bh.pie.is_position_independent() && !ch.pie.is_position_independent() {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "PIE".to_string(),
                baseline: bh.pie.as_str().to_string(),
                candidate: ch.pie.as_str().to_string(),
            });
        } else if !bh.pie.is_position_independent() && ch.pie.is_position_independent() {
            improvements.hardening_improved.push((
                "PIE".to_string(),
                bh.pie.as_str().to_string(),
                ch.pie.as_str().to_string(),
            ));
        }

        if ch.relro < bh.relro {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "RELRO".to_string(),
                baseline: bh.relro.as_str().to_string(),
                candidate: ch.relro.as_str().to_string(),
            });
        } else if ch.relro > bh.relro {
            improvements.hardening_improved.push((
                "RELRO".to_string(),
                bh.relro.as_str().to_string(),
                ch.relro.as_str().to_string(),
            ));
        }

        if bh.nx.is_enabled() && !ch.nx.is_enabled() {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "NX".to_string(),
                baseline: bh.nx.as_str().to_string(),
                candidate: ch.nx.as_str().to_string(),
            });
        } else if !bh.nx.is_enabled() && ch.nx.is_enabled() {
            improvements.hardening_improved.push((
                "NX".to_string(),
                bh.nx.as_str().to_string(),
                ch.nx.as_str().to_string(),
            ));
        }

        if bh.stack_canary && !ch.stack_canary {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "stack-canary".to_string(),
                baseline: "present".to_string(),
                candidate: "absent".to_string(),
            });
        } else if !bh.stack_canary && ch.stack_canary {
            improvements.hardening_improved.push((
                "stack-canary".to_string(),
                "absent".to_string(),
                "present".to_string(),
            ));
        }

        let base_fortify = baseline.has_fortify_symbols();
        let cand_fortify = candidate.has_fortify_symbols();
        if base_fortify && !cand_fortify {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "fortify".to_string(),
                baseline: "present".to_string(),
                candidate: "absent".to_string(),
            });
        } else if !base_fortify && cand_fortify {
            improvements.hardening_improved.push((
                "fortify".to_string(),
                "absent".to_string(),
                "present".to_string(),
            ));
        }

        if !baseline.has_textrel && candidate.has_textrel {
            regressions.push(DiffRegression::HardeningRegressed {
                control: "textrel".to_string(),
                baseline: "absent".to_string(),
                candidate: "present".to_string(),
            });
        } else if baseline.has_textrel && !candidate.has_textrel {
            improvements.hardening_improved.push((
                "textrel".to_string(),
                "present".to_string(),
                "absent".to_string(),
            ));
        }

        for (control, base_has, cand_has) in [
            ("cet-ibt", bg.cet_ibt, cg.cet_ibt),
            ("cet-shstk", bg.cet_shstk, cg.cet_shstk),
            ("aarch64-bti", bg.aarch64_bti, cg.aarch64_bti),
            ("aarch64-pac", bg.aarch64_pac, cg.aarch64_pac),
        ] {
            if base_has && !cand_has {
                regressions.push(DiffRegression::HardeningRegressed {
                    control: control.to_string(),
                    baseline: "present".to_string(),
                    candidate: "absent".to_string(),
                });
            } else if !base_has && cand_has {
                improvements.hardening_improved.push((
                    control.to_string(),
                    "absent".to_string(),
                    "present".to_string(),
                ));
            }
        }
    }

    // 6. Dynamic linker / interpreter (PT_INTERP) changes
    if !options.ignore_interp && baseline.interpreter != candidate.interpreter {
        regressions.push(DiffRegression::InterpreterChanged {
            baseline: baseline.interpreter.clone(),
            candidate: candidate.interpreter.clone(),
        });
    }

    // 7. GNU_PROPERTY_X86_ISA_1_NEEDED microarchitecture level bumps and reductions
    if !options.ignore_hardening {
        match (bg.x86_isa_level(), cg.x86_isa_level()) {
            (Some(before), Some(after)) if after > before => {
                regressions.push(DiffRegression::X86IsaNoteBumped {
                    before: Some(before),
                    after,
                });
            }
            (None, Some(after)) if after > 1 => {
                regressions.push(DiffRegression::X86IsaNoteBumped {
                    before: None,
                    after,
                });
            }
            (Some(before), Some(after)) if after < before => {
                improvements.lowered_x86_isa_note = Some((before, Some(after)));
            }
            (Some(before), None) if before > 1 => {
                improvements.lowered_x86_isa_note = Some((before, None));
            }
            _ => {}
        }
    }

    BinaryDiff {
        passed: regressions.is_empty(),
        regressions,
        improvements,
    }
}

/// Discovers ELF64 binaries inside `baseline_dir` and `candidate_dir` keyed by
/// `/`-normalized relative path and diffs every matched pair with `diff_options`.
///
/// `BatchDiffReport::passed` is true when every matched binary pair has zero
/// regressions; added and removed ELF64 paths are reported deterministically as
/// inventory changes.
pub fn diff_directories(
    baseline_dir: &Path,
    candidate_dir: &Path,
    discover_options: DiscoverOptions,
    diff_options: DiffOptions,
) -> Result<BatchDiffReport> {
    let base_discovered =
        discover_targets(&[baseline_dir.to_path_buf()], discover_options.clone())?;
    let cand_discovered =
        discover_targets(&[candidate_dir.to_path_buf()], discover_options.clone())?;

    if base_discovered.elf_files.is_empty() && cand_discovered.elf_files.is_empty() {
        let skipped = base_discovered.skipped_non_elf + cand_discovered.skipped_non_elf;
        let excluded = base_discovered.excluded + cand_discovered.excluded;
        let excl = if excluded > 0 {
            format!(", excluded {excluded} path(s)")
        } else {
            String::new()
        };
        let hint = if discover_options.recursive {
            ""
        } else {
            "; pass -r/--recursive to descend into subdirectories"
        };
        return Err(BincompatError::InvalidArgument(format!(
            "no ELF64 binaries found in '{}' or '{}' (skipped {skipped} non-ELF file(s){excl}{hint})",
            baseline_dir.display(),
            candidate_dir.display()
        )));
    }

    let base_map = index_by_relative_path(baseline_dir, &base_discovered.elf_files);
    let cand_map = index_by_relative_path(candidate_dir, &cand_discovered.elf_files);

    let mut all_rel: BTreeSet<&str> = BTreeSet::new();
    all_rel.extend(base_map.keys().map(String::as_str));
    all_rel.extend(cand_map.keys().map(String::as_str));

    let mut entries = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();

    for rel in all_rel {
        match (base_map.get(rel), cand_map.get(rel)) {
            (Some(base_path), Some(cand_path)) => {
                let base_analysis = analyze_file(base_path)?;
                let cand_analysis = analyze_file(cand_path)?;
                let diff = diff_analyses_with_options(&base_analysis, &cand_analysis, diff_options);
                entries.push(BatchDiffEntry {
                    relative_path: rel.to_string(),
                    baseline_path: base_path.display().to_string(),
                    candidate_path: cand_path.display().to_string(),
                    diff,
                });
            }
            (None, Some(_)) => {
                added.push(rel.to_string());
            }
            (Some(_), None) => {
                removed.push(rel.to_string());
            }
            (None, None) => {}
        }
    }

    let passed = entries.iter().all(|e| e.diff.passed);
    Ok(BatchDiffReport {
        baseline_root: baseline_dir.display().to_string(),
        candidate_root: candidate_dir.display().to_string(),
        passed,
        entries,
        added,
        removed,
        baseline_skipped_non_elf: base_discovered.skipped_non_elf,
        candidate_skipped_non_elf: cand_discovered.skipped_non_elf,
        baseline_excluded: base_discovered.excluded,
        candidate_excluded: cand_discovered.excluded,
    })
}

fn index_by_relative_path(root: &Path, files: &[PathBuf]) -> BTreeMap<String, PathBuf> {
    let mut map = BTreeMap::new();
    for path in files {
        let rel = path.strip_prefix(root).unwrap_or(path.as_path());
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        map.insert(parts.join("/"), path.clone());
    }
    map
}

fn candidate_reqs_above(
    candidate: &BinaryAnalysis,
    family: &str,
    threshold: Option<&Version>,
) -> Vec<(String, String, Vec<AttributedSymbol>)> {
    let mut out = Vec::new();
    for req in &candidate.requirements {
        if let VersionTag::Versioned {
            family: req_family,
            version,
        } = &req.parsed
        {
            if req_family == family && threshold.map_or(true, |t| version > t) {
                out.push((
                    req.library.clone(),
                    req.raw_tag.clone(),
                    req.symbols.clone(),
                ));
            }
        }
    }
    out
}

const EMPTY_SEARCH_PATH_ENTRY: &str = "(empty/CWD)";

fn search_path_entries(raw: Option<&str>) -> BTreeSet<&str> {
    match raw {
        None => BTreeSet::new(),
        Some(val) => val
            .split(':')
            .map(|entry| {
                if entry.is_empty() {
                    EMPTY_SEARCH_PATH_ENTRY
                } else {
                    entry
                }
            })
            .collect(),
    }
}

fn compare_search_path(
    kind: &str,
    baseline: Option<&str>,
    candidate: Option<&str>,
    regressions: &mut Vec<DiffRegression>,
    improvements: &mut DiffImprovements,
) {
    let base_set = search_path_entries(baseline);
    let cand_set = search_path_entries(candidate);
    for entry in cand_set.difference(&base_set) {
        regressions.push(DiffRegression::AddedRpath {
            kind: kind.to_string(),
            value: (*entry).to_string(),
        });
    }
    for entry in base_set.difference(&cand_set) {
        improvements
            .removed_rpath
            .push((kind.to_string(), (*entry).to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_options_is_default_tracks_all_ignore_flags() {
        assert!(DiffOptions::default().is_default());
        assert!(!DiffOptions {
            ignore_needed: true,
            ..DiffOptions::default()
        }
        .is_default());
        assert!(!DiffOptions {
            ignore_rpath: true,
            ..DiffOptions::default()
        }
        .is_default());
        assert!(!DiffOptions {
            ignore_interp: true,
            ..DiffOptions::default()
        }
        .is_default());
        assert!(!DiffOptions {
            ignore_hardening: true,
            ..DiffOptions::default()
        }
        .is_default());
    }
}

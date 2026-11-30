use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::elf::{
    analyze_file_with_options, try_analyze_elf64_file, AnalyzeOptions, AttributedSymbol,
    BinaryAnalysis, ExportedSymbol, PieStatus, VersionDefinition,
};
use crate::error::{BincompatError, Result};
use crate::snapshot::SnapshotEntry;
use crate::version::{Version, VersionTag};
use crate::walk::{
    collect_candidate_files, glob_matches, is_elf64_file, CandidatePath, DiscoverOptions,
};

const DIFF_PARALLEL_THRESHOLD: usize = 16;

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
    /// Explicitly audit exported dynamic symbols and `DT_VERDEF` version definitions
    /// (`BC201`, `BC202`, `BC203`) even when inputs are not both shared libraries.
    pub check_exports: bool,
    /// Skip exported dynamic symbol and `DT_VERDEF` auditing (`BC201`, `BC202`, `BC203`)
    /// even when comparing shared libraries (`ET_DYN` DSOs).
    pub ignore_exports: bool,
}

impl DiffOptions {
    /// Returns true when no ignore or explicit export flags are active.
    pub fn is_default(self) -> bool {
        !self.ignore_needed
            && !self.ignore_rpath
            && !self.ignore_interp
            && !self.ignore_hardening
            && !self.check_exports
            && !self.ignore_exports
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
    /// `BC201`: Exported dynamic symbol present in baseline was removed in candidate.
    RemovedExportedSymbol {
        symbol: String,
    },
    /// `BC202`: Exported `DT_VERDEF` version definition node was removed or changed inheritance.
    ExportedVersionDefChanged {
        version: String,
        detail: String,
    },
    /// `BC203`: Retained exported dynamic symbol changed type, visibility, or default `@@VER` status.
    IncompatibleExportChange {
        symbol: String,
        detail: String,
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
    pub added_exports: Vec<String>,
    pub added_verdefs: Vec<String>,
}

impl DiffImprovements {
    pub fn is_empty(&self) -> bool {
        self.removed_needed.is_empty()
            && self.lowered_versions.is_empty()
            && self.removed_abi_tags.is_empty()
            && self.removed_rpath.is_empty()
            && self.hardening_improved.is_empty()
            && self.lowered_x86_isa_note.is_none()
            && self.added_exports.is_empty()
            && self.added_verdefs.is_empty()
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

    // 8. Exported ABI audit (DT_VERDEF and exported dynamic symbols: BC201..BC203)
    let audit_exports = if options.ignore_exports {
        false
    } else if options.check_exports {
        true
    } else {
        baseline.hardening.pie == PieStatus::Dso
            && candidate.hardening.pie == PieStatus::Dso
            && (!baseline.verdefs.is_empty()
                || !baseline.exported_symbols.is_empty()
                || !candidate.verdefs.is_empty()
                || !candidate.exported_symbols.is_empty())
    };
    if audit_exports {
        diff_exported_abi(baseline, candidate, &mut regressions, &mut improvements);
    }

    BinaryDiff {
        passed: regressions.is_empty(),
        regressions,
        improvements,
    }
}

/// Compares only exported ABI (`DT_VERDEF` version definitions and exported dynamic symbols,
/// `BC201`..`BC203`), used when diffing against an `exports --format json` snapshot that does not
/// record imported requirements or `DT_NEEDED`.
pub fn diff_exported_abi_only(
    baseline: &BinaryAnalysis,
    candidate: &BinaryAnalysis,
    options: DiffOptions,
) -> BinaryDiff {
    let mut regressions = Vec::new();
    let mut improvements = DiffImprovements::default();
    if !options.ignore_exports {
        diff_exported_abi(baseline, candidate, &mut regressions, &mut improvements);
    }
    BinaryDiff {
        passed: regressions.is_empty(),
        regressions,
        improvements,
    }
}

fn diff_exported_abi(
    baseline: &BinaryAnalysis,
    candidate: &BinaryAnalysis,
    regressions: &mut Vec<DiffRegression>,
    improvements: &mut DiffImprovements,
) {
    compare_exported_abi_slices(
        &baseline.verdefs,
        &baseline.exported_symbols,
        &candidate.verdefs,
        &candidate.exported_symbols,
        regressions,
        improvements,
    );
}

/// Shared exported-ABI comparator (`BC201`..`BC203`) reused by both `bincompat diff`
/// and `bincompat check --exports-baseline`.
pub(crate) fn compare_exported_abi_slices(
    base_verdefs: &[VersionDefinition],
    base_exported: &[ExportedSymbol],
    cand_verdefs: &[VersionDefinition],
    cand_exported: &[ExportedSymbol],
    regressions: &mut Vec<DiffRegression>,
    improvements: &mut DiffImprovements,
) {
    // Compare non-base DT_VERDEF version definition nodes (BC202).
    let base_defs: BTreeMap<&str, &VersionDefinition> = base_verdefs
        .iter()
        .filter(|vd| !vd.is_base)
        .map(|vd| (vd.name.as_str(), vd))
        .collect();
    let cand_defs: BTreeMap<&str, &VersionDefinition> = cand_verdefs
        .iter()
        .filter(|vd| !vd.is_base)
        .map(|vd| (vd.name.as_str(), vd))
        .collect();

    for (ver_name, base_vd) in &base_defs {
        match cand_defs.get(ver_name) {
            None => {
                regressions.push(DiffRegression::ExportedVersionDefChanged {
                    version: (*ver_name).to_string(),
                    detail: "removed version definition node".to_string(),
                });
            }
            Some(cand_vd) => {
                if base_vd.parents != cand_vd.parents {
                    let before = if base_vd.parents.is_empty() {
                        "none".to_string()
                    } else {
                        base_vd.parents.join(", ")
                    };
                    let after = if cand_vd.parents.is_empty() {
                        "none".to_string()
                    } else {
                        cand_vd.parents.join(", ")
                    };
                    regressions.push(DiffRegression::ExportedVersionDefChanged {
                        version: (*ver_name).to_string(),
                        detail: format!("parent version inheritance changed ({before} -> {after})"),
                    });
                }
            }
        }
    }
    for ver_name in cand_defs.keys() {
        if !base_defs.contains_key(ver_name) {
            improvements.added_verdefs.push((*ver_name).to_string());
        }
    }

    // Compare exported dynamic symbols keyed by (name, version) (BC201, BC203).
    let base_syms: BTreeMap<(&str, Option<&str>), &ExportedSymbol> = base_exported
        .iter()
        .map(|sym| ((sym.name.as_str(), sym.version.as_deref()), sym))
        .collect();
    let cand_syms: BTreeMap<(&str, Option<&str>), &ExportedSymbol> = cand_exported
        .iter()
        .map(|sym| ((sym.name.as_str(), sym.version.as_deref()), sym))
        .collect();

    for (key, base_sym) in &base_syms {
        match cand_syms.get(key) {
            None => {
                regressions.push(DiffRegression::RemovedExportedSymbol {
                    symbol: base_sym.qualified_name(),
                });
            }
            Some(cand_sym) => {
                if base_sym.sym_type != cand_sym.sym_type {
                    regressions.push(DiffRegression::IncompatibleExportChange {
                        symbol: base_sym.qualified_name(),
                        detail: format!(
                            "symbol type changed ({} -> {})",
                            base_sym.sym_type, cand_sym.sym_type
                        ),
                    });
                }
                if base_sym.visibility != cand_sym.visibility {
                    regressions.push(DiffRegression::IncompatibleExportChange {
                        symbol: base_sym.qualified_name(),
                        detail: format!(
                            "symbol visibility changed ({} -> {})",
                            base_sym.visibility, cand_sym.visibility
                        ),
                    });
                }
                if base_sym.version.is_some()
                    && base_sym.is_default_version
                    && !cand_sym.is_default_version
                {
                    regressions.push(DiffRegression::IncompatibleExportChange {
                        symbol: base_sym.qualified_name(),
                        detail: format!(
                            "default version demoted to hidden compatibility symbol ({} -> {})",
                            base_sym.qualified_name(),
                            cand_sym.qualified_name()
                        ),
                    });
                }
            }
        }
    }
    for (key, cand_sym) in &cand_syms {
        if !base_syms.contains_key(key) {
            improvements.added_exports.push(cand_sym.qualified_name());
        }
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
    let base_candidates =
        collect_candidate_files(&[baseline_dir.to_path_buf()], &discover_options)?;
    let cand_candidates =
        collect_candidate_files(&[candidate_dir.to_path_buf()], &discover_options)?;
    let base_excluded = base_candidates.excluded;
    let cand_excluded = cand_candidates.excluded;

    let base_map = index_candidates_by_relative_path(baseline_dir, base_candidates.files);
    let cand_map = index_candidates_by_relative_path(candidate_dir, cand_candidates.files);

    let mut all_rel: BTreeSet<&str> = BTreeSet::new();
    all_rel.extend(base_map.keys().map(String::as_str));
    all_rel.extend(cand_map.keys().map(String::as_str));

    enum DiffWorkItem<'a> {
        Pair(&'a str, &'a PathBuf, &'a PathBuf),
        BaseOnly(&'a str, &'a PathBuf),
        CandOnly(&'a str, &'a PathBuf),
    }

    let mut work_items: Vec<DiffWorkItem<'_>> = Vec::with_capacity(all_rel.len());
    for rel in all_rel {
        match (base_map.get(rel), cand_map.get(rel)) {
            (Some(base_path), Some(cand_path)) => {
                work_items.push(DiffWorkItem::Pair(rel, base_path, cand_path));
            }
            (Some(base_path), None) => {
                work_items.push(DiffWorkItem::BaseOnly(rel, base_path));
            }
            (None, Some(cand_path)) => {
                work_items.push(DiffWorkItem::CandOnly(rel, cand_path));
            }
            (None, None) => {}
        }
    }

    #[derive(Default)]
    struct DiffWorkerOutput {
        entries: Vec<(usize, BatchDiffEntry)>,
        added: Vec<(usize, String)>,
        removed: Vec<(usize, String)>,
        base_skipped: usize,
        cand_skipped: usize,
        err: Option<(usize, BincompatError)>,
    }

    let process_into =
        |idx: usize, item: &DiffWorkItem<'_>, acc: &mut DiffWorkerOutput| -> Result<()> {
            match *item {
                DiffWorkItem::Pair(rel, base_path, cand_path) => {
                    let initial_opts = AnalyzeOptions {
                        include_attributed_symbols: false,
                        include_exports: diff_options.check_exports,
                    };
                    let base_opt = try_analyze_elf64_file(base_path, initial_opts)?;
                    let cand_opt = try_analyze_elf64_file(cand_path, initial_opts)?;
                    match (base_opt, cand_opt) {
                        (Some(mut base_analysis), Some(mut cand_analysis)) => {
                            let need_dso_exports = !diff_options.check_exports
                                && !diff_options.ignore_exports
                                && base_analysis.hardening.pie == PieStatus::Dso
                                && cand_analysis.hardening.pie == PieStatus::Dso;
                            let need_cand_syms =
                                candidate_needs_symbol_attribution(&base_analysis, &cand_analysis);
                            if need_dso_exports {
                                base_analysis = analyze_file_with_options(
                                    base_path,
                                    AnalyzeOptions {
                                        include_attributed_symbols: false,
                                        include_exports: true,
                                    },
                                )?;
                            }
                            if need_cand_syms || need_dso_exports {
                                cand_analysis = analyze_file_with_options(
                                    cand_path,
                                    AnalyzeOptions {
                                        include_attributed_symbols: need_cand_syms,
                                        include_exports: diff_options.check_exports
                                            || need_dso_exports,
                                    },
                                )?;
                            }
                            let diff = diff_analyses_with_options(
                                &base_analysis,
                                &cand_analysis,
                                diff_options,
                            );
                            acc.entries.push((
                                idx,
                                BatchDiffEntry {
                                    relative_path: rel.to_string(),
                                    baseline_path: base_path.display().to_string(),
                                    candidate_path: cand_path.display().to_string(),
                                    diff,
                                },
                            ));
                        }
                        (None, Some(_)) => {
                            acc.base_skipped += 1;
                            acc.added.push((idx, rel.to_string()));
                        }
                        (Some(_), None) => {
                            acc.cand_skipped += 1;
                            acc.removed.push((idx, rel.to_string()));
                        }
                        (None, None) => {
                            acc.base_skipped += 1;
                            acc.cand_skipped += 1;
                        }
                    }
                }
                DiffWorkItem::BaseOnly(rel, base_path) => {
                    if is_elf64_file(base_path)? {
                        acc.removed.push((idx, rel.to_string()));
                    } else {
                        acc.base_skipped += 1;
                    }
                }
                DiffWorkItem::CandOnly(rel, cand_path) => {
                    if is_elf64_file(cand_path)? {
                        acc.added.push((idx, rel.to_string()));
                    } else {
                        acc.cand_skipped += 1;
                    }
                }
            }
            Ok(())
        };

    let workers = if work_items.len() >= DIFF_PARALLEL_THRESHOLD {
        thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(2)
            .min(work_items.len())
    } else {
        1
    };

    let (entries, added, removed, base_skipped, cand_skipped) = if workers <= 1 {
        let mut acc = DiffWorkerOutput::default();
        for (idx, item) in work_items.iter().enumerate() {
            process_into(idx, item, &mut acc)?;
        }
        (
            acc.entries.into_iter().map(|(_, e)| e).collect::<Vec<_>>(),
            acc.added.into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
            acc.removed.into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
            acc.base_skipped,
            acc.cand_skipped,
        )
    } else {
        let next_idx = AtomicUsize::new(0);
        let first_err = AtomicUsize::new(usize::MAX);
        let run_worker = || {
            let mut acc = DiffWorkerOutput::default();
            loop {
                let start = next_idx.fetch_add(16, Ordering::Relaxed);
                if start >= work_items.len() || start >= first_err.load(Ordering::Relaxed) {
                    break;
                }
                let end = (start + 16).min(work_items.len());
                for (idx, item) in work_items.iter().enumerate().take(end).skip(start) {
                    if idx >= first_err.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Err(err) = process_into(idx, item, &mut acc) {
                        first_err.fetch_min(idx, Ordering::Relaxed);
                        acc.err = Some((idx, err));
                        break;
                    }
                }
            }
            acc
        };

        let worker_results: Vec<DiffWorkerOutput> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers - 1);
            for _ in 0..(workers - 1) {
                handles.push(scope.spawn(run_worker));
            }
            let main_output = run_worker();
            let mut results = Vec::with_capacity(workers);
            results.push(main_output);
            for h in handles {
                results.push(h.join().expect("diff worker panicked"));
            }
            results
        });

        drop(work_items);
        drop(base_map);
        drop(cand_map);

        let mut earliest_err: Option<(usize, BincompatError)> = None;
        let mut base_skipped = 0usize;
        let mut cand_skipped = 0usize;
        let total_entries: usize = worker_results.iter().map(|o| o.entries.len()).sum();
        let mut indexed_entries = Vec::with_capacity(total_entries);
        let mut indexed_added = Vec::new();
        let mut indexed_removed = Vec::new();
        for output in worker_results {
            if let Some((idx, err)) = output.err {
                if earliest_err.as_ref().map(|(e, _)| idx < *e).unwrap_or(true) {
                    earliest_err = Some((idx, err));
                }
            }
            base_skipped += output.base_skipped;
            cand_skipped += output.cand_skipped;
            indexed_entries.extend(output.entries);
            indexed_added.extend(output.added);
            indexed_removed.extend(output.removed);
        }
        if let Some((_, err)) = earliest_err {
            return Err(err);
        }
        indexed_entries.sort_unstable_by_key(|(idx, _)| *idx);
        indexed_added.sort_unstable_by_key(|(idx, _)| *idx);
        indexed_removed.sort_unstable_by_key(|(idx, _)| *idx);
        (
            indexed_entries.into_iter().map(|(_, e)| e).collect(),
            indexed_added.into_iter().map(|(_, s)| s).collect(),
            indexed_removed.into_iter().map(|(_, s)| s).collect(),
            base_skipped,
            cand_skipped,
        )
    };

    if entries.is_empty() && added.is_empty() && removed.is_empty() {
        let skipped = base_skipped + cand_skipped;
        let excluded = base_excluded + cand_excluded;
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

    let passed = entries.iter().all(|e| e.diff.passed);
    Ok(BatchDiffReport {
        baseline_root: baseline_dir.display().to_string(),
        candidate_root: candidate_dir.display().to_string(),
        passed,
        entries,
        added,
        removed,
        baseline_skipped_non_elf: base_skipped,
        candidate_skipped_non_elf: cand_skipped,
        baseline_excluded: base_excluded,
        candidate_excluded: cand_excluded,
    })
}

/// Diffs a saved batch JSON snapshot (as baseline) against a live candidate directory.
#[allow(clippy::too_many_arguments)]
pub fn diff_snapshot_and_directory(
    baseline_label: &str,
    baseline_entries: &[SnapshotEntry],
    baseline_skipped: usize,
    baseline_excluded: usize,
    candidate_dir: &Path,
    discover_options: DiscoverOptions,
    diff_options: DiffOptions,
) -> Result<BatchDiffReport> {
    diff_snapshot_and_directory_with_mode(
        baseline_label,
        baseline_entries,
        baseline_skipped,
        baseline_excluded,
        candidate_dir,
        discover_options,
        diff_options,
        false,
    )
}

/// Diffs a saved batch JSON snapshot (as baseline) against a live candidate directory,
/// optionally restricting comparison to exported ABI only (for `bincompat exports --format json` snapshots).
#[allow(clippy::too_many_arguments)]
pub fn diff_snapshot_and_directory_with_mode(
    baseline_label: &str,
    baseline_entries: &[SnapshotEntry],
    baseline_skipped: usize,
    baseline_excluded: usize,
    candidate_dir: &Path,
    discover_options: DiscoverOptions,
    diff_options: DiffOptions,
    exports_only: bool,
) -> Result<BatchDiffReport> {
    let cand_candidates =
        collect_candidate_files(&[candidate_dir.to_path_buf()], &discover_options)?;
    let cand_excluded = cand_candidates.excluded;
    let cand_map = index_candidates_by_relative_path(candidate_dir, cand_candidates.files);
    let cand_keys: BTreeSet<String> = cand_map.keys().cloned().collect();

    let (base_map, extra_base_excluded) = index_snapshot_entries(
        baseline_entries,
        Some(&cand_keys),
        &discover_options.excludes,
    );
    let total_base_excluded = baseline_excluded + extra_base_excluded;

    let mut all_rel: BTreeSet<&str> = BTreeSet::new();
    all_rel.extend(base_map.keys().map(String::as_str));
    all_rel.extend(cand_map.keys().map(String::as_str));

    let mut entries = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut cand_skipped = 0usize;

    for rel in all_rel {
        match (base_map.get(rel), cand_map.get(rel)) {
            (Some(base_entry), Some(cand_path)) => {
                let want_exports = exports_only
                    || diff_options.check_exports
                    || (!diff_options.ignore_exports
                        && (!base_entry.analysis.verdefs.is_empty()
                            || !base_entry.analysis.exported_symbols.is_empty()));
                let init_opts = AnalyzeOptions {
                    include_attributed_symbols: false,
                    include_exports: want_exports,
                };
                match try_analyze_elf64_file(cand_path, init_opts)? {
                    Some(mut cand_analysis) => {
                        if !exports_only
                            && candidate_needs_symbol_attribution(
                                &base_entry.analysis,
                                &cand_analysis,
                            )
                        {
                            cand_analysis = analyze_file_with_options(
                                cand_path,
                                AnalyzeOptions {
                                    include_attributed_symbols: true,
                                    include_exports: want_exports,
                                },
                            )?;
                        }
                        let diff = if exports_only {
                            diff_exported_abi_only(
                                &base_entry.analysis,
                                &cand_analysis,
                                diff_options,
                            )
                        } else {
                            diff_analyses_with_options(
                                &base_entry.analysis,
                                &cand_analysis,
                                diff_options,
                            )
                        };
                        entries.push(BatchDiffEntry {
                            relative_path: rel.to_string(),
                            baseline_path: base_entry.path.clone(),
                            candidate_path: cand_path.display().to_string(),
                            diff,
                        });
                    }
                    None => {
                        cand_skipped += 1;
                        removed.push(rel.to_string());
                    }
                }
            }
            (Some(_), None) => removed.push(rel.to_string()),
            (None, Some(cand_path)) => {
                if is_elf64_file(cand_path)? {
                    added.push(rel.to_string());
                } else {
                    cand_skipped += 1;
                }
            }
            (None, None) => {}
        }
    }

    if entries.is_empty() && added.is_empty() && removed.is_empty() {
        return Err(BincompatError::InvalidArgument(format!(
            "no ELF64 binaries found in '{baseline_label}' or '{}'",
            candidate_dir.display()
        )));
    }

    let passed = entries.iter().all(|e| e.diff.passed);
    Ok(BatchDiffReport {
        baseline_root: baseline_label.to_string(),
        candidate_root: candidate_dir.display().to_string(),
        passed,
        entries,
        added,
        removed,
        baseline_skipped_non_elf: baseline_skipped,
        candidate_skipped_non_elf: cand_skipped,
        baseline_excluded: total_base_excluded,
        candidate_excluded: cand_excluded,
    })
}

/// Diffs a live baseline directory against a saved batch JSON snapshot (as candidate).
#[allow(clippy::too_many_arguments)]
pub fn diff_directory_and_snapshot(
    baseline_dir: &Path,
    candidate_label: &str,
    candidate_entries: &[SnapshotEntry],
    candidate_skipped: usize,
    candidate_excluded: usize,
    discover_options: DiscoverOptions,
    diff_options: DiffOptions,
) -> Result<BatchDiffReport> {
    diff_directory_and_snapshot_with_mode(
        baseline_dir,
        candidate_label,
        candidate_entries,
        candidate_skipped,
        candidate_excluded,
        discover_options,
        diff_options,
        false,
    )
}

/// Diffs a live baseline directory against a saved batch JSON snapshot (as candidate),
/// optionally restricting comparison to exported ABI only (for `bincompat exports --format json` snapshots).
#[allow(clippy::too_many_arguments)]
pub fn diff_directory_and_snapshot_with_mode(
    baseline_dir: &Path,
    candidate_label: &str,
    candidate_entries: &[SnapshotEntry],
    candidate_skipped: usize,
    candidate_excluded: usize,
    discover_options: DiscoverOptions,
    diff_options: DiffOptions,
    exports_only: bool,
) -> Result<BatchDiffReport> {
    let base_candidates =
        collect_candidate_files(&[baseline_dir.to_path_buf()], &discover_options)?;
    let base_excluded = base_candidates.excluded;
    let base_map = index_candidates_by_relative_path(baseline_dir, base_candidates.files);
    let base_keys: BTreeSet<String> = base_map.keys().cloned().collect();

    let (cand_map, extra_cand_excluded) = index_snapshot_entries(
        candidate_entries,
        Some(&base_keys),
        &discover_options.excludes,
    );
    let total_cand_excluded = candidate_excluded + extra_cand_excluded;

    let mut all_rel: BTreeSet<&str> = BTreeSet::new();
    all_rel.extend(base_map.keys().map(String::as_str));
    all_rel.extend(cand_map.keys().map(String::as_str));

    let mut entries = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut base_skipped = 0usize;

    for rel in all_rel {
        match (base_map.get(rel), cand_map.get(rel)) {
            (Some(base_path), Some(cand_entry)) => {
                let want_exports = exports_only
                    || diff_options.check_exports
                    || (!diff_options.ignore_exports
                        && (!cand_entry.analysis.verdefs.is_empty()
                            || !cand_entry.analysis.exported_symbols.is_empty()));
                let init_opts = AnalyzeOptions {
                    include_attributed_symbols: false,
                    include_exports: want_exports,
                };
                match try_analyze_elf64_file(base_path, init_opts)? {
                    Some(base_analysis) => {
                        let diff = if exports_only {
                            diff_exported_abi_only(
                                &base_analysis,
                                &cand_entry.analysis,
                                diff_options,
                            )
                        } else {
                            diff_analyses_with_options(
                                &base_analysis,
                                &cand_entry.analysis,
                                diff_options,
                            )
                        };
                        entries.push(BatchDiffEntry {
                            relative_path: rel.to_string(),
                            baseline_path: base_path.display().to_string(),
                            candidate_path: cand_entry.path.clone(),
                            diff,
                        });
                    }
                    None => {
                        base_skipped += 1;
                        added.push(rel.to_string());
                    }
                }
            }
            (Some(base_path), None) => {
                if is_elf64_file(base_path)? {
                    removed.push(rel.to_string());
                } else {
                    base_skipped += 1;
                }
            }
            (None, Some(_)) => added.push(rel.to_string()),
            (None, None) => {}
        }
    }

    if entries.is_empty() && added.is_empty() && removed.is_empty() {
        return Err(BincompatError::InvalidArgument(format!(
            "no ELF64 binaries found in '{}' or '{candidate_label}'",
            baseline_dir.display()
        )));
    }

    let passed = entries.iter().all(|e| e.diff.passed);
    Ok(BatchDiffReport {
        baseline_root: baseline_dir.display().to_string(),
        candidate_root: candidate_label.to_string(),
        passed,
        entries,
        added,
        removed,
        baseline_skipped_non_elf: base_skipped,
        candidate_skipped_non_elf: candidate_skipped,
        baseline_excluded: base_excluded,
        candidate_excluded: total_cand_excluded,
    })
}

/// Diffs two saved batch JSON snapshots against each other.
#[allow(clippy::too_many_arguments)]
pub fn diff_snapshots(
    baseline_label: &str,
    baseline_entries: &[SnapshotEntry],
    baseline_skipped: usize,
    baseline_excluded: usize,
    candidate_label: &str,
    candidate_entries: &[SnapshotEntry],
    candidate_skipped: usize,
    candidate_excluded: usize,
    excludes: &[String],
    diff_options: DiffOptions,
) -> Result<BatchDiffReport> {
    diff_snapshots_with_mode(
        baseline_label,
        baseline_entries,
        baseline_skipped,
        baseline_excluded,
        candidate_label,
        candidate_entries,
        candidate_skipped,
        candidate_excluded,
        excludes,
        diff_options,
        false,
    )
}

/// Diffs two saved batch JSON snapshots against each other, optionally comparing
/// exported ABI only when either snapshot was generated by `bincompat exports`.
#[allow(clippy::too_many_arguments)]
pub fn diff_snapshots_with_mode(
    baseline_label: &str,
    baseline_entries: &[SnapshotEntry],
    baseline_skipped: usize,
    baseline_excluded: usize,
    candidate_label: &str,
    candidate_entries: &[SnapshotEntry],
    candidate_skipped: usize,
    candidate_excluded: usize,
    excludes: &[String],
    diff_options: DiffOptions,
    exports_only: bool,
) -> Result<BatchDiffReport> {
    let ((base_map, extra_base_excl), (cand_map, extra_cand_excl)) =
        index_snapshot_pair(baseline_entries, candidate_entries, excludes);

    let mut all_rel: BTreeSet<&str> = BTreeSet::new();
    all_rel.extend(base_map.keys().map(String::as_str));
    all_rel.extend(cand_map.keys().map(String::as_str));

    let mut entries = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();

    for rel in all_rel {
        match (base_map.get(rel), cand_map.get(rel)) {
            (Some(base_entry), Some(cand_entry)) => {
                let diff = if exports_only {
                    diff_exported_abi_only(&base_entry.analysis, &cand_entry.analysis, diff_options)
                } else {
                    diff_analyses_with_options(
                        &base_entry.analysis,
                        &cand_entry.analysis,
                        diff_options,
                    )
                };
                entries.push(BatchDiffEntry {
                    relative_path: rel.to_string(),
                    baseline_path: base_entry.path.clone(),
                    candidate_path: cand_entry.path.clone(),
                    diff,
                });
            }
            (Some(_), None) => removed.push(rel.to_string()),
            (None, Some(_)) => added.push(rel.to_string()),
            (None, None) => {}
        }
    }

    if entries.is_empty() && added.is_empty() && removed.is_empty() {
        return Err(BincompatError::InvalidArgument(format!(
            "no ELF64 binaries found in '{baseline_label}' or '{candidate_label}'"
        )));
    }

    let passed = entries.iter().all(|e| e.diff.passed);
    Ok(BatchDiffReport {
        baseline_root: baseline_label.to_string(),
        candidate_root: candidate_label.to_string(),
        passed,
        entries,
        added,
        removed,
        baseline_skipped_non_elf: baseline_skipped,
        candidate_skipped_non_elf: candidate_skipped,
        baseline_excluded: baseline_excluded + extra_base_excl,
        candidate_excluded: candidate_excluded + extra_cand_excl,
    })
}

fn normalize_snapshot_path_parts(raw: &str) -> (Vec<String>, String) {
    let norm = raw.replace('\\', "/");
    let mut trimmed = norm.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let parts: Vec<String> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    if let Some((last, dirs)) = parts.split_last() {
        (dirs.to_vec(), last.clone())
    } else {
        (Vec::new(), raw.to_string())
    }
}

struct SplitSnapshotEntry<'a> {
    dirs: Vec<String>,
    file: String,
    entry: &'a SnapshotEntry,
}

type IndexedSnapshots<'a> = (BTreeMap<String, &'a SnapshotEntry>, usize);

fn split_snapshot_entries<'a>(
    entries: &'a [SnapshotEntry],
) -> (Vec<SplitSnapshotEntry<'a>>, usize) {
    if entries.is_empty() {
        return (Vec::new(), 0);
    }
    let split: Vec<SplitSnapshotEntry<'a>> = entries
        .iter()
        .map(|entry| {
            let (dirs, file) = normalize_snapshot_path_parts(&entry.path);
            SplitSnapshotEntry { dirs, file, entry }
        })
        .collect();

    let mut common_len = split[0].dirs.len();
    for item in split.iter().skip(1) {
        let mut matched = 0usize;
        while matched < common_len
            && matched < item.dirs.len()
            && split[0].dirs[matched] == item.dirs[matched]
        {
            matched += 1;
        }
        common_len = matched;
    }
    (split, common_len)
}

fn build_snapshot_key(dirs: &[String], file: &str, strip_len: usize) -> String {
    let rem = &dirs[strip_len.min(dirs.len())..];
    if rem.is_empty() {
        file.to_string()
    } else {
        let mut out = rem.join("/");
        out.push('/');
        out.push_str(file);
        out
    }
}

fn materialize_snapshot_map<'a>(
    split: Vec<SplitSnapshotEntry<'a>>,
    strip_len: usize,
    excludes: &[String],
) -> IndexedSnapshots<'a> {
    let mut map = BTreeMap::new();
    let mut excluded_count = 0usize;
    for item in split {
        let key = build_snapshot_key(&item.dirs, &item.file, strip_len);
        if excludes.iter().any(|pat| glob_matches(pat, &key)) {
            excluded_count += 1;
            continue;
        }
        map.insert(key, item.entry);
    }
    (map, excluded_count)
}

fn index_snapshot_entries<'a>(
    entries: &'a [SnapshotEntry],
    reference_keys: Option<&BTreeSet<String>>,
    excludes: &[String],
) -> IndexedSnapshots<'a> {
    if entries.is_empty() {
        return (BTreeMap::new(), 0);
    }
    let (split, common_len) = split_snapshot_entries(entries);
    let chosen_strip = if let Some(ref_keys) = reference_keys {
        let mut best_strip = common_len;
        let mut best_overlap = 0usize;
        for strip_len in (0..=common_len).rev() {
            let overlap = split
                .iter()
                .filter(|item| {
                    ref_keys.contains(&build_snapshot_key(&item.dirs, &item.file, strip_len))
                })
                .count();
            if overlap > best_overlap {
                best_overlap = overlap;
                best_strip = strip_len;
            }
        }
        best_strip
    } else {
        common_len
    };
    materialize_snapshot_map(split, chosen_strip, excludes)
}

fn index_snapshot_pair<'a>(
    baseline_entries: &'a [SnapshotEntry],
    candidate_entries: &'a [SnapshotEntry],
    excludes: &[String],
) -> (IndexedSnapshots<'a>, IndexedSnapshots<'a>) {
    if baseline_entries.is_empty() || candidate_entries.is_empty() {
        return (
            index_snapshot_entries(baseline_entries, None, excludes),
            index_snapshot_entries(candidate_entries, None, excludes),
        );
    }
    let (base_split, base_common) = split_snapshot_entries(baseline_entries);
    let (cand_split, cand_common) = split_snapshot_entries(candidate_entries);

    let mut best_b = base_common;
    let mut best_c = cand_common;
    let mut best_overlap = 0usize;
    let mut best_strip_sum = 0usize;

    for b_strip in (0..=base_common).rev() {
        let base_keys: BTreeSet<String> = base_split
            .iter()
            .map(|item| build_snapshot_key(&item.dirs, &item.file, b_strip))
            .collect();
        for c_strip in (0..=cand_common).rev() {
            let overlap = cand_split
                .iter()
                .filter(|item| {
                    base_keys.contains(&build_snapshot_key(&item.dirs, &item.file, c_strip))
                })
                .count();
            let strip_sum = b_strip + c_strip;
            if overlap > best_overlap
                || (overlap == best_overlap && overlap > 0 && strip_sum > best_strip_sum)
            {
                best_overlap = overlap;
                best_strip_sum = strip_sum;
                best_b = b_strip;
                best_c = c_strip;
            }
        }
    }

    (
        materialize_snapshot_map(base_split, best_b, excludes),
        materialize_snapshot_map(cand_split, best_c, excludes),
    )
}

fn candidate_needs_symbol_attribution(base: &BinaryAnalysis, cand: &BinaryAnalysis) -> bool {
    for (family, cand_ver) in &cand.max_versions {
        match base.max_versions.get(family) {
            Some(base_ver) if cand_ver <= base_ver => {}
            _ => return true,
        }
    }
    for cand_tag in &cand.abi_tags {
        let present_in_base = base
            .abi_tags
            .iter()
            .any(|b| b.library == cand_tag.library && b.tag == cand_tag.tag);
        if !present_in_base {
            return true;
        }
    }
    false
}

fn index_candidates_by_relative_path(
    root: &Path,
    files: Vec<CandidatePath>,
) -> BTreeMap<String, PathBuf> {
    let mut map = BTreeMap::new();
    for cand in files {
        let rel = cand.path.strip_prefix(root).unwrap_or(cand.path.as_path());
        let mut joined = String::new();
        for (i, comp) in rel.components().enumerate() {
            if i > 0 {
                joined.push('/');
            }
            joined.push_str(&comp.as_os_str().to_string_lossy());
        }
        map.insert(joined, cand.path);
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
        assert!(!DiffOptions {
            check_exports: true,
            ..DiffOptions::default()
        }
        .is_default());
        assert!(!DiffOptions {
            ignore_exports: true,
            ..DiffOptions::default()
        }
        .is_default());
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::diff::{compare_exported_abi_slices, DiffImprovements, DiffRegression};
use crate::distro::{
    detect_dynamic_musl, detect_glibc_dependency, is_musl_target_spec, lookup_distro,
    supported_target_ids, TargetLibc,
};
use crate::elf::{
    AttributedSymbol, BinaryAnalysis, ExportedSymbol, NxStatus, PieStatus, RelroStatus,
    VersionDefinition,
};
use crate::error::{BincompatError, Result};
use crate::snapshot::{
    load_scan_snapshot, load_scan_snapshot_with_kind, ScanSnapshot, SnapshotKind,
};
use crate::version::{Version, VersionTag};

/// One shared-library ABI baseline record loaded from a saved `bincompat exports`
/// or `bincompat scan` JSON snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportsBaselineEntry {
    pub path: String,
    pub soname: Option<String>,
    pub verdefs: Vec<VersionDefinition>,
    pub exported_symbols: Vec<ExportedSymbol>,
}

/// Exported ABI baseline used by `bincompat check --exports-baseline` to gate shared
/// libraries against `BC201`..`BC203` ABI breaks alongside runtime portability and
/// hardening rules (`BC001`..`BC016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportsBaseline {
    pub source: String,
    pub is_batch: bool,
    pub entries: Vec<ExportsBaselineEntry>,
}

impl ExportsBaseline {
    /// Loads and validates an exports ABI baseline from a saved `bincompat exports --format json`
    /// or `bincompat scan --format json` snapshot file.
    pub fn load(path: &Path) -> Result<Self> {
        let snapshot = load_scan_snapshot(path).map_err(|err| match err {
            BincompatError::InvalidArgument(msg) => BincompatError::InvalidArgument(format!(
                "invalid exports baseline '{}': {msg}",
                path.display()
            )),
            other => other,
        })?;
        Self::from_snapshot(path.display().to_string(), snapshot)
    }

    /// Builds an `ExportsBaseline` from an already-parsed `ScanSnapshot`.
    pub fn from_snapshot(source: impl Into<String>, snapshot: ScanSnapshot) -> Result<Self> {
        let source = source.into();
        match snapshot {
            ScanSnapshot::Single { path, analysis } => Ok(Self {
                source,
                is_batch: false,
                entries: vec![ExportsBaselineEntry {
                    path,
                    soname: analysis.soname,
                    verdefs: analysis.verdefs,
                    exported_symbols: analysis.exported_symbols,
                }],
            }),
            ScanSnapshot::Batch { entries, .. } => {
                if entries.is_empty() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "exports baseline '{source}' contains no binary entries"
                    )));
                }
                let mapped = entries
                    .into_iter()
                    .map(|entry| ExportsBaselineEntry {
                        path: entry.path,
                        soname: entry.analysis.soname,
                        verdefs: entry.analysis.verdefs,
                        exported_symbols: entry.analysis.exported_symbols,
                    })
                    .collect();
                Ok(Self {
                    source,
                    is_batch: true,
                    entries: mapped,
                })
            }
        }
    }

    /// Matches a candidate binary against this baseline using SONAME first, then filename
    /// basename, and optionally falling back to the sole entry when checking a single explicit
    /// binary against a single-entry baseline snapshot.
    pub fn match_binary(
        &self,
        candidate_path: Option<&str>,
        analysis: &BinaryAnalysis,
        allow_single_fallback: bool,
    ) -> Option<&ExportsBaselineEntry> {
        if let Some(soname) = analysis.soname.as_deref() {
            if let Some(hit) = self
                .entries
                .iter()
                .find(|entry| entry.soname.as_deref() == Some(soname))
            {
                return Some(hit);
            }
        }
        if let Some(cand_base) = candidate_path.and_then(normalized_basename) {
            if let Some(hit) = self
                .entries
                .iter()
                .find(|entry| normalized_basename(&entry.path) == Some(cand_base))
            {
                return Some(hit);
            }
        }
        if allow_single_fallback && !self.is_batch && self.entries.len() == 1 {
            return self.entries.first();
        }
        None
    }

    /// Formats a concise list of SONAMEs/filenames present in this baseline for error messages.
    pub fn describe_entries(&self) -> String {
        let mut labels = Vec::with_capacity(self.entries.len().min(6));
        for entry in self.entries.iter().take(6) {
            if let Some(soname) = entry.soname.as_deref() {
                labels.push(soname.to_string());
            } else if let Some(base) = normalized_basename(&entry.path) {
                labels.push(base.to_string());
            } else {
                labels.push("(unnamed)".to_string());
            }
        }
        if self.entries.len() > 6 {
            labels.push(format!("... (+{} more)", self.entries.len() - 6));
        }
        labels.join(", ")
    }
}

/// One full binary snapshot entry loaded for `bincompat check --baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckBaselineEntry {
    pub path: String,
    pub analysis: BinaryAnalysis,
}

/// Violation-suppression baseline used by `bincompat check --baseline` so CI can
/// ratchet legacy compatibility and hardening debt while failing on any new violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckBaseline {
    pub source: String,
    pub is_batch: bool,
    pub entries: Vec<CheckBaselineEntry>,
}

impl CheckBaseline {
    /// Loads and validates a full `bincompat scan --format json` or `bincompat check --format json`
    /// baseline file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let (snapshot, kind) = load_scan_snapshot_with_kind(path).map_err(|err| match err {
            BincompatError::InvalidArgument(msg) => BincompatError::InvalidArgument(format!(
                "invalid check baseline '{}': {msg}",
                path.display()
            )),
            other => other,
        })?;
        if kind == SnapshotKind::ExportsOnly {
            return Err(BincompatError::InvalidArgument(format!(
                "check baseline '{}' is an exports-only snapshot; pass a `bincompat scan --format json` or `bincompat check --format json` report (or use `--exports-baseline` for DSO export checks)",
                path.display()
            )));
        }
        Self::from_snapshot(path.display().to_string(), snapshot)
    }

    /// Builds a `CheckBaseline` from an already-parsed full `ScanSnapshot`.
    pub fn from_snapshot(source: impl Into<String>, snapshot: ScanSnapshot) -> Result<Self> {
        let source = source.into();
        match snapshot {
            ScanSnapshot::Single { path, analysis } => Ok(Self {
                source,
                is_batch: false,
                entries: vec![CheckBaselineEntry {
                    path,
                    analysis: *analysis,
                }],
            }),
            ScanSnapshot::Batch { entries, .. } => {
                if entries.is_empty() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "check baseline '{source}' contains no binary entries"
                    )));
                }
                let mapped = entries
                    .into_iter()
                    .map(|entry| CheckBaselineEntry {
                        path: entry.path,
                        analysis: entry.analysis,
                    })
                    .collect();
                Ok(Self {
                    source,
                    is_batch: true,
                    entries: mapped,
                })
            }
        }
    }

    /// Matches a candidate binary against this baseline using normalized path first,
    /// then SONAME, then filename basename, and finally single-entry fallback when
    /// checking a single explicit binary against a single-entry baseline snapshot.
    pub fn match_binary(
        &self,
        candidate_path: Option<&str>,
        analysis: &BinaryAnalysis,
        allow_single_fallback: bool,
    ) -> Option<&CheckBaselineEntry> {
        if let Some(cand_path) = candidate_path.map(normalize_match_path) {
            if let Some(hit) = self
                .entries
                .iter()
                .find(|entry| normalize_match_path(&entry.path) == cand_path)
            {
                return Some(hit);
            }
        }
        if let Some(soname) = analysis.soname.as_deref() {
            if let Some(hit) = self
                .entries
                .iter()
                .find(|entry| entry.analysis.soname.as_deref() == Some(soname))
            {
                return Some(hit);
            }
        }
        if let Some(cand_base) = candidate_path.and_then(normalized_basename) {
            let mut hits = self
                .entries
                .iter()
                .filter(|entry| normalized_basename(&entry.path) == Some(cand_base));
            if let Some(first) = hits.next() {
                if hits.next().is_none() {
                    return Some(first);
                }
            }
        }
        if allow_single_fallback && !self.is_batch && self.entries.len() == 1 {
            return self.entries.first();
        }
        None
    }
}

fn normalize_match_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .trim_end_matches('/')
        .to_string()
}

fn normalized_basename(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next()?;
    if base.is_empty() {
        None
    } else {
        Some(base)
    }
}

/// Portability and hardening policy enforced by `bincompat check`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub max_versions: BTreeMap<String, Version>,
    pub forbid_abi_tags: BTreeSet<String>,
    /// Forbidden `DT_NEEDED` rules (exact SONAME or unversioned `.so` prefix).
    pub forbid_needed: BTreeSet<String>,
    /// Allowed `DT_NEEDED` rules (exact SONAME or unversioned `.so` prefix).
    /// When non-empty, any `DT_NEEDED` entry not matching at least one rule fails.
    pub allow_needed: BTreeSet<String>,
    /// When true, weak undefined symbols (`STB_WEAK`) are suppressed from
    /// version ceiling violations.
    pub ignore_weak_symbols: bool,
    /// Suppressed symbol rules (`SYM` or `SYM@TAG`, supporting `*` and `?` globs).
    pub allow_symbols: BTreeSet<String>,
    pub forbid_rpath: bool,
    pub forbid_textrel: bool,
    pub require_pie: bool,
    pub require_nx: bool,
    pub min_relro: Option<RelroStatus>,
    pub require_canary: bool,
    pub require_fortify: bool,
    pub require_cet: bool,
    pub require_bti: bool,
    pub require_pac: bool,
    pub max_x86_isa: Option<u8>,
    pub require_glibc_abi: bool,
    pub target_libc: Option<TargetLibc>,
    /// Optional exported shared-library ABI baseline (`--exports-baseline`) enforcing `BC201`..`BC203`.
    pub exports_baseline: Option<ExportsBaseline>,
    /// Optional violation-suppression baseline (`--baseline`) ratcheting pre-existing `BC001`..`BC016` findings.
    pub check_baseline: Option<CheckBaseline>,
}

impl Policy {
    /// Returns true when no enforceable constraint is configured.
    ///
    /// Suppression modifiers (`ignore_weak_symbols`, `allow_symbols`) refine
    /// symbol version checks and do not form a standalone policy check.
    pub fn is_empty(&self) -> bool {
        self.max_versions.is_empty()
            && self.forbid_abi_tags.is_empty()
            && self.forbid_needed.is_empty()
            && self.allow_needed.is_empty()
            && !self.forbid_rpath
            && !self.forbid_textrel
            && !self.require_pie
            && !self.require_nx
            && self.min_relro.is_none()
            && !self.require_canary
            && !self.require_fortify
            && !self.require_cet
            && !self.require_bti
            && !self.require_pac
            && self.max_x86_isa.is_none()
            && !self.require_glibc_abi
            && self.target_libc.is_none()
            && self.exports_baseline.is_none()
    }

    /// Returns the effective target C library ABI enforced by this policy.
    pub fn effective_target_libc(&self) -> Option<TargetLibc> {
        self.target_libc.or(if self.require_glibc_abi {
            Some(TargetLibc::Glibc)
        } else {
            None
        })
    }

    pub fn set_max_version(&mut self, family: impl Into<String>, version: Version) {
        self.max_versions.insert(family.into(), version);
    }

    /// Applies a built-in Linux distribution compatibility baseline (`--target`),
    /// supporting glibc distros, `alpine` / `musl`, and `host` / `native`.
    pub fn apply_distro_target(&mut self, target: &str) -> Result<&'static str> {
        if crate::host::is_host_target_spec(target) {
            let host = crate::host::detect_host()?;
            crate::host::apply_host_abi_to_policy(&host, self);
            return Ok(crate::host::HOST_TARGET_ID);
        }
        if is_musl_target_spec(target) {
            self.target_libc = Some(TargetLibc::Musl);
            self.require_glibc_abi = false;
            self.max_versions.remove("GLIBC");
            self.max_versions.remove("GLIBCXX");
            self.forbid_abi_tags.remove("GLIBC_ABI_DT_RELR");
            return Ok("alpine");
        }
        let baseline = lookup_distro(target).ok_or_else(|| {
            BincompatError::InvalidArgument(format!(
                "unknown --target '{target}' (supported: {}, host)",
                supported_target_ids().join(", ")
            ))
        })?;
        let glibc = Version::parse(baseline.glibc).expect("valid static glibc version");
        let glibcxx = Version::parse(baseline.glibcxx).expect("valid static glibcxx version");
        self.tighten_max_version("GLIBC", glibc);
        self.tighten_max_version("GLIBCXX", glibcxx);
        if !baseline.supports_dt_relr {
            self.forbid_abi_tags.insert("GLIBC_ABI_DT_RELR".to_string());
        }
        self.require_glibc_abi = true;
        self.target_libc = Some(TargetLibc::Glibc);
        Ok(baseline.id)
    }

    pub(crate) fn tighten_max_version(&mut self, family: &str, version: Version) {
        match self.max_versions.get(family) {
            Some(existing) if existing <= &version => {}
            _ => {
                self.max_versions.insert(family.to_string(), version);
            }
        }
    }

    /// Enables standard Linux binary hardening checks: PIE, full RELRO, NX stack,
    /// and stack canary.
    pub fn enable_standard_hardening(&mut self) {
        self.require_pie = true;
        self.require_nx = true;
        self.min_relro = Some(RelroStatus::Full);
        self.require_canary = true;
    }

    /// Parses a RELRO level (`partial` or `full`) for `--require-relro`.
    pub fn parse_relro_level(spec: &str) -> Result<RelroStatus> {
        match spec.to_ascii_lowercase().as_str() {
            "partial" => Ok(RelroStatus::Partial),
            "full" => Ok(RelroStatus::Full),
            _ => Err(BincompatError::InvalidArgument(format!(
                "expected 'partial' or 'full' for --require-relro, got '{spec}'"
            ))),
        }
    }

    /// Parses an x86-64 microarchitecture level (`v1`, `v2`, `v3`, or `v4`) for `--max-x86-isa`.
    pub fn parse_x86_isa_level(spec: &str) -> Result<u8> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "v1" | "x86-64-v1" => Ok(1),
            "v2" | "x86-64-v2" => Ok(2),
            "v3" | "x86-64-v3" => Ok(3),
            "v4" | "x86-64-v4" => Ok(4),
            _ => Err(BincompatError::InvalidArgument(format!(
                "expected 'v1', 'v2', 'v3', or 'v4' for --max-x86-isa, got '{spec}'"
            ))),
        }
    }

    /// Parses a `PREFIX=VERSION` specification such as `CXXABI=1.3.11`.
    pub fn parse_max_version_spec(spec: &str) -> Result<(String, Version)> {
        let (family, ver_str) = spec.split_once('=').ok_or_else(|| {
            BincompatError::InvalidArgument(format!(
                "expected PREFIX=VERSION for --max-version, got '{spec}'"
            ))
        })?;
        if family.is_empty() {
            return Err(BincompatError::InvalidArgument(format!(
                "empty version prefix in '{spec}'"
            )));
        }
        let version = Version::parse(ver_str).ok_or_else(|| {
            BincompatError::InvalidArgument(format!(
                "invalid dotted version '{ver_str}' in '{spec}'"
            ))
        })?;
        Ok((family.to_string(), version))
    }

    /// Validates an `--allow-symbol` / `allow_symbols` specification (`SYM` or `SYM@TAG`,
    /// supporting `*` and `?` globs).
    pub fn validate_allow_symbol_spec(spec: &str) -> Result<()> {
        if spec.is_empty() {
            return Err(BincompatError::InvalidArgument(
                "allow-symbol rule cannot be empty".to_string(),
            ));
        }
        if let Some((sym, tag)) = spec.split_once('@') {
            if sym.is_empty() || tag.is_empty() {
                return Err(BincompatError::InvalidArgument(format!(
                    "expected SYM or SYM@TAG for --allow-symbol, got '{spec}'"
                )));
            }
        }
        Ok(())
    }

    /// Evaluates this policy against a parsed ELF64 binary analysis.
    pub fn evaluate(&self, analysis: &BinaryAnalysis) -> PolicyEvaluation {
        self.evaluate_with_path(None, analysis, true).0
    }

    /// Evaluates this policy against a parsed ELF64 binary analysis with its file path
    /// available for `--exports-baseline` matching.
    ///
    /// Returns `(evaluation, matched_exports_baseline)` where `matched_exports_baseline`
    /// indicates whether an entry in `self.exports_baseline` matched this binary.
    pub fn evaluate_with_path(
        &self,
        candidate_path: Option<&str>,
        analysis: &BinaryAnalysis,
        allow_single_fallback: bool,
    ) -> (PolicyEvaluation, bool) {
        let mut violations = Vec::new();
        let mut suppressed_set = BTreeSet::new();
        let mut reported_dt_relr = false;

        match self.effective_target_libc() {
            Some(TargetLibc::Glibc) => {
                if let Some(detail) = detect_dynamic_musl(analysis) {
                    violations.push(Violation::IncompatibleLibc {
                        detected: "musl".to_string(),
                        expected: "glibc".to_string(),
                        detail,
                    });
                }
            }
            Some(TargetLibc::Musl) => {
                if let Some(detail) = detect_glibc_dependency(analysis) {
                    violations.push(Violation::IncompatibleLibc {
                        detected: "glibc".to_string(),
                        expected: "musl".to_string(),
                        detail,
                    });
                }
            }
            None => {}
        }

        for req in &analysis.requirements {
            match &req.parsed {
                VersionTag::Versioned { family, version } => {
                    if let Some(max_allowed) = self.max_versions.get(family) {
                        if version > max_allowed {
                            if req.symbols.is_empty() {
                                violations.push(Violation::VersionExceeded {
                                    library: req.library.clone(),
                                    family: family.clone(),
                                    raw_tag: req.raw_tag.clone(),
                                    required: version.clone(),
                                    max_allowed: max_allowed.clone(),
                                    symbols: Vec::new(),
                                });
                            } else {
                                let mut remaining = Vec::new();
                                for sym in &req.symbols {
                                    let suppressed_weak = self.ignore_weak_symbols && sym.is_weak;
                                    let suppressed_allow = self.allow_symbols.iter().any(|rule| {
                                        symbol_rule_matches(rule, &sym.name, &req.raw_tag)
                                    });
                                    if suppressed_weak || suppressed_allow {
                                        suppressed_set
                                            .insert(format!("{}@{}", sym.name, req.raw_tag));
                                    } else {
                                        remaining.push(sym.clone());
                                    }
                                }
                                if !remaining.is_empty() {
                                    violations.push(Violation::VersionExceeded {
                                        library: req.library.clone(),
                                        family: family.clone(),
                                        raw_tag: req.raw_tag.clone(),
                                        required: version.clone(),
                                        max_allowed: max_allowed.clone(),
                                        symbols: remaining,
                                    });
                                }
                            }
                        }
                    }
                }
                VersionTag::AbiTag { raw } => {
                    if self.forbid_abi_tags.contains(raw) {
                        if raw == "GLIBC_ABI_DT_RELR" {
                            reported_dt_relr = true;
                        }
                        violations.push(Violation::ForbiddenAbiTag {
                            library: req.library.clone(),
                            tag: raw.clone(),
                            symbols: req.symbols.clone(),
                        });
                    }
                }
            }
        }

        if analysis.has_dt_relr
            && !reported_dt_relr
            && (self.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR")
                || self.forbid_abi_tags.contains("DT_RELR"))
        {
            violations.push(Violation::ForbiddenAbiTag {
                library: "SHT_DYNAMIC".to_string(),
                tag: "DT_RELR".to_string(),
                symbols: Vec::new(),
            });
        }

        if !self.forbid_needed.is_empty() || !self.allow_needed.is_empty() {
            let mut seen_needed = BTreeSet::new();
            for lib in &analysis.needed {
                if !seen_needed.insert(lib.as_str()) {
                    continue;
                }
                if self
                    .forbid_needed
                    .iter()
                    .any(|rule| soname_matches(lib, rule))
                {
                    violations.push(Violation::ForbiddenNeeded {
                        library: lib.clone(),
                    });
                    continue;
                }
                if !self.allow_needed.is_empty()
                    && !self
                        .allow_needed
                        .iter()
                        .any(|rule| soname_matches(lib, rule))
                {
                    violations.push(Violation::DisallowedNeeded {
                        library: lib.clone(),
                    });
                }
            }
        }

        if self.forbid_rpath {
            if let Some(rpath) = &analysis.rpath {
                violations.push(Violation::ForbiddenRpath {
                    kind: "DT_RPATH".to_string(),
                    value: rpath.clone(),
                });
            }
            if let Some(runpath) = &analysis.runpath {
                violations.push(Violation::ForbiddenRpath {
                    kind: "DT_RUNPATH".to_string(),
                    value: runpath.clone(),
                });
            }
        }

        if self.require_pie && !analysis.hardening.pie.is_position_independent() {
            violations.push(Violation::MissingPie {
                actual: analysis.hardening.pie,
            });
        }

        if let Some(required) = self.min_relro {
            if analysis.hardening.relro < required {
                violations.push(Violation::InsufficientRelro {
                    actual: analysis.hardening.relro,
                    required,
                });
            }
        }

        if self.require_nx && !analysis.hardening.nx.is_enabled() {
            violations.push(Violation::MissingNx {
                actual: analysis.hardening.nx,
            });
        }

        if self.require_canary && !analysis.hardening.stack_canary {
            violations.push(Violation::MissingStackCanary);
        }

        if self.require_fortify && is_dynamic_glibc(analysis) && !analysis.has_fortify_symbols() {
            violations.push(Violation::MissingFortify);
        }

        if self.forbid_textrel && analysis.has_textrel {
            violations.push(Violation::ForbiddenTextrel);
        }

        if self.require_cet && analysis.machine == "x86-64" && !analysis.gnu_properties.has_cet() {
            violations.push(Violation::MissingCet);
        }

        if self.require_bti && analysis.machine == "aarch64" && !analysis.gnu_properties.aarch64_bti
        {
            violations.push(Violation::MissingBti);
        }

        if self.require_pac && analysis.machine == "aarch64" && !analysis.gnu_properties.aarch64_pac
        {
            violations.push(Violation::MissingPac);
        }

        if let Some(max) = self.max_x86_isa {
            if let Some(found) = analysis.gnu_properties.x86_isa_level() {
                if found > max {
                    violations.push(Violation::X86IsaNoteExceeded { found, max });
                }
            }
        }

        let mut matched_exports_baseline = false;
        if let Some(baseline) = &self.exports_baseline {
            if let Some(base_entry) =
                baseline.match_binary(candidate_path, analysis, allow_single_fallback)
            {
                matched_exports_baseline = true;
                let mut regs = Vec::new();
                let mut ignored_improvements = DiffImprovements::default();
                compare_exported_abi_slices(
                    &base_entry.verdefs,
                    &base_entry.exported_symbols,
                    &analysis.verdefs,
                    &analysis.exported_symbols,
                    &mut regs,
                    &mut ignored_improvements,
                );
                for reg in regs {
                    match reg {
                        DiffRegression::RemovedExportedSymbol { symbol } => {
                            violations.push(Violation::RemovedExportedSymbol { symbol });
                        }
                        DiffRegression::ExportedVersionDefChanged { version, detail } => {
                            violations
                                .push(Violation::ExportedVersionDefChanged { version, detail });
                        }
                        DiffRegression::IncompatibleExportChange { symbol, detail } => {
                            violations.push(Violation::IncompatibleExportChange { symbol, detail });
                        }
                        _ => {}
                    }
                }
            }
        }

        let mut suppressed_baseline_violations = 0usize;
        if let Some(baseline) = &self.check_baseline {
            if let Some(base_entry) =
                baseline.match_binary(candidate_path, analysis, allow_single_fallback)
            {
                let mut base_policy = self.clone();
                base_policy.check_baseline = None;
                base_policy.exports_baseline = None;
                let (base_eval, _) = base_policy.evaluate_with_path(
                    Some(&base_entry.path),
                    &base_entry.analysis,
                    false,
                );
                suppressed_baseline_violations =
                    apply_check_baseline_suppression(&mut violations, &base_eval.violations);
            }
        }

        (
            PolicyEvaluation {
                passed: violations.is_empty(),
                violations,
                suppressed_symbols: suppressed_set.into_iter().collect(),
                suppressed_baseline_violations,
            },
            matched_exports_baseline,
        )
    }
}

/// Suppresses pre-existing `BC001`..`BC016` violations already present on the matched
/// baseline binary, while preserving any new rule violation, higher version floor,
/// newly introduced offending symbol, weaker hardening level, or `BC201`..`BC203`
/// exported ABI break.
fn apply_check_baseline_suppression(
    candidate: &mut Vec<Violation>,
    baseline: &[Violation],
) -> usize {
    if candidate.is_empty() || baseline.is_empty() {
        return 0;
    }
    let mut suppressed = 0usize;
    let mut remaining = Vec::with_capacity(candidate.len());

    for violation in std::mem::take(candidate) {
        match violation {
            Violation::VersionExceeded {
                library,
                family,
                raw_tag,
                required,
                max_allowed,
                symbols,
            } => {
                let matched_base = baseline.iter().find_map(|b| match b {
                    Violation::VersionExceeded {
                        library: b_lib,
                        family: b_fam,
                        raw_tag: b_tag,
                        symbols: b_syms,
                        ..
                    } if b_lib == &library && b_fam == &family && b_tag == &raw_tag => Some(b_syms),
                    _ => None,
                });
                match matched_base {
                    Some(b_syms) if symbols.is_empty() => {
                        let _ = b_syms;
                        suppressed += 1;
                    }
                    Some(b_syms) => {
                        let base_names: BTreeSet<&str> =
                            b_syms.iter().map(|s| s.name.as_str()).collect();
                        let new_syms: Vec<AttributedSymbol> = symbols
                            .into_iter()
                            .filter(|s| !base_names.contains(s.name.as_str()))
                            .collect();
                        if new_syms.is_empty() {
                            suppressed += 1;
                        } else {
                            remaining.push(Violation::VersionExceeded {
                                library,
                                family,
                                raw_tag,
                                required,
                                max_allowed,
                                symbols: new_syms,
                            });
                        }
                    }
                    None => {
                        remaining.push(Violation::VersionExceeded {
                            library,
                            family,
                            raw_tag,
                            required,
                            max_allowed,
                            symbols,
                        });
                    }
                }
            }
            Violation::ForbiddenAbiTag {
                library,
                tag,
                symbols,
            } => {
                let matched = baseline.iter().any(|b| {
                    matches!(
                        b,
                        Violation::ForbiddenAbiTag { library: b_lib, tag: b_tag, .. }
                            if b_lib == &library && b_tag == &tag
                    )
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::ForbiddenAbiTag {
                        library,
                        tag,
                        symbols,
                    });
                }
            }
            Violation::ForbiddenRpath { kind, value } => {
                let matched = baseline.iter().any(|b| {
                    matches!(
                        b,
                        Violation::ForbiddenRpath { kind: b_kind, value: b_val }
                            if b_kind == &kind && b_val == &value
                    )
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::ForbiddenRpath { kind, value });
                }
            }
            Violation::MissingPie { actual } => {
                let matched = baseline.iter().any(|b| {
                    matches!(b, Violation::MissingPie { actual: b_actual } if *b_actual == actual)
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingPie { actual });
                }
            }
            Violation::InsufficientRelro { actual, required } => {
                // Only suppress if candidate RELRO is at least as strong as baseline
                // (so regressing from Partial -> None still fails CI).
                let matched = baseline.iter().any(|b| {
                    matches!(
                        b,
                        Violation::InsufficientRelro { actual: b_actual, .. } if actual >= *b_actual
                    )
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::InsufficientRelro { actual, required });
                }
            }
            Violation::MissingNx { actual } => {
                let matched = baseline.iter().any(|b| {
                    matches!(b, Violation::MissingNx { actual: b_actual } if *b_actual == actual)
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingNx { actual });
                }
            }
            Violation::MissingStackCanary => {
                if baseline
                    .iter()
                    .any(|b| matches!(b, Violation::MissingStackCanary))
                {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingStackCanary);
                }
            }
            Violation::IncompatibleLibc {
                detected,
                expected,
                detail,
            } => {
                let matched = baseline.iter().any(|b| {
                    matches!(
                        b,
                        Violation::IncompatibleLibc { detected: b_det, expected: b_exp, .. }
                            if b_det == &detected && b_exp == &expected
                    )
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::IncompatibleLibc {
                        detected,
                        expected,
                        detail,
                    });
                }
            }
            Violation::ForbiddenNeeded { library } => {
                if baseline.iter().any(
                    |b| matches!(b, Violation::ForbiddenNeeded { library: b_lib } if b_lib == &library),
                ) {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::ForbiddenNeeded { library });
                }
            }
            Violation::DisallowedNeeded { library } => {
                if baseline.iter().any(|b| {
                    matches!(b, Violation::DisallowedNeeded { library: b_lib } if b_lib == &library)
                }) {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::DisallowedNeeded { library });
                }
            }
            Violation::MissingFortify => {
                if baseline
                    .iter()
                    .any(|b| matches!(b, Violation::MissingFortify))
                {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingFortify);
                }
            }
            Violation::ForbiddenTextrel => {
                if baseline
                    .iter()
                    .any(|b| matches!(b, Violation::ForbiddenTextrel))
                {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::ForbiddenTextrel);
                }
            }
            Violation::MissingCet => {
                if baseline.iter().any(|b| matches!(b, Violation::MissingCet)) {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingCet);
                }
            }
            Violation::MissingBti => {
                if baseline.iter().any(|b| matches!(b, Violation::MissingBti)) {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingBti);
                }
            }
            Violation::MissingPac => {
                if baseline.iter().any(|b| matches!(b, Violation::MissingPac)) {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::MissingPac);
                }
            }
            Violation::X86IsaNoteExceeded { found, max } => {
                // Only suppress if candidate ISA note did not climb higher than baseline.
                let matched = baseline.iter().any(|b| {
                    matches!(
                        b,
                        Violation::X86IsaNoteExceeded { found: b_found, .. } if found <= *b_found
                    )
                });
                if matched {
                    suppressed += 1;
                } else {
                    remaining.push(Violation::X86IsaNoteExceeded { found, max });
                }
            }
            // BC201..BC203 export ABI breaks are already deltas against --exports-baseline.
            other @ (Violation::RemovedExportedSymbol { .. }
            | Violation::ExportedVersionDefChanged { .. }
            | Violation::IncompatibleExportChange { .. }) => {
                remaining.push(other);
            }
        }
    }

    *candidate = remaining;
    suppressed
}

/// Matches a symbol suppression rule (`SYM` or `SYM@TAG`, supporting `*` and `?`
/// wildcards) against an attributed symbol name and its version tag.
fn symbol_rule_matches(rule: &str, symbol: &str, raw_tag: &str) -> bool {
    if let Some((sym_pat, tag_pat)) = rule.split_once('@') {
        wildcard_match(sym_pat, symbol) && wildcard_match(tag_pat, raw_tag)
    } else {
        wildcard_match(rule, symbol)
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Matches a `DT_NEEDED` entry against an exact SONAME (for example `libssl.so.3`)
/// or an unversioned `.so` prefix (for example `libssl.so` matches `libssl.so`
/// and `libssl.so.3`, but not `libssl_extra.so`).
fn soname_matches(soname: &str, rule: &str) -> bool {
    soname == rule
        || (rule.ends_with(".so")
            && soname.starts_with(rule)
            && soname.as_bytes().get(rule.len()) == Some(&b'.'))
}

fn is_dynamic_glibc(analysis: &BinaryAnalysis) -> bool {
    if !analysis.is_dynamic || detect_dynamic_musl(analysis).is_some() {
        return false;
    }
    analysis.max_versions.contains_key("GLIBC")
        || analysis.needed.iter().any(|lib| {
            let base = lib.rsplit('/').next().unwrap_or(lib.as_str());
            base == "libc.so.6" || base.starts_with("libc.so.6.")
        })
}

/// Individual portability or hardening policy failure with exact attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    VersionExceeded {
        library: String,
        family: String,
        raw_tag: String,
        required: Version,
        max_allowed: Version,
        symbols: Vec<AttributedSymbol>,
    },
    ForbiddenAbiTag {
        library: String,
        tag: String,
        symbols: Vec<AttributedSymbol>,
    },
    ForbiddenRpath {
        kind: String,
        value: String,
    },
    MissingPie {
        actual: PieStatus,
    },
    InsufficientRelro {
        actual: RelroStatus,
        required: RelroStatus,
    },
    MissingNx {
        actual: NxStatus,
    },
    MissingStackCanary,
    IncompatibleLibc {
        detected: String,
        expected: String,
        detail: String,
    },
    ForbiddenNeeded {
        library: String,
    },
    DisallowedNeeded {
        library: String,
    },
    MissingFortify,
    ForbiddenTextrel,
    MissingCet,
    MissingBti,
    MissingPac,
    X86IsaNoteExceeded {
        found: u8,
        max: u8,
    },
    RemovedExportedSymbol {
        symbol: String,
    },
    ExportedVersionDefChanged {
        version: String,
        detail: String,
    },
    IncompatibleExportChange {
        symbol: String,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub passed: bool,
    pub violations: Vec<Violation>,
    /// Deterministic sorted list of suppressed `symbol@TAG` entries waived by
    /// `ignore_weak_symbols` or `allow_symbols`.
    pub suppressed_symbols: Vec<String>,
    /// Number of pre-existing `BC001`..`BC016` violations suppressed by `--baseline`.
    pub suppressed_baseline_violations: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prefix_version_specs() {
        let (fam, ver) = Policy::parse_max_version_spec("GLIBCXX=3.4.28").unwrap();
        assert_eq!(fam, "GLIBCXX");
        assert_eq!(ver, Version::parse("3.4.28").unwrap());

        assert!(Policy::parse_max_version_spec("GLIBC").is_err());
        assert!(Policy::parse_max_version_spec("=2.34").is_err());
        assert!(Policy::parse_max_version_spec("GLIBC=abc").is_err());
    }

    #[test]
    fn parses_relro_levels() {
        assert_eq!(
            Policy::parse_relro_level("partial").unwrap(),
            RelroStatus::Partial
        );
        assert_eq!(
            Policy::parse_relro_level("FULL").unwrap(),
            RelroStatus::Full
        );
        assert!(Policy::parse_relro_level("none").is_err());
        assert!(Policy::parse_relro_level("strict").is_err());
    }

    #[test]
    fn parses_x86_isa_levels() {
        assert_eq!(Policy::parse_x86_isa_level("v1").unwrap(), 1);
        assert_eq!(Policy::parse_x86_isa_level("V2").unwrap(), 2);
        assert_eq!(Policy::parse_x86_isa_level("x86-64-v3").unwrap(), 3);
        assert_eq!(Policy::parse_x86_isa_level("X86-64-V4").unwrap(), 4);
        assert!(Policy::parse_x86_isa_level("v0").is_err());
        assert!(Policy::parse_x86_isa_level("v5").is_err());
        assert!(Policy::parse_x86_isa_level("avx2").is_err());
    }

    #[test]
    fn soname_matching_handles_exact_and_unversioned_so_prefixes() {
        assert!(soname_matches("libc.so.6", "libc.so.6"));
        assert!(!soname_matches("libc.so.60", "libc.so.6"));

        assert!(soname_matches("libssl.so", "libssl.so"));
        assert!(soname_matches("libssl.so.3", "libssl.so"));
        assert!(soname_matches("libssl.so.1.1", "libssl.so"));
        assert!(!soname_matches("libssl3.so", "libssl.so"));
        assert!(!soname_matches("libmvec.so.1", "libm.so"));
        assert!(!soname_matches("libfoo.so.1", "libfoo"));
    }

    #[test]
    fn symbol_rule_validation_and_matching_support_exact_scoped_and_wildcards() {
        assert!(Policy::validate_allow_symbol_spec("arc4random").is_ok());
        assert!(Policy::validate_allow_symbol_spec("arc4random@GLIBC_2.36").is_ok());
        assert!(Policy::validate_allow_symbol_spec("pthread_*@GLIBC_2.*").is_ok());
        assert!(Policy::validate_allow_symbol_spec("").is_err());
        assert!(Policy::validate_allow_symbol_spec("@GLIBC_2.36").is_err());
        assert!(Policy::validate_allow_symbol_spec("arc4random@").is_err());

        assert!(symbol_rule_matches(
            "arc4random",
            "arc4random",
            "GLIBC_2.36"
        ));
        assert!(symbol_rule_matches(
            "arc4random",
            "arc4random",
            "GLIBC_2.38"
        ));
        assert!(!symbol_rule_matches(
            "arc4random",
            "arc4random_buf",
            "GLIBC_2.36"
        ));

        assert!(symbol_rule_matches(
            "arc4random@GLIBC_2.36",
            "arc4random",
            "GLIBC_2.36"
        ));
        assert!(!symbol_rule_matches(
            "arc4random@GLIBC_2.36",
            "arc4random",
            "GLIBC_2.38"
        ));
        assert!(symbol_rule_matches(
            "pthread_*",
            "pthread_create",
            "GLIBC_2.34"
        ));
        assert!(symbol_rule_matches(
            "__isoc2?_strtol@GLIBC_2.3*",
            "__isoc23_strtol",
            "GLIBC_2.38"
        ));
        assert!(!symbol_rule_matches(
            "__isoc2?_strtol@GLIBC_2.3*",
            "__isoc23_strtol",
            "GLIBC_2.28"
        ));

        let mut mod_only = Policy {
            ignore_weak_symbols: true,
            ..Policy::default()
        };
        mod_only.allow_symbols.insert("arc4random".to_string());
        assert!(mod_only.is_empty());
    }

    #[test]
    fn exports_baseline_matches_soname_first_then_basename() {
        use crate::elf::{Endianness, GnuProperties, HardeningReport};

        let make_analysis = |soname: Option<&str>| BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86-64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: true,
            interpreter: None,
            soname: soname.map(str::to_string),
            needed: Vec::new(),
            rpath: None,
            runpath: None,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: false,
            has_textrel: false,
            hardening: HardeningReport {
                pie: PieStatus::Dso,
                relro: RelroStatus::Full,
                nx: NxStatus::Enabled,
                stack_canary: true,
            },
            gnu_properties: GnuProperties::default(),
            fortified_symbols: Vec::new(),
            dynsym_count: 0,
            requirements: Vec::new(),
            max_versions: BTreeMap::new(),
            abi_tags: Vec::new(),
            verdefs: Vec::new(),
            exported_symbols: Vec::new(),
        };

        let baseline = ExportsBaseline {
            source: "v1.json".to_string(),
            is_batch: true,
            entries: vec![
                ExportsBaselineEntry {
                    path: "v1/libalpha.so.1.0".to_string(),
                    soname: Some("libalpha.so.1".to_string()),
                    verdefs: Vec::new(),
                    exported_symbols: Vec::new(),
                },
                ExportsBaselineEntry {
                    path: "v1/libnosoname.so".to_string(),
                    soname: None,
                    verdefs: Vec::new(),
                    exported_symbols: Vec::new(),
                },
            ],
        };

        let by_soname = make_analysis(Some("libalpha.so.1"));
        let hit_soname = baseline
            .match_binary(Some("v2/renamed_alpha.so"), &by_soname, false)
            .expect("should match by SONAME even when filename changed");
        assert_eq!(hit_soname.soname.as_deref(), Some("libalpha.so.1"));

        let by_basename = make_analysis(None);
        let hit_base = baseline
            .match_binary(Some("v2\\sub\\libnosoname.so"), &by_basename, false)
            .expect("should match by normalized basename when SONAME is absent");
        assert_eq!(hit_base.path, "v1/libnosoname.so");

        let miss = make_analysis(None);
        assert!(baseline
            .match_binary(Some("v2/unrelated.so"), &miss, false)
            .is_none());
    }
}

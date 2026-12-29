use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use crate::distro::{
    is_musl_target_spec, lookup_distro, supported_target_ids, DistroBaseline, TargetLibc,
    DISTRO_BASELINES,
};
use crate::elf::{BinaryAnalysis, Endianness, HardeningReport};
use crate::error::{BincompatError, Result};
use crate::host::{
    apply_host_abi_to_policy, detect_host, is_host_target_spec, HostAbi, HOST_TARGET_ID,
};
use crate::html::{render_matrix_html, HtmlTheme};
use crate::policy::Policy;
use crate::report::{
    endian_label, policy_rule_labels, push_csv_field, push_json_str, violation_summary_with_limit,
    OutputFormat,
};
use crate::version::Version;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const MATRIX_REASON_SYMBOL_LIMIT: usize = 4;

/// A Linux distribution (or detected host) target column evaluated by `bincompat matrix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixTarget {
    pub id: Cow<'static, str>,
    pub display_name: Cow<'static, str>,
    pub libc: TargetLibc,
    pub glibc: Option<Cow<'static, str>>,
    pub glibcxx: Option<Cow<'static, str>>,
    pub supports_dt_relr: bool,
}

impl MatrixTarget {
    fn from_glibc_baseline(b: DistroBaseline) -> Self {
        Self {
            id: Cow::Borrowed(b.id),
            display_name: Cow::Borrowed(b.display_name),
            libc: TargetLibc::Glibc,
            glibc: Some(Cow::Borrowed(b.glibc)),
            glibcxx: Some(Cow::Borrowed(b.glibcxx)),
            supports_dt_relr: b.supports_dt_relr,
        }
    }

    /// Builds a `host` matrix column from a detected Linux [`HostAbi`].
    pub fn from_host_abi(host: &HostAbi) -> Self {
        let display_name = if let Some(pretty) = host.os_release.pretty_name.as_deref() {
            format!("Host ({pretty})")
        } else if let Some(id) = host.os_release.id.as_deref() {
            match host.os_release.version_id.as_deref() {
                Some(ver) => format!("Host ({id} {ver})"),
                None => format!("Host ({id})"),
            }
        } else {
            format!("Host Linux ({}, {})", host.arch, host.libc.as_str())
        };
        Self {
            id: Cow::Borrowed(HOST_TARGET_ID),
            display_name: Cow::Owned(display_name),
            libc: host.libc,
            glibc: host.glibc.as_ref().map(|v| Cow::Owned(v.to_string())),
            glibcxx: host.glibcxx.as_ref().map(|v| Cow::Owned(v.to_string())),
            supports_dt_relr: host.supports_dt_relr,
        }
    }

    /// Returns the built-in Alpine Linux / musl target descriptor.
    pub const fn alpine() -> Self {
        Self {
            id: Cow::Borrowed("alpine"),
            display_name: Cow::Borrowed("Alpine Linux (musl)"),
            libc: TargetLibc::Musl,
            glibc: None,
            glibcxx: None,
            supports_dt_relr: false,
        }
    }

    /// Returns a compact baseline summary label (for example `glibc 2.28 / libstdc++ 3.4.25`
    /// or `musl (static / ld-musl)`).
    pub fn baseline_label(&self) -> String {
        match (self.glibc.as_deref(), self.glibcxx.as_deref(), self.libc) {
            (Some(g), Some(cxx), _) => {
                if self.supports_dt_relr {
                    format!("glibc {g} / libstdc++ {cxx} / DT_RELR")
                } else {
                    format!("glibc {g} / libstdc++ {cxx}")
                }
            }
            (Some(g), None, _) => {
                if self.supports_dt_relr {
                    format!("glibc {g} / DT_RELR")
                } else {
                    format!("glibc {g}")
                }
            }
            (_, _, TargetLibc::Musl) => "musl (static / ld-musl)".to_string(),
            _ => "glibc".to_string(),
        }
    }
}

/// Evaluation outcome for one `(binary, target)` cell in `bincompat matrix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixTargetResult {
    pub target_id: Cow<'static, str>,
    pub display_name: Cow<'static, str>,
    pub libc: TargetLibc,
    pub passed: bool,
    pub blocking_rules: Vec<String>,
    pub reasons: Vec<String>,
}

/// Per-binary compatibility matrix row produced from a single ELF64 parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixBinaryEntry {
    pub path: String,
    pub elf_type: String,
    pub machine: String,
    pub endianness: Endianness,
    pub is_dynamic: bool,
    pub soname: Option<String>,
    pub max_versions: BTreeMap<String, Version>,
    pub has_dt_relr: bool,
    pub hardening: HardeningReport,
    pub supported_targets: Vec<String>,
    pub oldest_glibc_target: Option<String>,
    pub suppressed_symbols: Vec<String>,
    pub results: Vec<MatrixTargetResult>,
}

/// Discovery and dependency-tree metadata attached to a [`MatrixReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatrixMetadata {
    pub skipped_non_elf: usize,
    pub excluded: usize,
    pub tree_mode: bool,
    pub missing_libraries: Vec<String>,
    pub cycle_count: usize,
    pub depth_limited_count: usize,
}

/// Complete single-pass multi-distro compatibility matrix report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixReport {
    pub targets: Vec<MatrixTarget>,
    pub entries: Vec<MatrixBinaryEntry>,
    pub overall_supported_targets: Vec<String>,
    pub overall_oldest_glibc_target: Option<String>,
    pub extra_policy_rules: Vec<String>,
    pub skipped_non_elf: usize,
    pub excluded: usize,
    pub tree_mode: bool,
    pub missing_libraries: Vec<String>,
    pub cycle_count: usize,
    pub depth_limited_count: usize,
}

/// Rendering options for `bincompat matrix`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatrixRenderOptions {
    /// HTML color theme mode (`auto`, `dark`, or `light`).
    pub theme: HtmlTheme,
}

/// Returns all 15 built-in matrix targets (14 glibc baselines ordered oldest-to-newest
/// followed by `alpine` / musl).
pub fn all_matrix_targets() -> Vec<MatrixTarget> {
    let mut targets: Vec<MatrixTarget> = DISTRO_BASELINES
        .iter()
        .copied()
        .map(MatrixTarget::from_glibc_baseline)
        .collect();
    targets.push(MatrixTarget::alpine());
    targets
}

/// Parses one or more comma-separated `--targets` values into deduplicated
/// [`MatrixTarget`] entries, preserving first-seen order and resolving aliases
/// (including `host` / `native`).
pub fn parse_matrix_targets(specs: &[String]) -> Result<Vec<MatrixTarget>> {
    parse_matrix_targets_with_host(specs, None)
}

/// Parses `--targets` values using an optional pre-detected [`HostAbi`] when
/// `host` / `native` is requested.
pub fn parse_matrix_targets_with_host(
    specs: &[String],
    host: Option<&HostAbi>,
) -> Result<Vec<MatrixTarget>> {
    let mut targets = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut cached_host: Option<HostAbi> = host.cloned();

    for spec in specs {
        for raw_item in spec.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                return Err(BincompatError::InvalidArgument(format!(
                    "empty target entry in --targets '{spec}' (supported: {}, host)",
                    supported_target_ids().join(", ")
                )));
            }
            let target = if is_host_target_spec(item) {
                if cached_host.is_none() {
                    cached_host = Some(detect_host()?);
                }
                MatrixTarget::from_host_abi(
                    cached_host
                        .as_ref()
                        .expect("host ABI must be detected for host matrix target"),
                )
            } else if is_musl_target_spec(item) {
                MatrixTarget::alpine()
            } else if let Some(baseline) = lookup_distro(item) {
                MatrixTarget::from_glibc_baseline(baseline)
            } else {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown target '{item}' in --targets (supported: {}, host)",
                    supported_target_ids().join(", ")
                )));
            };
            if seen.insert(target.id.to_string()) {
                targets.push(target);
            }
        }
    }

    if targets.is_empty() {
        return Err(BincompatError::InvalidArgument(format!(
            "--targets requires at least one target (supported: {}, host)",
            supported_target_ids().join(", ")
        )));
    }

    Ok(targets)
}

fn sanitize_base_policy_for_matrix(base_policy: &Policy) -> Policy {
    let mut sanitized = base_policy.clone();
    sanitized.max_versions.remove("GLIBC");
    sanitized.max_versions.remove("GLIBCXX");
    sanitized.forbid_abi_tags.remove("GLIBC_ABI_DT_RELR");
    sanitized.target_libc = None;
    sanitized.require_glibc_abi = false;
    sanitized.exports_baseline = None;
    sanitized.check_baseline = None;
    sanitized
}

fn glibc_baseline_rank(target_id: &str) -> Option<usize> {
    DISTRO_BASELINES.iter().position(|b| b.id == target_id)
}

fn select_oldest_glibc_target(supported: &[String]) -> Option<String> {
    supported
        .iter()
        .filter_map(|id| glibc_baseline_rank(id).map(|rank| (rank, id)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, id)| id.clone())
}

fn apply_matrix_target_to_policy(
    target: &MatrixTarget,
    host_abi: Option<&HostAbi>,
    policy: &mut Policy,
) {
    if target.id.as_ref() == HOST_TARGET_ID {
        if let Some(host) = host_abi {
            apply_host_abi_to_policy(host, policy);
            return;
        }
        match target.libc {
            TargetLibc::Musl => {
                policy.target_libc = Some(TargetLibc::Musl);
                policy.require_glibc_abi = false;
                policy.max_versions.remove("GLIBC");
                policy.max_versions.remove("GLIBCXX");
                policy.forbid_abi_tags.remove("GLIBC_ABI_DT_RELR");
            }
            TargetLibc::Glibc => {
                if let Some(g) = target.glibc.as_deref().and_then(Version::parse) {
                    policy.tighten_max_version("GLIBC", g);
                }
                if let Some(cxx) = target.glibcxx.as_deref().and_then(Version::parse) {
                    policy.tighten_max_version("GLIBCXX", cxx);
                }
                if !target.supports_dt_relr {
                    policy
                        .forbid_abi_tags
                        .insert("GLIBC_ABI_DT_RELR".to_string());
                }
                policy.require_glibc_abi = true;
                policy.target_libc = Some(TargetLibc::Glibc);
            }
        }
        return;
    }

    policy
        .apply_distro_target(&target.id)
        .expect("validated MatrixTarget ID must apply cleanly");
}

/// Evaluates each pre-parsed ELF64 [`BinaryAnalysis`] ONCE against every target in
/// `targets`, combining each distro baseline with any non-target policy modifiers
/// (`--allow-symbol`, `--ignore-weak-symbols`, hardening flags, `--config`).
pub fn evaluate_matrix(
    inputs: &[(String, BinaryAnalysis)],
    base_policy: &Policy,
    targets: &[MatrixTarget],
    metadata: MatrixMetadata,
) -> MatrixReport {
    evaluate_matrix_with_host(inputs, base_policy, targets, None, metadata)
}

/// Evaluates each pre-parsed ELF64 [`BinaryAnalysis`] once against every target in
/// `targets`, applying `host_abi` when a `host` target column is present.
pub fn evaluate_matrix_with_host(
    inputs: &[(String, BinaryAnalysis)],
    base_policy: &Policy,
    targets: &[MatrixTarget],
    host_abi: Option<&HostAbi>,
    metadata: MatrixMetadata,
) -> MatrixReport {
    let sanitized_base = sanitize_base_policy_for_matrix(base_policy);
    let extra_policy_rules = policy_rule_labels(&sanitized_base);

    let target_policies: Vec<(MatrixTarget, Policy)> = targets
        .iter()
        .cloned()
        .map(|target| {
            let mut pol = sanitized_base.clone();
            apply_matrix_target_to_policy(&target, host_abi, &mut pol);
            (target, pol)
        })
        .collect();

    let mut entries = Vec::with_capacity(inputs.len());
    for (path, analysis) in inputs {
        let mut results = Vec::with_capacity(target_policies.len());
        let mut supported_targets = Vec::new();
        let mut suppressed_union = BTreeSet::new();

        for (target, pol) in &target_policies {
            let eval = pol.evaluate(analysis);
            for sym in eval.suppressed_symbols {
                suppressed_union.insert(sym);
            }
            if eval.passed {
                supported_targets.push(target.id.to_string());
                results.push(MatrixTargetResult {
                    target_id: target.id.clone(),
                    display_name: target.display_name.clone(),
                    libc: target.libc,
                    passed: true,
                    blocking_rules: Vec::new(),
                    reasons: Vec::new(),
                });
            } else {
                let mut rule_set = BTreeSet::new();
                let mut blocking_rules = Vec::new();
                let mut reasons = Vec::new();
                for violation in &eval.violations {
                    let (rule_id, summary) =
                        violation_summary_with_limit(violation, MATRIX_REASON_SYMBOL_LIMIT);
                    if rule_set.insert(rule_id) {
                        blocking_rules.push(rule_id.to_string());
                    }
                    reasons.push(summary);
                }
                results.push(MatrixTargetResult {
                    target_id: target.id.clone(),
                    display_name: target.display_name.clone(),
                    libc: target.libc,
                    passed: false,
                    blocking_rules,
                    reasons,
                });
            }
        }

        let oldest_glibc_target = select_oldest_glibc_target(&supported_targets);
        entries.push(MatrixBinaryEntry {
            path: path.clone(),
            elf_type: analysis.elf_type.clone(),
            machine: analysis.machine.clone(),
            endianness: analysis.endianness,
            is_dynamic: analysis.is_dynamic,
            soname: analysis.soname.clone(),
            max_versions: analysis.max_versions.clone(),
            has_dt_relr: analysis.has_dt_relr,
            hardening: analysis.hardening,
            supported_targets,
            oldest_glibc_target,
            suppressed_symbols: suppressed_union.into_iter().collect(),
            results,
        });
    }

    let overall_supported_targets: Vec<String> = if entries.is_empty() {
        Vec::new()
    } else {
        targets
            .iter()
            .enumerate()
            .filter(|(idx, _)| entries.iter().all(|e| e.results[*idx].passed))
            .map(|(_, t)| t.id.to_string())
            .collect()
    };
    let overall_oldest_glibc_target = select_oldest_glibc_target(&overall_supported_targets);

    MatrixReport {
        targets: targets.to_vec(),
        entries,
        overall_supported_targets,
        overall_oldest_glibc_target,
        extra_policy_rules,
        skipped_non_elf: metadata.skipped_non_elf,
        excluded: metadata.excluded,
        tree_mode: metadata.tree_mode,
        missing_libraries: metadata.missing_libraries,
        cycle_count: metadata.cycle_count,
        depth_limited_count: metadata.depth_limited_count,
    }
}

/// Renders a [`MatrixReport`] in `text`, `json`, `markdown`, `html`, or `csv` format.
pub fn render_matrix(
    format: OutputFormat,
    report: &MatrixReport,
    options: MatrixRenderOptions,
) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_matrix_text(report)),
        OutputFormat::Json => Ok(render_matrix_json(report)),
        OutputFormat::Markdown => Ok(render_matrix_markdown(report)),
        OutputFormat::Html => Ok(render_matrix_html(report, options)),
        OutputFormat::Csv => Ok(render_matrix_csv(report)),
        other => Err(BincompatError::InvalidArgument(format!(
            "matrix does not support --format {} (expected text, json, markdown, html, or csv)",
            other.as_str()
        ))),
    }
}

pub(crate) fn format_max_versions_inline(max_versions: &BTreeMap<String, Version>) -> String {
    if max_versions.is_empty() {
        return "none".to_string();
    }
    max_versions
        .iter()
        .map(|(fam, ver)| format!("{fam}_{ver}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_matrix_text(report: &MatrixReport) -> String {
    let mut out = String::with_capacity(2048 + report.entries.len() * 512);
    let _ = write!(
        out,
        "bincompat matrix: {} binary/binaries evaluated across {} target(s)",
        report.entries.len(),
        report.targets.len()
    );
    if report.tree_mode {
        out.push_str(" (dependency tree)");
    }
    if report.skipped_non_elf > 0 || report.excluded > 0 {
        let _ = write!(out, " [skipped {} non-ELF", report.skipped_non_elf);
        if report.excluded > 0 {
            let _ = write!(out, ", excluded {}", report.excluded);
        }
        out.push(']');
    }
    out.push('\n');

    let _ = writeln!(
        out,
        "Oldest glibc target: {}",
        report
            .overall_oldest_glibc_target
            .as_deref()
            .unwrap_or("(none)")
    );
    let supported_label = if report.overall_supported_targets.is_empty() {
        "(none)".to_string()
    } else {
        report.overall_supported_targets.join(", ")
    };
    let _ = writeln!(
        out,
        "Supported targets ({}/{}): {supported_label}",
        report.overall_supported_targets.len(),
        report.targets.len()
    );
    if !report.extra_policy_rules.is_empty() {
        let _ = writeln!(
            out,
            "Active constraints: {}",
            report.extra_policy_rules.join(", ")
        );
    }
    if report.tree_mode && !report.missing_libraries.is_empty() {
        let _ = writeln!(
            out,
            "Missing transitive libraries ({}): {}",
            report.missing_libraries.len(),
            report.missing_libraries.join(", ")
        );
    }

    if report.entries.len() == 1 {
        let entry = &report.entries[0];
        let _ = writeln!(out);
        let _ = writeln!(out, "Binary:  {}", entry.path);
        let _ = writeln!(
            out,
            "ELF:     {} ({}, {})",
            entry.elf_type,
            entry.machine,
            endian_label(entry.endianness)
        );
        if let Some(soname) = &entry.soname {
            let _ = writeln!(out, "SONAME:  {soname}");
        }
        let _ = writeln!(
            out,
            "Floors:  {}{}",
            format_max_versions_inline(&entry.max_versions),
            if entry.has_dt_relr { " + DT_RELR" } else { "" }
        );
        let _ = writeln!(
            out,
            "Hardening: PIE={}, RELRO={}, NX={}, Canary={}",
            entry.hardening.pie.as_str(),
            entry.hardening.relro.as_str(),
            entry.hardening.nx.as_str(),
            if entry.hardening.stack_canary {
                "yes"
            } else {
                "no"
            }
        );
        if !entry.suppressed_symbols.is_empty() {
            let _ = writeln!(out, "Suppressed: {}", entry.suppressed_symbols.join(", "));
        }
        let _ = writeln!(out);
        let id_width = report
            .targets
            .iter()
            .map(|t| t.id.len())
            .max()
            .unwrap_or(10)
            .max(6);
        let base_labels: Vec<String> = report.targets.iter().map(|t| t.baseline_label()).collect();
        let base_width = base_labels
            .iter()
            .map(|s| s.len())
            .max()
            .unwrap_or(12)
            .max(8);
        let _ = writeln!(
            out,
            "  {:<id_width$}  {:<base_width$}  {:<6}  {:<12}  DETAILS",
            "TARGET", "BASELINE", "STATUS", "RULES"
        );
        for (idx, cell) in entry.results.iter().enumerate() {
            let status = if cell.passed { "PASS" } else { "FAIL" };
            let rules = if cell.blocking_rules.is_empty() {
                "-".to_string()
            } else {
                cell.blocking_rules.join(",")
            };
            let details = if cell.reasons.is_empty() {
                "-".to_string()
            } else {
                cell.reasons.join("; ")
            };
            let _ = writeln!(
                out,
                "  {:<id_width$}  {:<base_width$}  {:<6}  {:<12}  {details}",
                cell.target_id, base_labels[idx], status, rules
            );
        }
        return out;
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Overall Compatibility by Target:");
    let id_width = report
        .targets
        .iter()
        .map(|t| t.id.len())
        .max()
        .unwrap_or(10)
        .max(6);
    let base_labels: Vec<String> = report.targets.iter().map(|t| t.baseline_label()).collect();
    let base_width = base_labels
        .iter()
        .map(|s| s.len())
        .max()
        .unwrap_or(12)
        .max(8);
    let _ = writeln!(
        out,
        "  {:<id_width$}  {:<base_width$}  {:<10}  {:<6}  BLOCKING RULES",
        "TARGET", "BASELINE", "COMPATIBLE", "STATUS"
    );
    for (idx, target) in report.targets.iter().enumerate() {
        let pass_count = report
            .entries
            .iter()
            .filter(|e| e.results[idx].passed)
            .count();
        let all_ok = pass_count == report.entries.len() && !report.entries.is_empty();
        let mut rules = BTreeSet::new();
        for entry in &report.entries {
            for r in &entry.results[idx].blocking_rules {
                rules.insert(r.as_str());
            }
        }
        let rule_str = if rules.is_empty() {
            "-".to_string()
        } else {
            rules.into_iter().collect::<Vec<_>>().join(", ")
        };
        let ratio = format!("{pass_count}/{}", report.entries.len());
        let status = if all_ok { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "  {:<id_width$}  {:<base_width$}  {:<10}  {:<6}  {rule_str}",
            target.id, base_labels[idx], ratio, status
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Per-Binary Breakdown:");
    for entry in &report.entries {
        let _ = writeln!(
            out,
            "  {} (oldest glibc: {}, supported: {}/{}, floors: {}{})",
            entry.path,
            entry.oldest_glibc_target.as_deref().unwrap_or("none"),
            entry.supported_targets.len(),
            report.targets.len(),
            format_max_versions_inline(&entry.max_versions),
            if entry.has_dt_relr { " + DT_RELR" } else { "" }
        );
        for cell in &entry.results {
            if !cell.passed {
                let _ = writeln!(
                    out,
                    "    [FAIL] {} [{}]: {}",
                    cell.target_id,
                    cell.blocking_rules.join(", "),
                    cell.reasons.join("; ")
                );
            }
        }
    }

    out
}

fn push_opt_json_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn render_matrix_json(report: &MatrixReport) -> String {
    let mut out = String::with_capacity(4096 + report.entries.len() * 1024);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"matrix\",\n");
    let _ = writeln!(out, "  \"tree_mode\": {},", report.tree_mode);
    out.push_str("  \"extra_policy_rules\": ");
    push_json_str_array(&mut out, &report.extra_policy_rules);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"scanned\": {},", report.entries.len());
    let _ = writeln!(out, "    \"skipped_non_elf\": {},", report.skipped_non_elf);
    let _ = writeln!(out, "    \"excluded\": {},", report.excluded);
    let _ = writeln!(out, "    \"target_count\": {},", report.targets.len());
    out.push_str("    \"supported_targets\": ");
    push_json_str_array(&mut out, &report.overall_supported_targets);
    out.push_str(",\n    \"oldest_glibc_target\": ");
    push_opt_json_str(&mut out, report.overall_oldest_glibc_target.as_deref());
    out.push_str(",\n    \"missing_libraries\": ");
    push_json_str_array(&mut out, &report.missing_libraries);
    let _ = writeln!(out, ",\n    \"cycle_count\": {},", report.cycle_count);
    let _ = writeln!(
        out,
        "    \"depth_limited_count\": {}",
        report.depth_limited_count
    );
    out.push_str("  },\n");

    out.push_str("  \"targets\": [\n");
    for (i, target) in report.targets.iter().enumerate() {
        out.push_str("    {\"id\": ");
        push_json_str(&mut out, &target.id);
        out.push_str(", \"display_name\": ");
        push_json_str(&mut out, &target.display_name);
        out.push_str(", \"libc\": ");
        push_json_str(&mut out, target.libc.as_str());
        out.push_str(", \"glibc\": ");
        push_opt_json_str(&mut out, target.glibc.as_deref());
        out.push_str(", \"glibcxx\": ");
        push_opt_json_str(&mut out, target.glibcxx.as_deref());
        let _ = write!(out, ", \"supports_dt_relr\": {}}}", target.supports_dt_relr);
        if i + 1 < report.targets.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");

    if report.entries.is_empty() {
        out.push_str("  \"results\": []\n}\n");
        return out;
    }

    out.push_str("  \"results\": [\n");
    for (ei, entry) in report.entries.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"path\": ");
        push_json_str(&mut out, &entry.path);
        out.push_str(",\n      \"elf_type\": ");
        push_json_str(&mut out, &entry.elf_type);
        out.push_str(",\n      \"machine\": ");
        push_json_str(&mut out, &entry.machine);
        out.push_str(",\n      \"endianness\": ");
        push_json_str(&mut out, endian_label(entry.endianness));
        let _ = writeln!(out, ",\n      \"is_dynamic\": {},", entry.is_dynamic);
        out.push_str("      \"soname\": ");
        push_opt_json_str(&mut out, entry.soname.as_deref());
        out.push_str(",\n      \"max_versions\": {");
        for (mi, (fam, ver)) in entry.max_versions.iter().enumerate() {
            if mi > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, fam);
            out.push_str(": ");
            push_json_str(&mut out, &ver.to_string());
        }
        let _ = writeln!(out, "}},\n      \"has_dt_relr\": {},", entry.has_dt_relr);
        out.push_str("      \"hardening\": {\"pie\": ");
        push_json_str(&mut out, entry.hardening.pie.as_str());
        out.push_str(", \"relro\": ");
        push_json_str(&mut out, entry.hardening.relro.as_str());
        out.push_str(", \"nx\": ");
        push_json_str(&mut out, entry.hardening.nx.as_str());
        let _ = writeln!(
            out,
            ", \"stack_canary\": {}}},",
            entry.hardening.stack_canary
        );
        out.push_str("      \"supported_targets\": ");
        push_json_str_array(&mut out, &entry.supported_targets);
        out.push_str(",\n      \"oldest_glibc_target\": ");
        push_opt_json_str(&mut out, entry.oldest_glibc_target.as_deref());
        out.push_str(",\n      \"suppressed_symbols\": ");
        push_json_str_array(&mut out, &entry.suppressed_symbols);
        out.push_str(",\n      \"targets\": [\n");
        for (ti, cell) in entry.results.iter().enumerate() {
            out.push_str("        {\"id\": ");
            push_json_str(&mut out, &cell.target_id);
            out.push_str(", \"display_name\": ");
            push_json_str(&mut out, &cell.display_name);
            out.push_str(", \"libc\": ");
            push_json_str(&mut out, cell.libc.as_str());
            let _ = write!(out, ", \"passed\": {}, \"blocking_rules\": ", cell.passed);
            push_json_str_array(&mut out, &cell.blocking_rules);
            out.push_str(", \"reasons\": ");
            push_json_str_array(&mut out, &cell.reasons);
            out.push('}');
            if ti + 1 < entry.results.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ]\n    }");
        if ei + 1 < report.entries.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn render_matrix_markdown(report: &MatrixReport) -> String {
    let mut out = String::with_capacity(2048 + report.entries.len() * 512);
    let _ = writeln!(out, "# bincompat Compatibility Matrix");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Binaries evaluated**: {}{}",
        report.entries.len(),
        if report.tree_mode {
            " (dependency tree)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "- **Oldest glibc target**: `{}`",
        report
            .overall_oldest_glibc_target
            .as_deref()
            .unwrap_or("none")
    );
    let supported_md = if report.overall_supported_targets.is_empty() {
        "none".to_string()
    } else {
        report
            .overall_supported_targets
            .iter()
            .map(|t| format!("`{t}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(
        out,
        "- **Supported targets ({}/{})**: {supported_md}",
        report.overall_supported_targets.len(),
        report.targets.len()
    );
    if !report.extra_policy_rules.is_empty() {
        let _ = writeln!(
            out,
            "- **Active constraints**: {}",
            report
                .extra_policy_rules
                .iter()
                .map(|r| format!("`{}`", escape_md_cell(r)))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if report.tree_mode && !report.missing_libraries.is_empty() {
        let _ = writeln!(
            out,
            "- **Missing transitive libraries**: {}",
            report
                .missing_libraries
                .iter()
                .map(|m| format!("`{}`", escape_md_cell(m)))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(out);

    if report.entries.len() == 1 {
        let entry = &report.entries[0];
        let _ = writeln!(out, "## Binary: `{}`", escape_md_cell(&entry.path));
        let _ = writeln!(out);
        let _ = writeln!(out, "| Target | Baseline | Status | Rules | Details |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for (idx, cell) in entry.results.iter().enumerate() {
            let status = if cell.passed { "PASS" } else { "FAIL" };
            let rules = if cell.blocking_rules.is_empty() {
                "-".to_string()
            } else {
                cell.blocking_rules
                    .iter()
                    .map(|r| format!("`{r}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let details = if cell.reasons.is_empty() {
                "-".to_string()
            } else {
                escape_md_cell(&cell.reasons.join("; "))
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | **{}** | {} | {} |",
                cell.target_id,
                report.targets[idx].baseline_label(),
                status,
                rules,
                details
            );
        }
        return out;
    }

    // Multi-binary matrix grid
    out.push_str("| Binary | Oldest glibc |");
    for target in &report.targets {
        let _ = write!(out, " `{}` |", target.id);
    }
    out.push('\n');
    out.push_str("| --- | --- |");
    for _ in &report.targets {
        out.push_str(" --- |");
    }
    out.push('\n');

    for entry in &report.entries {
        let _ = write!(
            out,
            "| `{}` | `{}` |",
            escape_md_cell(&entry.path),
            entry.oldest_glibc_target.as_deref().unwrap_or("none")
        );
        for cell in &entry.results {
            if cell.passed {
                out.push_str(" PASS |");
            } else {
                let _ = write!(out, " FAIL ({}) |", cell.blocking_rules.join(","));
            }
        }
        out.push('\n');
    }

    let has_failures = report
        .entries
        .iter()
        .any(|e| e.results.iter().any(|r| !r.passed));
    if has_failures {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Blocking Details");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Binary | Target | Rules | Reasons |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for entry in &report.entries {
            for cell in &entry.results {
                if !cell.passed {
                    let _ = writeln!(
                        out,
                        "| `{}` | `{}` | {} | {} |",
                        escape_md_cell(&entry.path),
                        cell.target_id,
                        cell.blocking_rules
                            .iter()
                            .map(|r| format!("`{r}`"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        escape_md_cell(&cell.reasons.join("; "))
                    );
                }
            }
        }
    }

    out
}

fn render_matrix_csv(report: &MatrixReport) -> String {
    let mut out = String::with_capacity(
        256 + report
            .entries
            .len()
            .saturating_mul(64 + report.targets.len().saturating_mul(16)),
    );
    out.push_str("path,arch,oldest_glibc_target");
    for target in &report.targets {
        out.push(',');
        push_csv_field(&mut out, &target.id);
    }
    out.push('\n');

    let mut cell_buf = String::with_capacity(32);
    for entry in &report.entries {
        push_csv_field(&mut out, &entry.path);
        out.push(',');
        push_csv_field(&mut out, &entry.machine);
        out.push(',');
        push_csv_field(&mut out, entry.oldest_glibc_target.as_deref().unwrap_or(""));
        for cell in &entry.results {
            out.push(',');
            if cell.passed {
                out.push_str("PASS");
            } else {
                cell_buf.clear();
                cell_buf.push_str("FAIL:");
                for (i, rule) in cell.blocking_rules.iter().enumerate() {
                    if i > 0 {
                        cell_buf.push(';');
                    }
                    cell_buf.push_str(rule);
                }
                push_csv_field(&mut out, &cell_buf);
            }
        }
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{NxStatus, PieStatus, RelroStatus};

    #[test]
    fn parses_targets_with_aliases_dedup_and_order() {
        let parsed = parse_matrix_targets(&[
            "ubuntu-22.04,rocky-8,musl".to_string(),
            "rhel-8,focal".to_string(),
        ])
        .unwrap();
        let ids: Vec<&str> = parsed.iter().map(|t| t.id.as_ref()).collect();
        assert_eq!(
            ids,
            vec!["ubuntu-22.04", "rhel-8", "alpine", "ubuntu-20.04"]
        );
    }

    #[test]
    fn rejects_unknown_or_empty_targets() {
        assert!(parse_matrix_targets(&["bogus-os".to_string()]).is_err());
        assert!(parse_matrix_targets(&["rhel-8,,alpine".to_string()]).is_err());
        assert!(parse_matrix_targets(&[]).is_err());
    }

    #[test]
    fn selects_oldest_glibc_target_regardless_of_input_order() {
        let supported = vec![
            "ubuntu-24.04".to_string(),
            "alpine".to_string(),
            "rhel-8".to_string(),
            "ubuntu-20.04".to_string(),
        ];
        assert_eq!(
            select_oldest_glibc_target(&supported).as_deref(),
            Some("rhel-8")
        );
        assert_eq!(select_oldest_glibc_target(&["alpine".to_string()]), None);
    }

    #[test]
    fn csv_escapes_rfc4180_special_characters_and_formats_pass_fail_cells() {
        let targets = parse_matrix_targets(&["centos-7,rhel-8,alpine".to_string()]).unwrap();
        let entry = MatrixBinaryEntry {
            path: "dir, \"quoted\"\nline\r/app".to_string(),
            elf_type: "ET_DYN".to_string(),
            machine: "x86-64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: true,
            soname: None,
            max_versions: BTreeMap::new(),
            has_dt_relr: false,
            hardening: HardeningReport {
                pie: PieStatus::Pie,
                relro: RelroStatus::Full,
                nx: NxStatus::Enabled,
                stack_canary: true,
            },
            supported_targets: vec!["rhel-8".to_string()],
            oldest_glibc_target: Some("rhel-8".to_string()),
            suppressed_symbols: Vec::new(),
            results: vec![
                MatrixTargetResult {
                    target_id: Cow::Borrowed("centos-7"),
                    display_name: Cow::Borrowed("CentOS / RHEL 7 (manylinux2014)"),
                    libc: TargetLibc::Glibc,
                    passed: false,
                    blocking_rules: vec!["BC001".to_string(), "BC002".to_string()],
                    reasons: vec!["GLIBC_2.28".to_string()],
                },
                MatrixTargetResult {
                    target_id: Cow::Borrowed("rhel-8"),
                    display_name: Cow::Borrowed("RHEL / Rocky 8"),
                    libc: TargetLibc::Glibc,
                    passed: true,
                    blocking_rules: Vec::new(),
                    reasons: Vec::new(),
                },
                MatrixTargetResult {
                    target_id: Cow::Borrowed("alpine"),
                    display_name: Cow::Borrowed("Alpine Linux (musl)"),
                    libc: TargetLibc::Musl,
                    passed: false,
                    blocking_rules: vec!["BC008".to_string()],
                    reasons: vec!["dynamic glibc".to_string()],
                },
            ],
        };
        let report = MatrixReport {
            targets,
            entries: vec![entry],
            overall_supported_targets: vec!["rhel-8".to_string()],
            overall_oldest_glibc_target: Some("rhel-8".to_string()),
            extra_policy_rules: Vec::new(),
            skipped_non_elf: 0,
            excluded: 0,
            tree_mode: false,
            missing_libraries: Vec::new(),
            cycle_count: 0,
            depth_limited_count: 0,
        };
        let csv =
            render_matrix(OutputFormat::Csv, &report, MatrixRenderOptions::default()).unwrap();
        assert_eq!(
            csv,
            "path,arch,oldest_glibc_target,centos-7,rhel-8,alpine\n\"dir, \"\"quoted\"\"\nline\r/app\",x86-64,rhel-8,FAIL:BC001;BC002,PASS,FAIL:BC008\n"
        );
    }
}

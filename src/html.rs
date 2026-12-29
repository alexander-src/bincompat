use std::fmt::Write;

use crate::diff::{BatchDiffReport, BinaryDiff, DiffImprovements, DiffRegression};
use crate::distro::{evaluate_distro_matrix, DistroCompatibility, DISTRO_BASELINES};
use crate::elf::{BinaryAnalysis, ExportedSymbol, NxStatus, PieStatus, RelroStatus};
use crate::error::{BincompatError, Result};
use crate::explain::lookup_rule;
use crate::exports::{export_symbol_matches_glob, BatchExportEntry, ExportReportOptions};
use crate::matrix::{format_max_versions_inline, MatrixRenderOptions, MatrixReport};
use crate::policy::{Policy, PolicyEvaluation, Violation};
use crate::report::{
    canary_label, diff_improvement_count, endian_label, format_symbol_preview,
    gnu_properties_label, policy_rule_labels, regression_summary, violation_summary_with_limit,
    BatchCheckEntry, BatchScanEntry,
};
use crate::tree::{
    format_versions_inline, DependencyNode, DependencyStatus, DependencyTree, ResolutionSource,
};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");

/// Color theme mode for self-contained HTML reports (`--theme auto|dark|light`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HtmlTheme {
    #[default]
    Auto,
    Dark,
    Light,
}

impl HtmlTheme {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            _ => Err(BincompatError::InvalidArgument(format!(
                "unknown HTML theme '{raw}' (expected auto, dark, or light)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

const HTML_LIGHT_VARS: &str = r#"
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #dbe2ea;
  --text: #0f172a;
  --muted: #475569;
  --ok-bg: #dcfce7;
  --ok-fg: #166534;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --info-bg: #e0f2fe;
  --info-fg: #075985;
  --code-bg: #f1f5f9;
"#;

const HTML_DARK_VARS: &str = r#"
  --bg: #0b1120;
  --surface: #111827;
  --surface-alt: #1e293b;
  --border: #334155;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --ok-bg: #14532d;
  --ok-fg: #bbf7d0;
  --fail-bg: #7f1d1d;
  --fail-fg: #fecaca;
  --warn-bg: #78350f;
  --warn-fg: #fde68a;
  --info-bg: #0c4a6e;
  --info-fg: #bae6fd;
  --code-bg: #1e293b;
"#;

const HTML_BASE_CSS: &str = r#"
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px 48px;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}
main { max-width: 1180px; margin: 0 auto; }
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 14px;
  margin-bottom: 20px;
}
h1 { margin: 0; font-size: 1.5rem; }
h2 { margin: 28px 0 10px; font-size: 1.15rem; }
.meta { color: var(--muted); font-size: 0.9rem; }
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}
.card-label {
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.card-value {
  font-size: 1.25rem;
  font-weight: 600;
  margin-top: 4px;
  word-break: break-word;
}
.badges { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.badge-fail { background: var(--fail-bg); color: var(--fail-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-info { background: var(--info-bg); color: var(--info-fg); }
.table-wrap {
  overflow-x: auto;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
}
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td {
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  font-weight: 600;
  font-size: 0.82rem;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  color: var(--muted);
}
tr:last-child td { border-bottom: none; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.86em;
  background: var(--code-bg);
  padding: 1px 5px;
  border-radius: 4px;
  word-break: break-word;
}
.hint { color: var(--muted); font-size: 0.84rem; }
ul.plain { margin: 8px 0; padding-left: 20px; }
ul.tree {
  list-style: none;
  margin: 4px 0;
  padding-left: 20px;
  border-left: 1px solid var(--border);
}
ul.tree-root {
  list-style: none;
  margin: 0;
  padding: 12px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
}
ul.tree li, ul.tree-root li { margin: 6px 0; }
.tree-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.matrix-grid th, .matrix-grid td { text-align: center; white-space: nowrap; }
.matrix-grid th:first-child, .matrix-grid td:first-child { text-align: left; white-space: normal; min-width: 180px; }
.matrix-rules { display: block; font-size: 0.72rem; color: var(--muted); margin-top: 2px; }
footer {
  margin-top: 32px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.82rem;
}
"#;

pub(crate) fn push_html_escaped(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    let mut chunk_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let rep = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        if chunk_start < i {
            out.push_str(&input[chunk_start..i]);
        }
        out.push_str(rep);
        chunk_start = i + 1;
    }
    if chunk_start < bytes.len() {
        out.push_str(&input[chunk_start..]);
    }
}

fn push_html_doc_start(out: &mut String, title: &str, subtitle: &str, status: Option<bool>) {
    push_html_doc_start_themed(out, title, subtitle, status, HtmlTheme::Auto);
}

fn push_html_doc_start_themed(
    out: &mut String,
    title: &str,
    subtitle: &str,
    status: Option<bool>,
    theme: HtmlTheme,
) {
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>");
    push_html_escaped(out, title);
    out.push_str("</title>\n<style>\n");
    match theme {
        HtmlTheme::Auto => {
            out.push_str(":root {");
            out.push_str(HTML_LIGHT_VARS);
            out.push_str("}\n@media (prefers-color-scheme: dark) {\n:root {");
            out.push_str(HTML_DARK_VARS);
            out.push_str("}\n}");
        }
        HtmlTheme::Dark => {
            out.push_str(":root {\n  color-scheme: dark;");
            out.push_str(HTML_DARK_VARS);
            out.push('}');
        }
        HtmlTheme::Light => {
            out.push_str(":root {\n  color-scheme: light;");
            out.push_str(HTML_LIGHT_VARS);
            out.push('}');
        }
    }
    out.push_str(HTML_BASE_CSS);
    out.push_str("</style>\n</head>\n<body>\n<main>\n<header>\n<div><h1>");
    push_html_escaped(out, title);
    out.push_str("</h1><div class=\"meta\">");
    push_html_escaped(out, subtitle);
    out.push_str("</div></div>\n");
    if let Some(passed) = status {
        if passed {
            out.push_str("<span class=\"badge badge-ok\">PASS</span>\n");
        } else {
            out.push_str("<span class=\"badge badge-fail\">FAIL</span>\n");
        }
    }
    out.push_str("</header>\n");
}

fn push_html_doc_end(out: &mut String) {
    let _ = writeln!(
        out,
        "<footer>Generated by <code>bincompat {VERSION_STR}</code> (static ELF64 portability and hardening analyzer)</footer>"
    );
    out.push_str("</main>\n</body>\n</html>\n");
}

fn push_card(out: &mut String, label: &str, value: &str) {
    out.push_str("<div class=\"card\"><div class=\"card-label\">");
    push_html_escaped(out, label);
    out.push_str("</div><div class=\"card-value\">");
    push_html_escaped(out, value);
    out.push_str("</div></div>\n");
}

fn push_badge(out: &mut String, cls: &str, text: &str) {
    out.push_str("<span class=\"badge ");
    out.push_str(cls);
    out.push_str("\">");
    push_html_escaped(out, text);
    out.push_str("</span>");
}

fn push_hardening_badges(out: &mut String, analysis: &BinaryAnalysis) {
    out.push_str("<div class=\"badges\">");
    let pie_cls = match analysis.hardening.pie {
        PieStatus::Pie | PieStatus::Dso => "badge-ok",
        PieStatus::NoPie => "badge-fail",
        PieStatus::NotApplicable => "badge-info",
    };
    push_badge(
        out,
        pie_cls,
        &format!("PIE={}", analysis.hardening.pie.as_str()),
    );

    let relro_cls = match analysis.hardening.relro {
        RelroStatus::Full => "badge-ok",
        RelroStatus::Partial => "badge-warn",
        RelroStatus::None => "badge-fail",
    };
    push_badge(
        out,
        relro_cls,
        &format!("RELRO={}", analysis.hardening.relro.as_str()),
    );

    let nx_cls = match analysis.hardening.nx {
        NxStatus::Enabled => "badge-ok",
        NxStatus::Disabled => "badge-fail",
        NxStatus::Missing => "badge-warn",
    };
    push_badge(
        out,
        nx_cls,
        &format!("NX={}", analysis.hardening.nx.as_str()),
    );

    let canary_cls = if analysis.hardening.stack_canary {
        "badge-ok"
    } else {
        "badge-warn"
    };
    push_badge(
        out,
        canary_cls,
        &format!("canary={}", canary_label(analysis.hardening.stack_canary)),
    );

    if analysis.has_fortify_symbols() {
        push_badge(
            out,
            "badge-ok",
            &format!("fortify={}", analysis.fortified_symbols.len()),
        );
    }
    if analysis.has_textrel {
        push_badge(out, "badge-fail", "textrel=present");
    }
    if let Some(gnu_lbl) = gnu_properties_label(&analysis.gnu_properties) {
        push_badge(out, "badge-info", &gnu_lbl);
    }
    out.push_str("</div>");
}

fn max_versions_label(analysis: &BinaryAnalysis) -> String {
    if analysis.max_versions.is_empty() {
        "(none)".to_string()
    } else {
        let mut s = String::new();
        for (i, (k, v)) in analysis.max_versions.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            let _ = write!(s, "{k}_{v}");
        }
        s
    }
}

fn push_metadata_section(out: &mut String, analysis: &BinaryAnalysis) {
    out.push_str("<h2>Binary Metadata</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Property</th><th>Value</th></tr></thead>\n<tbody>\n");
    let linking = if analysis.is_dynamic {
        "dynamic"
    } else {
        "static"
    };
    let elf_desc = format!(
        "{} ({}, {})",
        analysis.elf_type,
        analysis.machine,
        endian_label(analysis.endianness)
    );
    for (k, v) in [
        ("ELF", elf_desc),
        ("Linking", linking.to_string()),
        (
            "Interpreter",
            analysis
                .interpreter
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
        ),
        (
            "SONAME",
            analysis
                .soname
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
        ),
        (
            "RPATH",
            analysis
                .rpath
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
        ),
        (
            "RUNPATH",
            analysis
                .runpath
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
        ),
        (
            "DT_NEEDED",
            if analysis.needed.is_empty() {
                "(none)".to_string()
            } else {
                analysis.needed.join(", ")
            },
        ),
        (
            "DT_RELR",
            if analysis.has_dt_relr {
                "present".to_string()
            } else {
                "absent".to_string()
            },
        ),
        (
            "DT_TEXTREL",
            if analysis.has_textrel {
                "present".to_string()
            } else {
                "absent".to_string()
            },
        ),
        ("Max Versions", max_versions_label(analysis)),
    ] {
        out.push_str("<tr><td>");
        push_html_escaped(out, k);
        out.push_str("</td><td><code>");
        push_html_escaped(out, &v);
        out.push_str("</code></td></tr>\n");
    }
    out.push_str("<tr><td>Hardening</td><td>");
    push_hardening_badges(out, analysis);
    out.push_str("</td></tr>\n");
    out.push_str("</tbody></table></div>\n");
}

fn push_requirements_section(out: &mut String, analysis: &BinaryAnalysis, symbol_limit: usize) {
    if analysis.requirements.is_empty() {
        return;
    }
    out.push_str("<h2>Symbol Version Requirements</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Library</th><th>Version Tag</th><th>Symbols</th><th>Sample</th></tr></thead>\n<tbody>\n");
    for req in &analysis.requirements {
        let preview = format_symbol_preview(&req.symbols, symbol_limit);
        out.push_str("<tr><td><code>");
        push_html_escaped(out, &req.library);
        out.push_str("</code></td><td><code>");
        push_html_escaped(out, &req.raw_tag);
        let _ = write!(out, "</code></td><td>{}</td><td><code>", req.symbols.len());
        push_html_escaped(out, &preview);
        out.push_str("</code></td></tr>\n");
    }
    out.push_str("</tbody></table></div>\n");
}

fn push_distro_matrix_section(out: &mut String, matrix: &[DistroCompatibility]) {
    out.push_str("<h2>Distribution Compatibility</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Target</th><th>Distribution</th><th>GLIBC</th><th>GLIBCXX</th><th>Status</th><th>Details</th></tr></thead>\n<tbody>\n");
    for entry in matrix {
        out.push_str("<tr><td><code>");
        push_html_escaped(out, entry.baseline.id);
        out.push_str("</code></td><td>");
        push_html_escaped(out, entry.baseline.display_name);
        out.push_str("</td><td><code>");
        push_html_escaped(out, entry.baseline.glibc);
        out.push_str("</code></td><td><code>");
        push_html_escaped(out, entry.baseline.glibcxx);
        out.push_str("</code></td><td>");
        if entry.compatible {
            push_badge(out, "badge-ok", "compatible");
        } else {
            push_badge(out, "badge-fail", "incompatible");
        }
        out.push_str("</td><td>");
        if entry.reasons.is_empty() {
            out.push_str("<span class=\"hint\">OK</span>");
        } else {
            push_html_escaped(out, &entry.reasons.join("; "));
        }
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody></table></div>\n");
}

fn rule_remediation(rule_id: &str) -> &'static str {
    lookup_rule(rule_id).map(|r| r.remediation).unwrap_or("")
}

pub(crate) fn render_scan_html(
    path_label: &str,
    analysis: &BinaryAnalysis,
    symbol_limit: usize,
) -> String {
    let matrix = evaluate_distro_matrix(analysis);
    let compat_count = matrix.iter().filter(|d| d.compatible).count();
    let mut out = String::with_capacity(8 * 1024);
    push_html_doc_start(&mut out, "bincompat scan report", path_label, None);
    out.push_str("<section class=\"cards\">\n");
    push_card(
        &mut out,
        "ELF Format",
        &format!("{} ({})", analysis.elf_type, analysis.machine),
    );
    push_card(&mut out, "Max Versions", &max_versions_label(analysis));
    push_card(&mut out, "DT_NEEDED", &analysis.needed.len().to_string());
    push_card(
        &mut out,
        "Distro Compatibility",
        &format!("{compat_count}/{} targets", matrix.len()),
    );
    out.push_str("</section>\n");
    push_metadata_section(&mut out, analysis);
    push_requirements_section(&mut out, analysis, symbol_limit);
    push_distro_matrix_section(&mut out, &matrix);
    push_html_doc_end(&mut out);
    out
}

pub(crate) fn render_batch_scan_html(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
    all_symbols: bool,
) -> String {
    let mut out = String::with_capacity(entries.len().saturating_mul(512) + 4096);
    push_html_doc_start(
        &mut out,
        "bincompat batch scan report",
        &format!("{} ELF64 binary/binaries scanned", entries.len()),
        None,
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(&mut out, "Scanned ELF64", &entries.len().to_string());
    push_card(&mut out, "Skipped Non-ELF", &skipped_non_elf.to_string());
    push_card(&mut out, "Excluded Paths", &excluded.to_string());
    out.push_str("</section>\n");

    out.push_str("<h2>Binaries</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Path</th><th>ELF</th><th>Linking</th><th>Max Versions</th><th>Hardening</th></tr></thead>\n<tbody>\n");
    for entry in entries {
        out.push_str("<tr><td><code>");
        push_html_escaped(&mut out, &entry.path);
        out.push_str("</code></td><td>");
        push_html_escaped(
            &mut out,
            &format!("{} ({})", entry.analysis.elf_type, entry.analysis.machine),
        );
        out.push_str("</td><td>");
        out.push_str(if entry.analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        });
        out.push_str("</td><td><code>");
        push_html_escaped(&mut out, &max_versions_label(&entry.analysis));
        out.push_str("</code></td><td>");
        push_hardening_badges(&mut out, &entry.analysis);
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody></table></div>\n");

    if all_symbols {
        let any_syms = entries.iter().any(|e| {
            !e.analysis.requirements.is_empty() || !e.analysis.fortified_symbols.is_empty()
        });
        if any_syms {
            out.push_str("<h2>Attributed Symbols</h2>\n<div class=\"table-wrap\"><table>\n");
            out.push_str("<thead><tr><th>Binary</th><th>Library / Kind</th><th>Tag</th><th>Symbols</th></tr></thead>\n<tbody>\n");
            for entry in entries {
                if !entry.analysis.fortified_symbols.is_empty() {
                    out.push_str("<tr><td><code>");
                    push_html_escaped(&mut out, &entry.path);
                    out.push_str(
                        "</code></td><td>fortify</td><td><code>__*_chk</code></td><td><code>",
                    );
                    push_html_escaped(&mut out, &entry.analysis.fortified_symbols.join(", "));
                    out.push_str("</code></td></tr>\n");
                }
                for req in &entry.analysis.requirements {
                    let syms = format_symbol_preview(&req.symbols, usize::MAX);
                    out.push_str("<tr><td><code>");
                    push_html_escaped(&mut out, &entry.path);
                    out.push_str("</code></td><td><code>");
                    push_html_escaped(&mut out, &req.library);
                    out.push_str("</code></td><td><code>");
                    push_html_escaped(&mut out, &req.raw_tag);
                    out.push_str("</code></td><td><code>");
                    push_html_escaped(&mut out, &syms);
                    out.push_str("</code></td></tr>\n");
                }
            }
            out.push_str("</tbody></table></div>\n");
        }
    }

    push_html_doc_end(&mut out);
    out
}

fn push_violation_row(
    out: &mut String,
    binary_col: Option<&str>,
    violation: &Violation,
    symbol_limit: usize,
) {
    let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
    let hint = rule_remediation(rule_id);
    out.push_str("<tr>");
    if let Some(path) = binary_col {
        out.push_str("<td><code>");
        push_html_escaped(out, path);
        out.push_str("</code></td>");
    }
    out.push_str("<td>");
    push_badge(out, "badge-fail", rule_id);
    out.push_str("</td><td>");
    push_html_escaped(out, &msg);
    out.push_str("</td><td class=\"hint\">");
    push_html_escaped(out, hint);
    out.push_str("</td></tr>\n");
}

pub(crate) fn render_check_html(
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let rules = policy_rule_labels(policy);
    let matrix = evaluate_distro_matrix(analysis);
    let mut out = String::with_capacity(8 * 1024);
    push_html_doc_start(
        &mut out,
        "bincompat policy check report",
        path_label,
        Some(eval.passed),
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(
        &mut out,
        "Status",
        if eval.passed { "PASS" } else { "FAIL" },
    );
    push_card(&mut out, "Violations", &eval.violations.len().to_string());
    push_card(
        &mut out,
        "Suppressed Symbols",
        &eval.suppressed_symbols.len().to_string(),
    );
    push_card(&mut out, "Active Rules", &rules.len().to_string());
    out.push_str("</section>\n");

    if !rules.is_empty() {
        out.push_str("<p class=\"meta\">Rules: <code>");
        push_html_escaped(&mut out, &rules.join(", "));
        out.push_str("</code></p>\n");
    }

    out.push_str("<h2>Policy Findings</h2>\n");
    if eval.violations.is_empty() {
        out.push_str("<p><span class=\"badge badge-ok\">0 violations</span> All configured portability and hardening checks passed.</p>\n");
    } else {
        out.push_str("<div class=\"table-wrap\"><table>\n");
        out.push_str(
            "<thead><tr><th>Rule</th><th>Finding</th><th>Remediation</th></tr></thead>\n<tbody>\n",
        );
        for v in &eval.violations {
            push_violation_row(&mut out, None, v, symbol_limit);
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !eval.suppressed_symbols.is_empty() {
        out.push_str("<h2>Suppressed Symbols</h2>\n<ul class=\"plain\">\n");
        for sym in &eval.suppressed_symbols {
            out.push_str("<li><code>");
            push_html_escaped(&mut out, sym);
            out.push_str("</code></li>\n");
        }
        out.push_str("</ul>\n");
    }

    push_metadata_section(&mut out, analysis);
    push_distro_matrix_section(&mut out, &matrix);
    push_html_doc_end(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_batch_check_html_with_tree(
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_mode: bool,
    missing_deps: &[String],
    fail_on_missing: bool,
) -> String {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let failed = scanned - passed;
    let overall_passed = failed == 0 && !(fail_on_missing && !missing_deps.is_empty());
    let total_violations: usize = entries.iter().map(|e| e.evaluation.violations.len()).sum();
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let rules = policy_rule_labels(policy);

    let title = if tree_mode {
        "bincompat dependency-tree policy check report"
    } else {
        "bincompat batch policy check report"
    };
    let mut out = String::with_capacity(entries.len().saturating_mul(400) + 4096);
    push_html_doc_start(
        &mut out,
        title,
        &format!("{scanned} binary/binaries evaluated"),
        Some(overall_passed),
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(&mut out, "Scanned", &scanned.to_string());
    push_card(&mut out, "Passed", &passed.to_string());
    push_card(&mut out, "Failed", &failed.to_string());
    push_card(&mut out, "Violations", &total_violations.to_string());
    if tree_mode {
        push_card(&mut out, "Missing Deps", &missing_deps.len().to_string());
    }
    push_card(&mut out, "Skipped Non-ELF", &skipped_non_elf.to_string());
    push_card(&mut out, "Excluded", &excluded.to_string());
    out.push_str("</section>\n");

    if !rules.is_empty() {
        out.push_str("<p class=\"meta\">Rules: <code>");
        push_html_escaped(&mut out, &rules.join(", "));
        out.push_str("</code></p>\n");
    }

    out.push_str("<h2>Binary Summary</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Status</th><th>Violations</th><th>Path</th><th>Max Versions</th></tr></thead>\n<tbody>\n");
    for entry in entries {
        out.push_str("<tr><td>");
        if entry.evaluation.passed {
            push_badge(&mut out, "badge-ok", "PASS");
        } else {
            push_badge(&mut out, "badge-fail", "FAIL");
        }
        let _ = write!(
            out,
            "</td><td>{}</td><td><code>",
            entry.evaluation.violations.len()
        );
        push_html_escaped(&mut out, &entry.path);
        out.push_str("</code></td><td><code>");
        push_html_escaped(&mut out, &max_versions_label(&entry.analysis));
        out.push_str("</code></td></tr>\n");
    }
    out.push_str("</tbody></table></div>\n");

    if failed > 0 {
        out.push_str("<h2>Policy Findings</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Binary</th><th>Rule</th><th>Finding</th><th>Remediation</th></tr></thead>\n<tbody>\n");
        for entry in entries {
            for v in &entry.evaluation.violations {
                push_violation_row(&mut out, Some(&entry.path), v, symbol_limit);
            }
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !missing_deps.is_empty() {
        let severity_badge = if fail_on_missing {
            ("badge-fail", "ERROR")
        } else {
            ("badge-warn", "WARN")
        };
        out.push_str("<h2>Missing Dependencies</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str(
            "<thead><tr><th>Severity</th><th>Unresolved DT_NEEDED</th></tr></thead>\n<tbody>\n",
        );
        for lib in missing_deps {
            out.push_str("<tr><td>");
            push_badge(&mut out, severity_badge.0, severity_badge.1);
            out.push_str("</td><td><code>");
            push_html_escaped(&mut out, lib);
            out.push_str("</code></td></tr>\n");
        }
        out.push_str("</tbody></table></div>\n");
    }

    if total_suppressed > 0 {
        out.push_str("<h2>Suppressed Symbols</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Binary</th><th>Symbols</th></tr></thead>\n<tbody>\n");
        for entry in entries {
            if entry.evaluation.suppressed_symbols.is_empty() {
                continue;
            }
            out.push_str("<tr><td><code>");
            push_html_escaped(&mut out, &entry.path);
            out.push_str("</code></td><td><code>");
            push_html_escaped(&mut out, &entry.evaluation.suppressed_symbols.join(", "));
            out.push_str("</code></td></tr>\n");
        }
        out.push_str("</tbody></table></div>\n");
    }

    push_html_doc_end(&mut out);
    out
}

fn push_regression_row(out: &mut String, path_col: Option<&str>, reg: &DiffRegression) {
    let (rule_id, msg) = regression_summary(reg);
    let hint = rule_remediation(rule_id);
    out.push_str("<tr>");
    if let Some(path) = path_col {
        out.push_str("<td><code>");
        push_html_escaped(out, path);
        out.push_str("</code></td>");
    }
    out.push_str("<td>");
    push_badge(out, "badge-fail", rule_id);
    out.push_str("</td><td>");
    push_html_escaped(out, &msg);
    out.push_str("</td><td class=\"hint\">");
    push_html_escaped(out, hint);
    out.push_str("</td></tr>\n");
}

fn push_improvements_rows(out: &mut String, path_col: Option<&str>, imp: &DiffImprovements) {
    let mut emit = |kind: &str, detail: String| {
        out.push_str("<tr>");
        if let Some(path) = path_col {
            out.push_str("<td><code>");
            push_html_escaped(out, path);
            out.push_str("</code></td>");
        }
        out.push_str("<td>");
        push_badge(out, "badge-ok", kind);
        out.push_str("</td><td>");
        push_html_escaped(out, &detail);
        out.push_str("</td></tr>\n");
    };
    for lib in &imp.removed_needed {
        emit(
            "removed_needed",
            format!("removed DT_NEEDED library: {lib}"),
        );
    }
    for (fam, old_v, new_v) in &imp.lowered_versions {
        let next = new_v
            .as_ref()
            .map_or_else(|| "none".to_string(), ToString::to_string);
        emit(
            "lowered_version",
            format!("{fam} floor lowered ({old_v} -> {next})"),
        );
    }
    for (lib, tag) in &imp.removed_abi_tags {
        emit("removed_abi_tag", format!("removed ABI tag {tag} ({lib})"));
    }
    for (kind, val) in &imp.removed_rpath {
        emit("removed_rpath", format!("removed {kind}: {val}"));
    }
    for (ctrl, before, after) in &imp.hardening_improved {
        emit(
            "hardening_improved",
            format!("{ctrl} improved ({before} -> {after})"),
        );
    }
    if let Some((before, after)) = imp.lowered_x86_isa_note {
        let next = after.map_or_else(|| "none".to_string(), |l| format!("x86-64-v{l}"));
        emit(
            "lowered_x86_isa",
            format!("x86-64 ISA requirement lowered (x86-64-v{before} -> {next})"),
        );
    }
    for ver in &imp.added_verdefs {
        emit("added_verdef", format!("added version definition: {ver}"));
    }
    for sym in &imp.added_exports {
        emit("added_export", format!("added exported symbol: {sym}"));
    }
}

pub(crate) fn render_diff_html(
    baseline_label: &str,
    candidate_label: &str,
    diff: &BinaryDiff,
) -> String {
    let imp_count = diff_improvement_count(&diff.improvements);
    let mut out = String::with_capacity(6 * 1024);
    push_html_doc_start(
        &mut out,
        "bincompat diff report",
        &format!("{baseline_label} -> {candidate_label}"),
        Some(diff.passed),
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(
        &mut out,
        "Status",
        if diff.passed { "PASS" } else { "FAIL" },
    );
    push_card(&mut out, "Regressions", &diff.regressions.len().to_string());
    push_card(&mut out, "Improvements", &imp_count.to_string());
    out.push_str("</section>\n");

    out.push_str("<h2>Regressions</h2>\n");
    if diff.regressions.is_empty() {
        out.push_str("<p><span class=\"badge badge-ok\">0 regressions</span> No portability or hardening regressions detected.</p>\n");
    } else {
        out.push_str("<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Rule</th><th>Regression</th><th>Remediation</th></tr></thead>\n<tbody>\n");
        for reg in &diff.regressions {
            push_regression_row(&mut out, None, reg);
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !diff.improvements.is_empty() {
        out.push_str("<h2>Improvements</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Kind</th><th>Detail</th></tr></thead>\n<tbody>\n");
        push_improvements_rows(&mut out, None, &diff.improvements);
        out.push_str("</tbody></table></div>\n");
    }

    push_html_doc_end(&mut out);
    out
}

pub(crate) fn render_batch_diff_html(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let failed = report.failed_count();
    let total_regressions = report.total_regressions();
    let any_improvements = report
        .entries
        .iter()
        .any(|e| !e.diff.improvements.is_empty());

    let mut out = String::with_capacity(matched.saturating_mul(400) + 4096);
    push_html_doc_start(
        &mut out,
        "bincompat batch diff report",
        &format!("{} -> {}", report.baseline_root, report.candidate_root),
        Some(report.passed),
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(&mut out, "Matched Binaries", &matched.to_string());
    push_card(&mut out, "Passed", &passed.to_string());
    push_card(&mut out, "Failed", &failed.to_string());
    push_card(&mut out, "Regressions", &total_regressions.to_string());
    push_card(&mut out, "Added Binaries", &report.added.len().to_string());
    push_card(
        &mut out,
        "Removed Binaries",
        &report.removed.len().to_string(),
    );
    out.push_str("</section>\n");

    if !report.entries.is_empty() {
        out.push_str("<h2>Matched Binaries</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Status</th><th>Regressions</th><th>Improvements</th><th>Path</th></tr></thead>\n<tbody>\n");
        for entry in &report.entries {
            out.push_str("<tr><td>");
            if entry.diff.passed {
                push_badge(&mut out, "badge-ok", "PASS");
            } else {
                push_badge(&mut out, "badge-fail", "FAIL");
            }
            let _ = write!(
                out,
                "</td><td>{}</td><td>{}</td><td><code>",
                entry.diff.regressions.len(),
                diff_improvement_count(&entry.diff.improvements)
            );
            push_html_escaped(&mut out, &entry.relative_path);
            out.push_str("</code></td></tr>\n");
        }
        out.push_str("</tbody></table></div>\n");
    }

    if failed > 0 {
        out.push_str("<h2>Regressions</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Binary</th><th>Rule</th><th>Regression</th><th>Remediation</th></tr></thead>\n<tbody>\n");
        for entry in &report.entries {
            for reg in &entry.diff.regressions {
                push_regression_row(&mut out, Some(&entry.relative_path), reg);
            }
        }
        out.push_str("</tbody></table></div>\n");
    }

    if any_improvements {
        out.push_str("<h2>Improvements</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str(
            "<thead><tr><th>Binary</th><th>Kind</th><th>Detail</th></tr></thead>\n<tbody>\n",
        );
        for entry in &report.entries {
            push_improvements_rows(
                &mut out,
                Some(&entry.relative_path),
                &entry.diff.improvements,
            );
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !report.added.is_empty() {
        out.push_str("<h2>Added Binaries</h2>\n<ul class=\"plain\">\n");
        for p in &report.added {
            out.push_str("<li><code>");
            push_html_escaped(&mut out, p);
            out.push_str("</code></li>\n");
        }
        out.push_str("</ul>\n");
    }

    if !report.removed.is_empty() {
        out.push_str("<h2>Removed Binaries</h2>\n<ul class=\"plain\">\n");
        for p in &report.removed {
            out.push_str("<li><code>");
            push_html_escaped(&mut out, p);
            out.push_str("</code></li>\n");
        }
        out.push_str("</ul>\n");
    }

    push_html_doc_end(&mut out);
    out
}

pub(crate) fn render_targets_html() -> String {
    let mut out = String::with_capacity(4096);
    push_html_doc_start(
        &mut out,
        "bincompat distribution targets",
        &format!("{} built-in target presets", DISTRO_BASELINES.len() + 1),
        None,
    );
    out.push_str("<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Target ID</th><th>Distribution</th><th>GLIBC</th><th>GLIBCXX</th><th>DT_RELR</th></tr></thead>\n<tbody>\n");
    for d in DISTRO_BASELINES {
        out.push_str("<tr><td><code>");
        push_html_escaped(&mut out, d.id);
        out.push_str("</code></td><td>");
        push_html_escaped(&mut out, d.display_name);
        out.push_str("</td><td><code>");
        push_html_escaped(&mut out, d.glibc);
        out.push_str("</code></td><td><code>");
        push_html_escaped(&mut out, d.glibcxx);
        out.push_str("</code></td><td>");
        if d.supports_dt_relr {
            push_badge(&mut out, "badge-ok", "supported");
        } else {
            push_badge(&mut out, "badge-warn", "unsupported");
        }
        out.push_str("</td></tr>\n");
    }
    out.push_str("<tr><td><code>alpine</code></td><td>Alpine Linux (musl / static)</td><td><code>musl</code></td><td><code>-</code></td><td>");
    push_badge(&mut out, "badge-info", "static/musl");
    out.push_str("</td></tr>\n");
    out.push_str("</tbody></table></div>\n");
    push_html_doc_end(&mut out);
    out
}

fn push_tree_node_html(out: &mut String, node: &DependencyNode) {
    out.push_str("<li><div class=\"tree-row\"><code>");
    push_html_escaped(out, &node.needed);
    out.push_str("</code>");
    match node.status {
        DependencyStatus::Resolved => {
            if let Some(src) = node.source {
                push_badge(out, "badge-ok", src.as_str());
            }
            if let Some(path) = &node.resolved_path {
                out.push_str("<code>");
                push_html_escaped(out, &path.display().to_string());
                out.push_str("</code>");
            }
            let vers = format_versions_inline(&node.max_versions);
            if !vers.is_empty() {
                push_badge(out, "badge-info", &vers);
            }
        }
        DependencyStatus::Seen => {
            push_badge(out, "badge-info", "seen");
            if let Some(path) = &node.resolved_path {
                out.push_str("<span class=\"hint\"><code>");
                push_html_escaped(out, &path.display().to_string());
                out.push_str("</code></span>");
            }
        }
        DependencyStatus::Cycle => {
            push_badge(out, "badge-warn", "cycle");
            if let Some(path) = &node.resolved_path {
                out.push_str("<span class=\"hint\"><code>");
                push_html_escaped(out, &path.display().to_string());
                out.push_str("</code></span>");
            }
        }
        DependencyStatus::DepthLimit => {
            push_badge(out, "badge-warn", "depth-limit");
            if let Some(src) = node.source {
                push_badge(out, "badge-info", src.as_str());
            }
            if let Some(path) = &node.resolved_path {
                out.push_str("<code>");
                push_html_escaped(out, &path.display().to_string());
                out.push_str("</code>");
            }
        }
        DependencyStatus::Missing => {
            push_badge(out, "badge-fail", "MISSING");
        }
    }
    out.push_str("</div>");
    if !node.children.is_empty() {
        out.push_str("\n<ul class=\"tree\">\n");
        for child in &node.children {
            push_tree_node_html(out, child);
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</li>\n");
}

pub(crate) fn render_tree_html(tree: &DependencyTree) -> String {
    let compat_count = tree
        .summary
        .distro_matrix
        .iter()
        .filter(|d| d.compatible)
        .count();
    let merged_vers = format_versions_inline(&tree.summary.max_versions);
    let root_label = tree.root_path.display().to_string();

    let mut out = String::with_capacity(8 * 1024);
    push_html_doc_start(
        &mut out,
        "bincompat dependency tree report",
        &root_label,
        Some(tree.summary.missing_count == 0),
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(
        &mut out,
        "ELF Format",
        &format!(
            "{} ({})",
            tree.root_analysis.elf_type, tree.root_analysis.machine
        ),
    );
    push_card(
        &mut out,
        "Unique Libraries",
        &tree.summary.unique_resolved.to_string(),
    );
    push_card(&mut out, "Missing", &tree.summary.missing_count.to_string());
    push_card(&mut out, "Cycles", &tree.summary.cycle_count.to_string());
    push_card(
        &mut out,
        "Merged Max Versions",
        if merged_vers.is_empty() {
            "(none)"
        } else {
            &merged_vers
        },
    );
    push_card(
        &mut out,
        "Transitive Distro Compat",
        &format!(
            "{compat_count}/{} targets",
            tree.summary.distro_matrix.len()
        ),
    );
    out.push_str("</section>\n");

    out.push_str("<h2>Dependency Tree</h2>\n<ul class=\"tree-root\">\n<li><div class=\"tree-row\"><strong><code>");
    push_html_escaped(&mut out, &root_label);
    out.push_str("</code></strong>");
    let root_vers = format_versions_inline(&tree.root_analysis.max_versions);
    if !root_vers.is_empty() {
        push_badge(&mut out, "badge-info", &root_vers);
    }
    out.push_str("</div>");
    if tree.root_children.is_empty() {
        out.push_str("<div class=\"hint\">(no DT_NEEDED dependencies)</div>");
    } else {
        out.push_str("\n<ul class=\"tree\">\n");
        for child in &tree.root_children {
            push_tree_node_html(&mut out, child);
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</li>\n</ul>\n");

    if !tree.summary.missing_libraries.is_empty() {
        out.push_str("<h2>Missing Libraries</h2>\n<ul class=\"plain\">\n");
        for lib in &tree.summary.missing_libraries {
            out.push_str("<li>");
            push_badge(&mut out, "badge-fail", "MISSING");
            out.push_str(" <code>");
            push_html_escaped(&mut out, lib);
            out.push_str("</code></li>\n");
        }
        out.push_str("</ul>\n");
    }

    if !tree.resolved_libraries.is_empty() {
        out.push_str("<h2>Resolved Libraries</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Path</th><th>Source</th><th>SONAME</th><th>Max Versions</th></tr></thead>\n<tbody>\n");
        for lib in &tree.resolved_libraries {
            let src_cls = match lib.source {
                ResolutionSource::Rpath | ResolutionSource::Runpath => "badge-info",
                ResolutionSource::SearchPath | ResolutionSource::LdLibraryPath => "badge-warn",
                ResolutionSource::DirectPath | ResolutionSource::DefaultPath => "badge-ok",
            };
            let vers = format_versions_inline(&lib.max_versions);
            out.push_str("<tr><td><code>");
            push_html_escaped(&mut out, &lib.path.display().to_string());
            out.push_str("</code></td><td>");
            push_badge(&mut out, src_cls, lib.source.as_str());
            out.push_str("</td><td><code>");
            push_html_escaped(&mut out, lib.soname.as_deref().unwrap_or("-"));
            out.push_str("</code></td><td><code>");
            push_html_escaped(&mut out, if vers.is_empty() { "-" } else { &vers });
            out.push_str("</code></td></tr>\n");
        }
        out.push_str("</tbody></table></div>\n");
    }

    push_distro_matrix_section(&mut out, &tree.summary.distro_matrix);
    push_html_doc_end(&mut out);
    out
}

fn push_exported_symbol_row(out: &mut String, path_col: Option<&str>, sym: &ExportedSymbol) {
    out.push_str("<tr>");
    if let Some(path) = path_col {
        out.push_str("<td><code>");
        push_html_escaped(out, path);
        out.push_str("</code></td>");
    }
    out.push_str("<td><code>");
    push_html_escaped(out, &sym.qualified_name());
    out.push_str("</code></td><td>");
    match &sym.version {
        Some(ver) if sym.is_default_version => {
            push_badge(out, "badge-ok", &format!("@@{ver}"));
        }
        Some(ver) => {
            push_badge(out, "badge-warn", &format!("@{ver} (compat)"));
        }
        None => {
            push_badge(out, "badge-info", "unversioned");
        }
    }
    out.push_str("</td><td><code>");
    push_html_escaped(out, &sym.sym_type.to_string());
    out.push_str("</code></td><td><code>");
    push_html_escaped(out, sym.binding.as_str());
    out.push_str("</code></td><td><code>");
    push_html_escaped(out, sym.visibility.as_str());
    let _ = writeln!(out, "</code></td><td>{}</td></tr>", sym.size);
}

pub(crate) fn render_exports_html(
    path_label: &str,
    analysis: &BinaryAnalysis,
    options: ExportReportOptions<'_>,
) -> String {
    let filtered: Vec<&ExportedSymbol> = analysis
        .exported_symbols
        .iter()
        .filter(|sym| {
            options
                .filter
                .map_or(true, |pat| export_symbol_matches_glob(pat, sym))
        })
        .collect();
    let non_base_verdefs = analysis.verdefs.iter().filter(|vd| !vd.is_base).count();
    let versioned_count = filtered.iter().filter(|s| s.version.is_some()).count();

    let mut out = String::with_capacity(6 * 1024 + filtered.len() * 140);
    push_html_doc_start_themed(
        &mut out,
        "bincompat ABI exports report",
        path_label,
        None,
        options.theme,
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(
        &mut out,
        "ELF Format",
        &format!(
            "{} ({}, {})",
            analysis.elf_type,
            analysis.machine,
            endian_label(analysis.endianness)
        ),
    );
    push_card(
        &mut out,
        "SONAME",
        analysis.soname.as_deref().unwrap_or("(none)"),
    );
    push_card(
        &mut out,
        "Version Definitions",
        &non_base_verdefs.to_string(),
    );
    push_card(
        &mut out,
        "Exported Symbols",
        &if options.filter.is_some() {
            format!("{} / {}", filtered.len(), analysis.exported_symbols.len())
        } else {
            filtered.len().to_string()
        },
    );
    push_card(&mut out, "Versioned Exports", &versioned_count.to_string());
    out.push_str("</section>\n");

    if let Some(pat) = options.filter {
        out.push_str("<p class=\"meta\">Filter: <code>");
        push_html_escaped(&mut out, pat);
        out.push_str("</code></p>\n");
    }

    if !analysis.verdefs.is_empty() {
        out.push_str(
            "<h2>Version Definitions (DT_VERDEF)</h2>\n<div class=\"table-wrap\"><table>\n",
        );
        out.push_str("<thead><tr><th>Index</th><th>Name</th><th>Flags</th><th>Parents</th></tr></thead>\n<tbody>\n");
        for vd in &analysis.verdefs {
            let _ = write!(out, "<tr><td>{}</td><td><code>", vd.index);
            push_html_escaped(&mut out, &vd.name);
            out.push_str("</code></td><td>");
            if vd.is_base {
                push_badge(&mut out, "badge-info", "BASE");
            } else if vd.is_weak {
                push_badge(&mut out, "badge-warn", "WEAK");
            } else {
                push_badge(&mut out, "badge-ok", "VERSION");
            }
            out.push_str("</td><td>");
            if vd.parents.is_empty() {
                out.push_str("<span class=\"hint\">(root)</span>");
            } else {
                out.push_str("<code>");
                push_html_escaped(&mut out, &vd.parents.join(", "));
                out.push_str("</code>");
            }
            out.push_str("</td></tr>\n");
        }
        out.push_str("</tbody></table></div>\n");
    }

    out.push_str("<h2>Exported Dynamic Symbols</h2>\n");
    if filtered.is_empty() {
        out.push_str("<p class=\"hint\">(no matching exported dynamic symbols)</p>\n");
    } else {
        out.push_str("<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Symbol</th><th>Version</th><th>Type</th><th>Binding</th><th>Visibility</th><th>Size</th></tr></thead>\n<tbody>\n");
        for sym in filtered {
            push_exported_symbol_row(&mut out, None, sym);
        }
        out.push_str("</tbody></table></div>\n");
    }

    push_html_doc_end(&mut out);
    out
}

pub(crate) fn render_batch_exports_html(
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    options: ExportReportOptions<'_>,
) -> String {
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| {
            e.analysis
                .exported_symbols
                .iter()
                .filter(|s| {
                    options
                        .filter
                        .map_or(true, |pat| export_symbol_matches_glob(pat, s))
                })
                .count()
        })
        .sum();

    let mut out = String::with_capacity(6 * 1024 + total_exports * 120);
    push_html_doc_start_themed(
        &mut out,
        "bincompat batch ABI exports report",
        &format!("{} binary/binaries scanned", entries.len()),
        None,
        options.theme,
    );
    out.push_str("<section class=\"cards\">\n");
    push_card(&mut out, "Scanned", &entries.len().to_string());
    push_card(&mut out, "Version Definitions", &total_verdefs.to_string());
    push_card(&mut out, "Exported Symbols", &total_exports.to_string());
    push_card(&mut out, "Skipped Non-ELF", &skipped_non_elf.to_string());
    push_card(&mut out, "Excluded", &excluded.to_string());
    out.push_str("</section>\n");

    if let Some(pat) = options.filter {
        out.push_str("<p class=\"meta\">Filter: <code>");
        push_html_escaped(&mut out, pat);
        out.push_str("</code></p>\n");
    }

    out.push_str("<h2>Libraries Summary</h2>\n<div class=\"table-wrap\"><table>\n");
    out.push_str("<thead><tr><th>Path</th><th>SONAME</th><th>Verdefs</th><th>Exports</th></tr></thead>\n<tbody>\n");
    for entry in entries {
        let vd_cnt = entry.analysis.verdefs.iter().filter(|v| !v.is_base).count();
        let sym_cnt = entry
            .analysis
            .exported_symbols
            .iter()
            .filter(|s| {
                options
                    .filter
                    .map_or(true, |pat| export_symbol_matches_glob(pat, s))
            })
            .count();
        out.push_str("<tr><td><code>");
        push_html_escaped(&mut out, &entry.path);
        out.push_str("</code></td><td><code>");
        push_html_escaped(&mut out, entry.analysis.soname.as_deref().unwrap_or("-"));
        let _ = writeln!(out, "</code></td><td>{vd_cnt}</td><td>{sym_cnt}</td></tr>");
    }
    out.push_str("</tbody></table></div>\n");

    if total_exports > 0 {
        out.push_str("<h2>Exported Dynamic Symbols</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Binary</th><th>Symbol</th><th>Version</th><th>Type</th><th>Binding</th><th>Visibility</th><th>Size</th></tr></thead>\n<tbody>\n");
        for entry in entries {
            for sym in &entry.analysis.exported_symbols {
                if options
                    .filter
                    .map_or(true, |pat| export_symbol_matches_glob(pat, sym))
                {
                    push_exported_symbol_row(&mut out, Some(&entry.path), sym);
                }
            }
        }
        out.push_str("</tbody></table></div>\n");
    }

    push_html_doc_end(&mut out);
    out
}

pub(crate) fn render_matrix_html(report: &MatrixReport, options: MatrixRenderOptions) -> String {
    let mut out = String::with_capacity(8 * 1024 + report.entries.len() * 1024);
    let subtitle = if report.tree_mode {
        format!(
            "{} binary/binaries (dependency tree) across {} target(s)",
            report.entries.len(),
            report.targets.len()
        )
    } else {
        format!(
            "{} binary/binaries across {} target(s)",
            report.entries.len(),
            report.targets.len()
        )
    };
    let overall_status = if report.entries.is_empty() {
        None
    } else {
        Some(!report.overall_supported_targets.is_empty())
    };
    push_html_doc_start_themed(
        &mut out,
        "bincompat compatibility matrix",
        &subtitle,
        overall_status,
        options.theme,
    );

    out.push_str("<section class=\"cards\">\n");
    push_card(&mut out, "Binaries", &report.entries.len().to_string());
    push_card(&mut out, "Targets", &report.targets.len().to_string());
    push_card(
        &mut out,
        "Oldest glibc Target",
        report
            .overall_oldest_glibc_target
            .as_deref()
            .unwrap_or("none"),
    );
    push_card(
        &mut out,
        "Supported Targets",
        &format!(
            "{} / {}",
            report.overall_supported_targets.len(),
            report.targets.len()
        ),
    );
    if report.skipped_non_elf > 0 {
        push_card(
            &mut out,
            "Skipped Non-ELF",
            &report.skipped_non_elf.to_string(),
        );
    }
    if report.excluded > 0 {
        push_card(&mut out, "Excluded", &report.excluded.to_string());
    }
    if report.tree_mode && !report.missing_libraries.is_empty() {
        push_card(
            &mut out,
            "Missing Transitive Libs",
            &report.missing_libraries.len().to_string(),
        );
    }
    out.push_str("</section>\n");

    if !report.extra_policy_rules.is_empty() {
        out.push_str("<p class=\"meta\">Active constraints: ");
        for (i, rule) in report.extra_policy_rules.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str("<code>");
            push_html_escaped(&mut out, rule);
            out.push_str("</code>");
        }
        out.push_str("</p>\n");
    }

    if report.tree_mode && !report.missing_libraries.is_empty() {
        out.push_str("<p class=\"meta\">Missing transitive libraries: ");
        for (i, lib) in report.missing_libraries.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str("<code>");
            push_html_escaped(&mut out, lib);
            out.push_str("</code>");
        }
        out.push_str("</p>\n");
    }

    out.push_str(
        "<h2>Compatibility Grid</h2>\n<div class=\"table-wrap\"><table class=\"matrix-grid\">\n",
    );
    out.push_str("<thead><tr><th>Binary</th><th>Oldest glibc</th><th>Floors</th>");
    for target in &report.targets {
        out.push_str("<th title=\"");
        push_html_escaped(&mut out, &target.baseline_label());
        out.push_str("\">");
        push_html_escaped(&mut out, &target.id);
        out.push_str("</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for entry in &report.entries {
        out.push_str("<tr><td><code>");
        push_html_escaped(&mut out, &entry.path);
        out.push_str("</code>");
        if let Some(soname) = &entry.soname {
            out.push_str("<div class=\"hint\">SONAME: <code>");
            push_html_escaped(&mut out, soname);
            out.push_str("</code></div>");
        }
        out.push_str("</td><td>");
        if let Some(oldest) = &entry.oldest_glibc_target {
            out.push_str("<span class=\"badge badge-info\">");
            push_html_escaped(&mut out, oldest);
            out.push_str("</span>");
        } else {
            out.push_str("<span class=\"hint\">none</span>");
        }
        out.push_str("</td><td><code>");
        let floors = format_max_versions_inline(&entry.max_versions);
        push_html_escaped(&mut out, &floors);
        if entry.has_dt_relr {
            out.push_str(" + DT_RELR");
        }
        out.push_str("</code></td>");
        for cell in &entry.results {
            if cell.passed {
                out.push_str("<td><span class=\"badge badge-ok\">PASS</span></td>");
            } else {
                let tooltip = cell.reasons.join("; ");
                out.push_str("<td title=\"");
                push_html_escaped(&mut out, &tooltip);
                out.push_str("\"><span class=\"badge badge-fail\">FAIL</span>");
                if !cell.blocking_rules.is_empty() {
                    out.push_str("<span class=\"matrix-rules\">");
                    push_html_escaped(&mut out, &cell.blocking_rules.join(", "));
                    out.push_str("</span>");
                }
                out.push_str("</td>");
            }
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table></div>\n");

    let has_failures = report
        .entries
        .iter()
        .any(|e| e.results.iter().any(|r| !r.passed));
    if has_failures {
        out.push_str("<h2>Blocking Details</h2>\n<div class=\"table-wrap\"><table>\n");
        out.push_str("<thead><tr><th>Binary</th><th>Target</th><th>Rules</th><th>Reasons</th></tr></thead>\n<tbody>\n");
        for entry in &report.entries {
            for cell in &entry.results {
                if !cell.passed {
                    out.push_str("<tr><td><code>");
                    push_html_escaped(&mut out, &entry.path);
                    out.push_str("</code></td><td><code>");
                    push_html_escaped(&mut out, &cell.target_id);
                    out.push_str("</code></td><td>");
                    for (ri, rule) in cell.blocking_rules.iter().enumerate() {
                        if ri > 0 {
                            out.push(' ');
                        }
                        out.push_str("<span class=\"badge badge-fail\">");
                        push_html_escaped(&mut out, rule);
                        out.push_str("</span>");
                    }
                    out.push_str("</td><td>");
                    push_html_escaped(&mut out, &cell.reasons.join("; "));
                    out.push_str("</td></tr>\n");
                }
            }
        }
        out.push_str("</tbody></table></div>\n");
    }

    push_html_doc_end(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_neutralizes_all_special_entities_and_xss_payloads() {
        let mut out = String::new();
        push_html_escaped(&mut out, "<script>alert(\"x&'y\")</script>");
        assert_eq!(
            out,
            "&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"
        );
        assert!(!out.contains("<script"));
    }

    #[test]
    fn targets_html_is_self_contained_zero_js_and_dark_light_themed() {
        let html = render_targets_html();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("prefers-color-scheme: dark"));
        assert!(!html.contains("<script"));
        assert!(html.contains("rhel-8"));
        assert!(html.contains("alpine"));
    }
}

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::sync::OnceLock;
use std::thread;

use crate::diff::{BatchDiffReport, BinaryDiff, DiffImprovements, DiffRegression};
use crate::distro::{
    evaluate_distro_matrix, target_aliases, DistroCompatibility, DISTRO_BASELINES,
};
use crate::elf::{
    AttributedSymbol, BinaryAnalysis, Endianness, GnuProperties, PieStatus, RelroStatus,
};
use crate::error::{BincompatError, Result};
use crate::html::{
    render_batch_check_html_with_tree, render_batch_diff_html, render_batch_scan_html,
    render_check_html, render_diff_html, render_scan_html, render_targets_html,
};
use crate::policy::{Policy, PolicyEvaluation, Violation};
use crate::tree::TreeCheckReport;

const SAMPLE_SYMBOL_LIMIT: usize = 6;
const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const TOOL_INFO_URI: &str = "https://github.com/alexander-src/bincompat";
const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Output format supported across `bincompat` reporting subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Markdown,
    Sarif,
    Github,
    Html,
    Junit,
    Csv,
    Dot,
    CycloneDx,
    Toml,
}

impl OutputFormat {
    pub fn parse(spec: &str) -> Result<Self> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "sarif" => Ok(Self::Sarif),
            "github" => Ok(Self::Github),
            "html" => Ok(Self::Html),
            "junit" | "junit-xml" => Ok(Self::Junit),
            "csv" => Ok(Self::Csv),
            "dot" | "graphviz" => Ok(Self::Dot),
            "cyclonedx" | "cdx" | "sbom" => Ok(Self::CycloneDx),
            "toml" => Ok(Self::Toml),
            _ => Err(BincompatError::InvalidArgument(format!(
                "unknown --format '{spec}' (expected text, json, markdown, sarif, github, html, junit, csv, dot, cyclonedx, or toml)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Markdown => "markdown",
            Self::Sarif => "sarif",
            Self::Github => "github",
            Self::Html => "html",
            Self::Junit => "junit",
            Self::Csv => "csv",
            Self::Dot => "dot",
            Self::CycloneDx => "cyclonedx",
            Self::Toml => "toml",
        }
    }
}

/// Single analyzed binary entry for batch `scan` reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchScanEntry {
    pub path: String,
    pub analysis: BinaryAnalysis,
}

/// Single evaluated binary entry for batch `check` reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCheckEntry {
    pub path: String,
    pub analysis: BinaryAnalysis,
    pub evaluation: PolicyEvaluation,
}

/// Options controlling batch `scan` and `check` report rendering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchReportOptions {
    pub skipped_non_elf: usize,
    pub excluded: usize,
    pub all_symbols: bool,
}

/// Renders `bincompat scan` output in the requested format.
pub fn render_scan(format: OutputFormat, path_label: &str, analysis: &BinaryAnalysis) -> String {
    render_scan_with_options(format, path_label, analysis, false)
}

/// Renders `bincompat scan` output, optionally listing all symbols without truncation.
pub fn render_scan_with_options(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    all_symbols: bool,
) -> String {
    let symbol_limit = if all_symbols {
        usize::MAX
    } else {
        SAMPLE_SYMBOL_LIMIT
    };
    match format {
        OutputFormat::Text => render_scan_text_with_limit(path_label, analysis, symbol_limit),
        OutputFormat::Json => render_scan_json(path_label, analysis),
        OutputFormat::Markdown => {
            render_scan_markdown_with_limit(path_label, analysis, symbol_limit)
        }
        OutputFormat::Sarif => render_scan_sarif(path_label, analysis),
        OutputFormat::Github => render_scan_github(path_label, analysis),
        OutputFormat::Html => render_scan_html(path_label, analysis, symbol_limit),
        OutputFormat::Junit => render_scan_junit(path_label, analysis),
        OutputFormat::Csv => render_scan_csv(path_label, analysis),
        OutputFormat::CycloneDx => crate::sbom::render_scan_cyclonedx(path_label, analysis),
        OutputFormat::Dot | OutputFormat::Toml => {
            render_scan_text_with_limit(path_label, analysis, symbol_limit)
        }
    }
}

/// Renders `bincompat check` output in the requested format.
pub fn render_check(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
) -> String {
    render_check_with_options(format, path_label, analysis, policy, eval, false)
}

/// Renders `bincompat check` output, optionally listing all symbols without truncation.
pub fn render_check_with_options(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
    all_symbols: bool,
) -> String {
    let symbol_limit = if all_symbols {
        usize::MAX
    } else {
        SAMPLE_SYMBOL_LIMIT
    };
    match format {
        OutputFormat::Text => {
            render_check_text_with_limit(path_label, analysis, policy, eval, symbol_limit)
        }
        OutputFormat::Json => {
            render_check_json_with_limit(path_label, analysis, policy, eval, symbol_limit)
        }
        OutputFormat::Markdown => {
            render_check_markdown_with_limit(path_label, analysis, policy, eval, symbol_limit)
        }
        OutputFormat::Sarif => render_check_sarif_with_limit(path_label, eval, symbol_limit),
        OutputFormat::Github => render_check_github_with_limit(path_label, eval, symbol_limit),
        OutputFormat::Html => render_check_html(path_label, analysis, policy, eval, symbol_limit),
        OutputFormat::Junit => render_check_junit_with_limit(path_label, eval, symbol_limit),
        OutputFormat::Csv => render_check_csv(path_label, analysis, eval, symbol_limit),
        OutputFormat::Dot | OutputFormat::CycloneDx | OutputFormat::Toml => {
            render_check_text_with_limit(path_label, analysis, policy, eval, symbol_limit)
        }
    }
}

/// Renders `bincompat diff` output in the requested format.
pub fn render_diff(
    format: OutputFormat,
    baseline_label: &str,
    candidate_label: &str,
    diff: &BinaryDiff,
) -> String {
    match format {
        OutputFormat::Text => render_diff_text(baseline_label, candidate_label, diff),
        OutputFormat::Json => render_diff_json(baseline_label, candidate_label, diff),
        OutputFormat::Markdown => render_diff_markdown(baseline_label, candidate_label, diff),
        OutputFormat::Sarif => render_diff_sarif(baseline_label, candidate_label, diff),
        OutputFormat::Github => render_diff_github(baseline_label, candidate_label, diff),
        OutputFormat::Html => render_diff_html(baseline_label, candidate_label, diff),
        OutputFormat::Junit => render_diff_junit(baseline_label, candidate_label, diff),
        OutputFormat::Csv => render_diff_csv(baseline_label, candidate_label, diff),
        OutputFormat::Dot | OutputFormat::CycloneDx | OutputFormat::Toml => {
            render_diff_text(baseline_label, candidate_label, diff)
        }
    }
}

/// Renders directory-to-directory `bincompat diff` output across all formats.
pub fn render_batch_diff(format: OutputFormat, report: &BatchDiffReport) -> String {
    match format {
        OutputFormat::Text => render_batch_diff_text(report),
        OutputFormat::Json => render_batch_diff_json(report),
        OutputFormat::Markdown => render_batch_diff_markdown(report),
        OutputFormat::Sarif => render_batch_diff_sarif(report),
        OutputFormat::Github => render_batch_diff_github(report),
        OutputFormat::Html => render_batch_diff_html(report),
        OutputFormat::Junit => render_batch_diff_junit(report),
        OutputFormat::Csv => render_batch_diff_csv(report),
        OutputFormat::Dot | OutputFormat::CycloneDx | OutputFormat::Toml => {
            render_batch_diff_text(report)
        }
    }
}

/// Renders batch `bincompat scan` output across multiple ELF64 binaries.
pub fn render_batch_scan(
    format: OutputFormat,
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
) -> String {
    render_batch_scan_with_options(format, entries, skipped_non_elf, false)
}

/// Renders batch `bincompat scan` output, optionally listing all symbols without truncation.
pub fn render_batch_scan_with_options(
    format: OutputFormat,
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    all_symbols: bool,
) -> String {
    render_batch_scan_with_report_options(
        format,
        entries,
        BatchReportOptions {
            skipped_non_elf,
            excluded: 0,
            all_symbols,
        },
    )
}

/// Renders batch `bincompat scan` output with full discovery and formatting options.
pub fn render_batch_scan_with_report_options(
    format: OutputFormat,
    entries: &[BatchScanEntry],
    options: BatchReportOptions,
) -> String {
    match format {
        OutputFormat::Text => render_batch_scan_text(
            entries,
            options.skipped_non_elf,
            options.excluded,
            options.all_symbols,
        ),
        OutputFormat::Json => {
            render_batch_scan_json(entries, options.skipped_non_elf, options.excluded)
        }
        OutputFormat::Markdown => render_batch_scan_markdown(
            entries,
            options.skipped_non_elf,
            options.excluded,
            options.all_symbols,
        ),
        OutputFormat::Sarif => {
            render_batch_scan_sarif(entries, options.skipped_non_elf, options.excluded)
        }
        OutputFormat::Github => render_batch_scan_github(entries),
        OutputFormat::Html => render_batch_scan_html(
            entries,
            options.skipped_non_elf,
            options.excluded,
            options.all_symbols,
        ),
        OutputFormat::Junit => render_batch_scan_junit(entries),
        OutputFormat::Csv => render_batch_scan_csv(entries),
        OutputFormat::CycloneDx => crate::sbom::render_batch_scan_cyclonedx(entries),
        OutputFormat::Dot | OutputFormat::Toml => render_batch_scan_text(
            entries,
            options.skipped_non_elf,
            options.excluded,
            options.all_symbols,
        ),
    }
}

/// Streams batch `bincompat scan` output directly to `writer`, avoiding large
/// intermediate report allocations on multi-thousand binary JSON scans.
pub fn write_batch_scan_with_report_options<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    entries: &[BatchScanEntry],
    options: BatchReportOptions,
) -> std::io::Result<()> {
    match format {
        OutputFormat::Json => {
            write_batch_scan_json(writer, entries, options.skipped_non_elf, options.excluded)
        }
        OutputFormat::Csv => write_batch_scan_csv(writer, entries),
        _ => {
            let rendered = render_batch_scan_with_report_options(format, entries, options);
            writer.write_all(rendered.as_bytes())
        }
    }
}

#[derive(Clone, Copy)]
struct TreeCheckCtx<'a> {
    tree_mode: bool,
    missing: &'a [String],
    fail_on_missing: bool,
}

impl TreeCheckCtx<'static> {
    const NONE: Self = Self {
        tree_mode: false,
        missing: &[],
        fail_on_missing: false,
    };
}

/// Streams batch `bincompat check` output directly to `writer`, avoiding large
/// intermediate report allocations on multi-thousand binary JSON checks.
pub fn write_batch_check_with_report_options<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    options: BatchReportOptions,
) -> std::io::Result<()> {
    write_batch_check_inner(writer, format, entries, policy, options, TreeCheckCtx::NONE)
}

/// Streams `bincompat check --tree` output directly to `writer` across all 6 formats.
pub fn write_tree_check_with_report_options<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    report: &TreeCheckReport,
    policy: &Policy,
    options: BatchReportOptions,
) -> std::io::Result<()> {
    let ctx = TreeCheckCtx {
        tree_mode: true,
        missing: &report.missing_libraries,
        fail_on_missing: report.fail_on_missing,
    };
    write_batch_check_inner(writer, format, &report.entries, policy, options, ctx)
}

fn write_batch_check_inner<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    options: BatchReportOptions,
    tree_ctx: TreeCheckCtx<'_>,
) -> std::io::Result<()> {
    match format {
        OutputFormat::Json => {
            let symbol_limit = if options.all_symbols {
                usize::MAX
            } else {
                SAMPLE_SYMBOL_LIMIT
            };
            write_batch_check_json(
                writer,
                entries,
                policy,
                options.skipped_non_elf,
                options.excluded,
                symbol_limit,
                tree_ctx,
            )
        }
        OutputFormat::Csv => {
            let symbol_limit = if options.all_symbols {
                usize::MAX
            } else {
                SAMPLE_SYMBOL_LIMIT
            };
            write_batch_check_csv(writer, entries, symbol_limit, tree_ctx)
        }
        _ => {
            let rendered = render_batch_check_inner(format, entries, policy, options, tree_ctx);
            writer.write_all(rendered.as_bytes())
        }
    }
}

/// Renders `bincompat check --tree` output in the requested format.
pub fn render_tree_check(
    format: OutputFormat,
    report: &TreeCheckReport,
    policy: &Policy,
) -> String {
    render_tree_check_with_options(format, report, policy, BatchReportOptions::default())
}

/// Renders `bincompat check --tree` output with full discovery and formatting options.
pub fn render_tree_check_with_options(
    format: OutputFormat,
    report: &TreeCheckReport,
    policy: &Policy,
    options: BatchReportOptions,
) -> String {
    let ctx = TreeCheckCtx {
        tree_mode: true,
        missing: &report.missing_libraries,
        fail_on_missing: report.fail_on_missing,
    };
    render_batch_check_inner(format, &report.entries, policy, options, ctx)
}

/// Renders batch `bincompat check` output across multiple ELF64 binaries.
pub fn render_batch_check(
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
) -> String {
    render_batch_check_with_options(format, entries, policy, skipped_non_elf, false)
}

/// Renders batch `bincompat check` output, optionally listing all symbols without truncation.
pub fn render_batch_check_with_options(
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    all_symbols: bool,
) -> String {
    render_batch_check_with_report_options(
        format,
        entries,
        policy,
        BatchReportOptions {
            skipped_non_elf,
            excluded: 0,
            all_symbols,
        },
    )
}

/// Renders batch `bincompat check` output with full discovery and formatting options.
pub fn render_batch_check_with_report_options(
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    options: BatchReportOptions,
) -> String {
    render_batch_check_inner(format, entries, policy, options, TreeCheckCtx::NONE)
}

fn render_batch_check_inner(
    format: OutputFormat,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    options: BatchReportOptions,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let symbol_limit = if options.all_symbols {
        usize::MAX
    } else {
        SAMPLE_SYMBOL_LIMIT
    };
    match format {
        OutputFormat::Text => render_batch_check_text(
            entries,
            policy,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx,
        ),
        OutputFormat::Json => render_batch_check_json(
            entries,
            policy,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx,
        ),
        OutputFormat::Markdown => render_batch_check_markdown(
            entries,
            policy,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx,
        ),
        OutputFormat::Sarif => render_batch_check_sarif(
            entries,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx,
        ),
        OutputFormat::Github => render_batch_check_github(
            entries,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx,
        ),
        OutputFormat::Html => render_batch_check_html_with_tree(
            entries,
            policy,
            options.skipped_non_elf,
            options.excluded,
            symbol_limit,
            tree_ctx.tree_mode,
            tree_ctx.missing,
            tree_ctx.fail_on_missing,
        ),
        OutputFormat::Junit => render_batch_check_junit(entries, symbol_limit, tree_ctx),
        OutputFormat::Csv => render_batch_check_csv(entries, symbol_limit, tree_ctx),
        OutputFormat::Dot | OutputFormat::CycloneDx | OutputFormat::Toml => {
            render_batch_check_text(
                entries,
                policy,
                options.skipped_non_elf,
                options.excluded,
                symbol_limit,
                tree_ctx,
            )
        }
    }
}

/// Renders `bincompat targets` output in the requested format (`text`, `json`, `markdown`, `github`, `html`, or `csv`).
pub fn render_targets(format: OutputFormat) -> String {
    match format {
        OutputFormat::Text => {
            let id_width = DISTRO_BASELINES
                .iter()
                .map(|d| d.id.len())
                .max()
                .unwrap_or(0)
                .max(14);
            let distro_width = DISTRO_BASELINES
                .iter()
                .map(|d| d.display_name.len())
                .max()
                .unwrap_or(0)
                .max(32);
            let mut out = String::new();
            let _ = writeln!(out, "bincompat targets (built-in Linux distro baselines)");
            let _ = writeln!(
                out,
                "  {:<idw$} {:<width$} {:<8} {:<9} DT_RELR",
                "TARGET",
                "DISTRO",
                "GLIBC",
                "GLIBCXX",
                idw = id_width,
                width = distro_width
            );
            for d in DISTRO_BASELINES {
                let _ = writeln!(
                    out,
                    "  {:<idw$} {:<width$} {:<8} {:<9} {}",
                    d.id,
                    d.display_name,
                    d.glibc,
                    d.glibcxx,
                    if d.supports_dt_relr { "yes" } else { "no" },
                    idw = id_width,
                    width = distro_width
                );
            }
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "Musl / Alpine target: use --target alpine (aliases: musl, alpine-linux) to allow static or musl-linked binaries and reject glibc dependencies."
            );
            out
        }
        OutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"tool\": \"bincompat\",");
            let _ = writeln!(out, "  \"version\": {},", json_str(VERSION_STR));
            let _ = writeln!(out, "  \"targets\": [");
            for (idx, d) in DISTRO_BASELINES.iter().enumerate() {
                let comma = if idx + 1 < DISTRO_BASELINES.len() {
                    ","
                } else {
                    ""
                };
                let _ = writeln!(out, "    {{");
                let _ = writeln!(out, "      \"id\": {},", json_str(d.id));
                let _ = writeln!(out, "      \"display_name\": {},", json_str(d.display_name));
                let _ = writeln!(out, "      \"glibc\": {},", json_str(d.glibc));
                let _ = writeln!(out, "      \"glibcxx\": {},", json_str(d.glibcxx));
                let _ = writeln!(out, "      \"supports_dt_relr\": {}", d.supports_dt_relr);
                let _ = writeln!(out, "    }}{comma}");
            }
            let _ = writeln!(out, "  ],");
            let _ = writeln!(
                out,
                "  \"musl_targets\": [\"alpine\", \"musl\", \"alpine-linux\"]"
            );
            let _ = writeln!(out, "}}");
            out
        }
        OutputFormat::Csv => render_targets_csv(),
        OutputFormat::Markdown
        | OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Dot
        | OutputFormat::CycloneDx
        | OutputFormat::Toml => {
            let mut out = String::new();
            let _ = writeln!(out, "## bincompat targets\n");
            let _ = writeln!(out, "| Target | Distro | GLIBC | GLIBCXX | DT_RELR |");
            let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
            for d in DISTRO_BASELINES {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} |",
                    md_code(d.id),
                    md_escape(d.display_name),
                    md_code(d.glibc),
                    md_code(d.glibcxx),
                    if d.supports_dt_relr { "yes" } else { "no" }
                );
            }
            let _ = writeln!(
                out,
                "\nMusl / Alpine target: use `--target alpine` (aliases: `musl`, `alpine-linux`)."
            );
            out
        }
        OutputFormat::Github => {
            let mut parts: Vec<String> = DISTRO_BASELINES
                .iter()
                .map(|d| format!("{} (glibc {}, glibcxx {})", d.id, d.glibc, d.glibcxx))
                .collect();
            parts.push("alpine (musl)".to_string());
            let summary = parts.join(", ");
            format!(
                "::notice title={}::{}\n",
                github_escape_property("bincompat targets"),
                github_escape_data(&summary)
            )
        }
        OutputFormat::Html => render_targets_html(),
    }
}

/// Renders a deterministic archival terminal summary for `bincompat scan`.
pub fn render_scan_text(path_label: &str, analysis: &BinaryAnalysis) -> String {
    render_scan_text_with_limit(path_label, analysis, SAMPLE_SYMBOL_LIMIT)
}

fn render_scan_text_with_limit(
    path_label: &str,
    analysis: &BinaryAnalysis,
    symbol_limit: usize,
) -> String {
    let mut out = String::new();
    let endian = endian_label(analysis.endianness);

    let _ = writeln!(out, "bincompat scan: {path_label}");
    let _ = writeln!(
        out,
        "  elf           : {} ({}, ELF64-{})",
        analysis.elf_type, analysis.machine, endian
    );
    let _ = writeln!(
        out,
        "  linking       : {}",
        if analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        }
    );
    let _ = writeln!(
        out,
        "  hardening     : PIE={}, RELRO={}, NX={}, canary={}",
        analysis.hardening.pie.as_str(),
        analysis.hardening.relro.as_str(),
        analysis.hardening.nx.as_str(),
        canary_label(analysis.hardening.stack_canary)
    );
    let _ = writeln!(
        out,
        "  fortify       : {}",
        if analysis.fortified_symbols.is_empty() {
            "none".to_string()
        } else {
            format!(
                "present ({}: {})",
                analysis.fortified_symbols.len(),
                format_name_preview(&analysis.fortified_symbols, symbol_limit)
            )
        }
    );
    if let Some(gnu_props) = gnu_properties_label(&analysis.gnu_properties) {
        let _ = writeln!(out, "  gnu-property  : {gnu_props}");
    }
    if let Some(interp) = &analysis.interpreter {
        let _ = writeln!(out, "  interpreter   : {interp}");
    }
    if let Some(soname) = &analysis.soname {
        let _ = writeln!(out, "  soname        : {soname}");
    }
    if let Some(rpath) = &analysis.rpath {
        let _ = writeln!(out, "  rpath         : {rpath}");
    }
    if let Some(runpath) = &analysis.runpath {
        let _ = writeln!(out, "  runpath       : {runpath}");
    }
    let _ = writeln!(
        out,
        "  needed        : {}",
        if analysis.needed.is_empty() {
            "(none)".to_string()
        } else {
            analysis.needed.join(", ")
        }
    );

    if analysis.max_versions.is_empty() {
        let _ = writeln!(out, "  max-versions  : (none)");
    } else {
        let summary = analysis
            .max_versions
            .iter()
            .map(|(k, v)| format!("{k}_{v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  max-versions  : {summary}");
    }

    if !analysis.abi_tags.is_empty() {
        let tags = analysis
            .abi_tags
            .iter()
            .map(|t| format!("{} ({})", t.tag, t.library))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "  abi-tags      : {tags}");
    }
    if analysis.has_dt_relr {
        let _ = writeln!(out, "  dt-relr       : present (SHT_DYNAMIC)");
    }
    if analysis.has_textrel {
        let _ = writeln!(out, "  textrel       : present (DT_TEXTREL/DF_TEXTREL)");
    }

    if !analysis.requirements.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Symbol Version Requirements:");
        let _ = writeln!(
            out,
            "  {:<24} {:<24} {:>7}  SYMBOLS",
            "LIBRARY", "VERSION", "COUNT"
        );
        let _ = writeln!(out, "  {}", "-".repeat(78));
        for req in &analysis.requirements {
            let preview = format_symbol_preview(&req.symbols, symbol_limit);
            let _ = writeln!(
                out,
                "  {:<24} {:<24} {:>7}  {}",
                req.library,
                req.raw_tag,
                req.symbols.len(),
                preview
            );
        }
    }

    let matrix = evaluate_distro_matrix(analysis);
    let target_width = matrix
        .iter()
        .map(|entry| entry.baseline.display_name.len())
        .max()
        .unwrap_or(0)
        .max(32);
    let divider_width = (target_width + 32).max(78);
    let _ = writeln!(out);
    let _ = writeln!(out, "Distro Compatibility:");
    let _ = writeln!(
        out,
        "  {:<width$} {:<10} {:<12} STATUS",
        "TARGET",
        "GLIBC",
        "GLIBCXX",
        width = target_width
    );
    let _ = writeln!(out, "  {}", "-".repeat(divider_width));
    for entry in &matrix {
        let status = if entry.compatible {
            "OK".to_string()
        } else {
            format!("FAIL ({})", entry.reasons.join("; "))
        };
        let _ = writeln!(
            out,
            "  {:<width$} {:<10} {:<12} {}",
            entry.baseline.display_name,
            entry.baseline.glibc,
            entry.baseline.glibcxx,
            status,
            width = target_width
        );
    }

    out
}

/// Renders a deterministic CI gate report for `bincompat check`.
pub fn render_check_text(
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
) -> String {
    render_check_text_with_limit(path_label, analysis, policy, eval, SAMPLE_SYMBOL_LIMIT)
}

fn render_check_text_with_limit(
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let mut out = render_scan_text_with_limit(path_label, analysis, symbol_limit);
    let _ = writeln!(out);

    let rules = policy_rule_labels(policy);
    let rules_str = if rules.is_empty() {
        "(none)".to_string()
    } else {
        rules.join(", ")
    };

    let mut suppressed_parts = Vec::new();
    if !eval.suppressed_symbols.is_empty() {
        suppressed_parts.push(format!("suppressed: {}", eval.suppressed_symbols.len()));
    }
    if eval.suppressed_baseline_violations > 0 {
        suppressed_parts.push(format!(
            "baseline-suppressed: {}",
            eval.suppressed_baseline_violations
        ));
    }
    let suppressed_suffix = if suppressed_parts.is_empty() {
        String::new()
    } else {
        format!(", {}", suppressed_parts.join(", "))
    };

    if eval.passed {
        let _ = writeln!(
            out,
            "Policy Status: PASS (rules: {rules_str}{suppressed_suffix})"
        );
    } else {
        let _ = writeln!(
            out,
            "Policy Status: FAIL (rules: {rules_str}, violations: {}{suppressed_suffix})",
            eval.violations.len()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "Violations:");
        for violation in &eval.violations {
            write_violation_text(&mut out, violation);
        }
    }

    if !eval.suppressed_symbols.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Suppressed Symbols ({}):",
            eval.suppressed_symbols.len()
        );
        for sym in &eval.suppressed_symbols {
            let _ = writeln!(out, "  - {sym}");
        }
    }

    out
}

fn write_violation_text(out: &mut String, violation: &Violation) {
    write_violation_text_with_limit(out, violation, usize::MAX);
}

fn write_violation_text_with_limit(out: &mut String, violation: &Violation, symbol_limit: usize) {
    match violation {
        Violation::VersionExceeded {
            library,
            family,
            raw_tag,
            required,
            max_allowed,
            symbols,
        } => {
            let _ = writeln!(
                out,
                "  [VERSION] {raw_tag} ({library}) exceeds max {family} {max_allowed} (found {required}, {} symbol(s)):",
                symbols.len()
            );
            if symbols.is_empty() {
                let _ = writeln!(
                    out,
                    "    - (referenced in .gnu.version_r with no undefined .dynsym symbols)"
                );
            } else {
                for sym in symbols.iter().take(symbol_limit) {
                    let _ = writeln!(out, "    - {}", format_symbol_entry(sym, raw_tag));
                }
                if symbols.len() > symbol_limit {
                    let _ = writeln!(
                        out,
                        "    - ... (+{} more; pass --all-symbols to list all)",
                        symbols.len() - symbol_limit
                    );
                }
            }
        }
        Violation::ForbiddenAbiTag {
            library,
            tag,
            symbols,
        } => {
            let _ = writeln!(
                out,
                "  [ABI-TAG] forbidden tag {tag} required by {library} ({} symbol(s))",
                symbols.len()
            );
            for sym in symbols.iter().take(symbol_limit) {
                let _ = writeln!(out, "    - {}", format_symbol_entry(sym, tag));
            }
            if symbols.len() > symbol_limit {
                let _ = writeln!(
                    out,
                    "    - ... (+{} more; pass --all-symbols to list all)",
                    symbols.len() - symbol_limit
                );
            }
        }
        Violation::ForbiddenRpath { kind, value } => {
            let _ = writeln!(out, "  [RPATH] forbidden {kind} entry present: {value}");
        }
        Violation::MissingPie { actual } => {
            let _ = writeln!(
                out,
                "  [HARDENING] PIE required, found {} (compile with -fPIE -pie)",
                actual.as_str()
            );
        }
        Violation::InsufficientRelro { actual, required } => {
            let hint = relro_hint(*required);
            let _ = writeln!(
                out,
                "  [HARDENING] RELRO={} required, found {} (link with {hint})",
                required.as_str(),
                actual.as_str()
            );
        }
        Violation::MissingNx { actual } => {
            let _ = writeln!(
                out,
                "  [HARDENING] NX stack required, found {} (link with -Wl,-z,noexecstack)",
                actual.as_str()
            );
        }
        Violation::MissingStackCanary => {
            let _ = writeln!(
                out,
                "  [HARDENING] stack canary required, no __stack_chk_fail/__stack_chk_guard reference found (compile with -fstack-protector-strong)"
            );
        }
        Violation::IncompatibleLibc {
            detected,
            expected,
            detail,
        } => {
            let _ = writeln!(
                out,
                "  [LIBC] dynamic {detected} binary ({detail}) is incompatible with {expected} target"
            );
        }
        Violation::ForbiddenNeeded { library } => {
            let _ = writeln!(
                out,
                "  [NEEDED] forbidden DT_NEEDED library present: {library}"
            );
        }
        Violation::DisallowedNeeded { library } => {
            let _ = writeln!(
                out,
                "  [NEEDED] DT_NEEDED library not in allowlist: {library}"
            );
        }
        Violation::MissingFortify => {
            let _ = writeln!(
                out,
                "  [HARDENING] _FORTIFY_SOURCE required, no __*_chk dynamic symbol found (compile with -O2 -D_FORTIFY_SOURCE=2)"
            );
        }
        Violation::ForbiddenTextrel => {
            let _ = writeln!(
                out,
                "  [HARDENING] text relocations forbidden, found DT_TEXTREL/DF_TEXTREL (recompile objects with -fPIC/-fPIE)"
            );
        }
        Violation::MissingCet => {
            let _ = writeln!(
                out,
                "  [HARDENING] Intel CET (IBT + SHSTK) required on x86-64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -fcf-protection=full)"
            );
        }
        Violation::MissingBti => {
            let _ = writeln!(
                out,
                "  [HARDENING] ARM64 BTI required on aarch64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -mbranch-protection=bti or standard)"
            );
        }
        Violation::MissingPac => {
            let _ = writeln!(
                out,
                "  [HARDENING] ARM64 PAC required on aarch64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -mbranch-protection=pac-ret or standard)"
            );
        }
        Violation::X86IsaNoteExceeded { found, max } => {
            let _ = writeln!(
                out,
                "  [ISA] GNU_PROPERTY_X86_ISA_1_NEEDED requires x86-64-v{found}, exceeding max x86-64-v{max}"
            );
        }
        Violation::RemovedExportedSymbol { symbol } => {
            let _ = writeln!(out, "  [EXPORT] removed exported symbol: {symbol}");
        }
        Violation::ExportedVersionDefChanged { version, detail } => {
            let _ = writeln!(out, "  [VERDEF] {version}: {detail}");
        }
        Violation::IncompatibleExportChange { symbol, detail } => {
            let _ = writeln!(out, "  [EXPORT] {symbol}: {detail}");
        }
    }
}

fn write_diff_regression_text(out: &mut String, indent: &str, reg: &DiffRegression) {
    match reg {
        DiffRegression::AddedNeeded { library } => {
            let _ = writeln!(out, "{indent}[NEEDED] added DT_NEEDED library: {library}");
        }
        DiffRegression::VersionBumped {
            family,
            baseline_max,
            candidate_max,
            library,
            raw_tag,
            symbols,
        } => {
            let prev = baseline_max
                .as_ref()
                .map_or_else(|| "none".to_string(), ToString::to_string);
            let _ = writeln!(
                out,
                "{indent}[VERSION] {family} floor increased ({prev} -> {candidate_max}): {raw_tag} ({library}, {} symbol(s)):",
                symbols.len()
            );
            if symbols.is_empty() {
                let _ = writeln!(
                    out,
                    "{indent}  - (referenced in .gnu.version_r with no undefined .dynsym symbols)"
                );
            } else {
                for sym in symbols {
                    let _ = writeln!(out, "{indent}  - {}", format_symbol_entry(sym, raw_tag));
                }
            }
        }
        DiffRegression::AddedAbiTag {
            library,
            tag,
            symbols,
        } => {
            let _ = writeln!(
                out,
                "{indent}[ABI-TAG] added ABI tag {tag} ({library}, {} symbol(s))",
                symbols.len()
            );
            for sym in symbols {
                let _ = writeln!(out, "{indent}  - {}", format_symbol_entry(sym, tag));
            }
        }
        DiffRegression::AddedRpath { kind, value } => {
            let _ = writeln!(out, "{indent}[RPATH] added {kind}: {value}");
        }
        DiffRegression::HardeningRegressed {
            control,
            baseline,
            candidate,
        } => {
            let _ = writeln!(
                out,
                "{indent}[HARDENING] {control} regressed ({baseline} -> {candidate})"
            );
        }
        DiffRegression::InterpreterChanged {
            baseline,
            candidate,
        } => {
            let prev = baseline.as_deref().unwrap_or("none");
            let next = candidate.as_deref().unwrap_or("none");
            let _ = writeln!(out, "{indent}[INTERP] PT_INTERP changed ({prev} -> {next})");
        }
        DiffRegression::X86IsaNoteBumped { before, after } => {
            let prev = before.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
            let _ = writeln!(
                out,
                "{indent}[ISA] GNU_PROPERTY_X86_ISA_1_NEEDED level increased ({prev} -> x86-64-v{after})"
            );
        }
        DiffRegression::RemovedExportedSymbol { symbol } => {
            let _ = writeln!(out, "{indent}[EXPORT] removed exported symbol: {symbol}");
        }
        DiffRegression::ExportedVersionDefChanged { version, detail } => {
            let _ = writeln!(out, "{indent}[VERDEF] {version}: {detail}");
        }
        DiffRegression::IncompatibleExportChange { symbol, detail } => {
            let _ = writeln!(out, "{indent}[EXPORT] {symbol}: {detail}");
        }
    }
}

fn write_diff_improvements_text(out: &mut String, indent: &str, imp: &DiffImprovements) {
    for lib in &imp.removed_needed {
        let _ = writeln!(out, "{indent}[NEEDED] removed DT_NEEDED library: {lib}");
    }
    for (family, old_v, new_v) in &imp.lowered_versions {
        let next = new_v
            .as_ref()
            .map_or_else(|| "none".to_string(), ToString::to_string);
        let _ = writeln!(
            out,
            "{indent}[VERSION] {family} floor lowered ({old_v} -> {next})"
        );
    }
    for (library, tag) in &imp.removed_abi_tags {
        let _ = writeln!(out, "{indent}[ABI-TAG] removed ABI tag {tag} ({library})");
    }
    for (kind, value) in &imp.removed_rpath {
        let _ = writeln!(out, "{indent}[RPATH] removed {kind}: {value}");
    }
    for (control, before, after) in &imp.hardening_improved {
        let _ = writeln!(
            out,
            "{indent}[HARDENING] {control} improved ({before} -> {after})"
        );
    }
    if let Some((before, after)) = imp.lowered_x86_isa_note {
        let next = after.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
        let _ = writeln!(
            out,
            "{indent}[ISA] GNU_PROPERTY_X86_ISA_1_NEEDED level lowered (x86-64-v{before} -> {next})"
        );
    }
    for ver in &imp.added_verdefs {
        let _ = writeln!(out, "{indent}[VERDEF] added version definition: {ver}");
    }
    for sym in &imp.added_exports {
        let _ = writeln!(out, "{indent}[EXPORT] added exported symbol: {sym}");
    }
}

pub(crate) fn diff_improvement_count(imp: &DiffImprovements) -> usize {
    imp.removed_needed.len()
        + imp.lowered_versions.len()
        + imp.removed_abi_tags.len()
        + imp.removed_rpath.len()
        + imp.hardening_improved.len()
        + usize::from(imp.lowered_x86_isa_note.is_some())
        + imp.added_verdefs.len()
        + imp.added_exports.len()
}

fn render_diff_text(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "bincompat diff: {baseline_label} -> {candidate_label}");

    if diff.passed {
        let _ = writeln!(out, "Diff Status: PASS (regressions: 0)");
    } else {
        let _ = writeln!(
            out,
            "Diff Status: FAIL (regressions: {})",
            diff.regressions.len()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "Regressions:");
        for reg in &diff.regressions {
            write_diff_regression_text(&mut out, "  ", reg);
        }
    }

    if !diff.improvements.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Improvements:");
        write_diff_improvements_text(&mut out, "  ", &diff.improvements);
    }

    out
}

fn render_scan_markdown_with_limit(
    path_label: &str,
    analysis: &BinaryAnalysis,
    symbol_limit: usize,
) -> String {
    let mut out = String::new();
    let endian = endian_label(analysis.endianness);
    let _ = writeln!(out, "## bincompat scan: {}", md_code(path_label));
    let _ = writeln!(out);
    let _ = writeln!(out, "| Property | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(
        out,
        "| ELF | {} ({}, ELF64-{}) |",
        analysis.elf_type, analysis.machine, endian
    );
    let _ = writeln!(
        out,
        "| Linking | {} |",
        if analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        }
    );
    let _ = writeln!(
        out,
        "| Hardening | PIE=`{}`, RELRO=`{}`, NX=`{}`, canary=`{}` |",
        analysis.hardening.pie.as_str(),
        analysis.hardening.relro.as_str(),
        analysis.hardening.nx.as_str(),
        canary_label(analysis.hardening.stack_canary)
    );
    let fortify_md = if analysis.fortified_symbols.is_empty() {
        "none".to_string()
    } else {
        format!(
            "present ({}: {})",
            analysis.fortified_symbols.len(),
            md_code(&format_name_preview(
                &analysis.fortified_symbols,
                symbol_limit
            ))
        )
    };
    let _ = writeln!(out, "| Fortify | {fortify_md} |");
    if let Some(gnu_props) = gnu_properties_label(&analysis.gnu_properties) {
        let _ = writeln!(out, "| GNU Property | {} |", md_code(&gnu_props));
    }
    if let Some(interp) = &analysis.interpreter {
        let _ = writeln!(out, "| Interpreter | {} |", md_code(interp));
    }
    if let Some(soname) = &analysis.soname {
        let _ = writeln!(out, "| SONAME | {} |", md_code(soname));
    }
    if let Some(rpath) = &analysis.rpath {
        let _ = writeln!(out, "| DT_RPATH | {} |", md_code(rpath));
    }
    if let Some(runpath) = &analysis.runpath {
        let _ = writeln!(out, "| DT_RUNPATH | {} |", md_code(runpath));
    }
    let needed = if analysis.needed.is_empty() {
        "(none)".to_string()
    } else {
        analysis
            .needed
            .iter()
            .map(|n| md_code(n))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(out, "| DT_NEEDED | {needed} |");

    let max_vers = if analysis.max_versions.is_empty() {
        "(none)".to_string()
    } else {
        analysis
            .max_versions
            .iter()
            .map(|(k, v)| md_code(&format!("{k}_{v}")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(out, "| Max Versions | {max_vers} |");

    if !analysis.abi_tags.is_empty() {
        let tags = analysis
            .abi_tags
            .iter()
            .map(|t| format!("{} ({})", md_code(&t.tag), md_code(&t.library)))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "| ABI Tags | {tags} |");
    }
    if analysis.has_dt_relr {
        let _ = writeln!(out, "| DT_RELR | present (`SHT_DYNAMIC`) |");
    }
    if analysis.has_textrel {
        let _ = writeln!(out, "| Textrel | present (`DT_TEXTREL`/`DF_TEXTREL`) |");
    }

    let matrix = evaluate_distro_matrix(analysis);
    let _ = writeln!(out);
    let _ = writeln!(out, "### Distro Compatibility");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Target | glibc | libstdc++ | Status |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for entry in &matrix {
        let status = if entry.compatible {
            "OK".to_string()
        } else {
            format!("FAIL ({})", md_escape(&entry.reasons.join("; ")))
        };
        let _ = writeln!(
            out,
            "| {} ({}) | {} | {} | {} |",
            md_escape(entry.baseline.display_name),
            md_code(entry.baseline.id),
            entry.baseline.glibc,
            entry.baseline.glibcxx,
            status
        );
    }

    if !analysis.requirements.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Symbol Version Requirements");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Library | Version | Count | Symbols |");
        let _ = writeln!(out, "| --- | --- | ---: | --- |");
        for req in &analysis.requirements {
            let preview = format_symbol_preview(&req.symbols, symbol_limit);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                md_code(&req.library),
                md_code(&req.raw_tag),
                req.symbols.len(),
                md_code(&preview)
            );
        }
    }

    out
}

fn render_check_markdown_with_limit(
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let mut out = render_scan_markdown_with_limit(path_label, analysis, symbol_limit);
    let rules = policy_rule_labels(policy);
    let rules_str = if rules.is_empty() {
        "(none)".to_string()
    } else {
        rules
            .iter()
            .map(|r| md_code(r))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let _ = writeln!(out);
    if eval.passed {
        let _ = writeln!(out, "### Policy Status: PASS");
        let _ = writeln!(out);
        let _ = writeln!(out, "Rules: {rules_str}");
    } else {
        let _ = writeln!(
            out,
            "### Policy Status: FAIL ({} violation(s))",
            eval.violations.len()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "Rules: {rules_str}");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Rule | Detail |");
        let _ = writeln!(out, "| --- | --- |");
        for violation in &eval.violations {
            let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
            let _ = writeln!(out, "| `{rule_id}` | {} |", md_escape(&msg));
        }
    }

    if !eval.suppressed_symbols.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "### Suppressed Symbols ({})",
            eval.suppressed_symbols.len()
        );
        let _ = writeln!(out);
        for sym in &eval.suppressed_symbols {
            let _ = writeln!(out, "- {}", md_code(sym));
        }
    }
    out
}

fn render_diff_markdown(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## bincompat diff: {} -> {}",
        md_code(baseline_label),
        md_code(candidate_label)
    );
    let _ = writeln!(out);
    if diff.passed {
        let _ = writeln!(out, "Status: **PASS** (0 regressions)");
    } else {
        let _ = writeln!(
            out,
            "Status: **FAIL** ({} regression(s))",
            diff.regressions.len()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "### Regressions");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Rule | Detail |");
        let _ = writeln!(out, "| --- | --- |");
        for reg in &diff.regressions {
            let (rule_id, msg) = regression_summary(reg);
            let _ = writeln!(out, "| `{rule_id}` | {} |", md_escape(&msg));
        }
    }

    if !diff.improvements.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Improvements");
        let _ = writeln!(out);
        for lib in &diff.improvements.removed_needed {
            let _ = writeln!(out, "- Removed `DT_NEEDED`: {}", md_code(lib));
        }
        for (family, old_v, new_v) in &diff.improvements.lowered_versions {
            let next = new_v
                .as_ref()
                .map_or_else(|| "none".to_string(), ToString::to_string);
            let _ = writeln!(
                out,
                "- Lowered {} floor: `{old_v}` -> `{next}`",
                md_code(family)
            );
        }
        for (library, tag) in &diff.improvements.removed_abi_tags {
            let _ = writeln!(
                out,
                "- Removed ABI tag {} ({})",
                md_code(tag),
                md_code(library)
            );
        }
        for (kind, value) in &diff.improvements.removed_rpath {
            let _ = writeln!(out, "- Removed {}: {}", md_code(kind), md_code(value));
        }
        for (control, before, after) in &diff.improvements.hardening_improved {
            let _ = writeln!(
                out,
                "- Hardening {} improved: {} -> {}",
                md_code(control),
                md_code(before),
                md_code(after)
            );
        }
        if let Some((before, after)) = diff.improvements.lowered_x86_isa_note {
            let next = after.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
            let _ = writeln!(
                out,
                "- Lowered `GNU_PROPERTY_X86_ISA_1_NEEDED` level: `x86-64-v{before}` -> `{next}`"
            );
        }
        for ver in &diff.improvements.added_verdefs {
            let _ = writeln!(out, "- Added version definition: {}", md_code(ver));
        }
        for sym in &diff.improvements.added_exports {
            let _ = writeln!(out, "- Added exported symbol: {}", md_code(sym));
        }
    }

    out
}

fn render_scan_json(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let matrix = evaluate_distro_matrix(analysis);
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "schema_version", "1", true);
    push_json_kv_str(&mut out, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut out, 2, "command", "scan", true);
    push_json_kv_str(&mut out, 2, "path", path_label, true);
    push_json_analysis_fields(&mut out, 2, analysis, &matrix, false);
    out.push_str("}\n");
    out
}

fn render_check_json_with_limit(
    path_label: &str,
    analysis: &BinaryAnalysis,
    policy: &Policy,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let matrix = evaluate_distro_matrix(analysis);
    let rules = policy_rule_labels(policy);
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "schema_version", "1", true);
    push_json_kv_str(&mut out, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut out, 2, "command", "check", true);
    push_json_kv_str(&mut out, 2, "path", path_label, true);
    let _ = writeln!(out, "  \"passed\": {},", eval.passed);
    push_json_str_array_field(&mut out, 2, "rules", &rules, true);

    out.push_str("  \"violations\": [");
    if eval.violations.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, violation) in eval.violations.iter().enumerate() {
            let comma = if i + 1 < eval.violations.len() {
                ","
            } else {
                ""
            };
            push_json_violation(&mut out, 4, violation, symbol_limit, comma);
        }
        out.push_str("  ],\n");
    }
    push_json_str_array_field(
        &mut out,
        2,
        "suppressed_symbols",
        &eval.suppressed_symbols,
        true,
    );
    if policy.check_baseline.is_some() || eval.suppressed_baseline_violations > 0 {
        let _ = writeln!(
            out,
            "  \"suppressed_baseline_violations\": {},",
            eval.suppressed_baseline_violations
        );
    }

    push_json_analysis_fields(&mut out, 2, analysis, &matrix, false);
    out.push_str("}\n");
    out
}

fn render_diff_json(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "schema_version", "1", true);
    push_json_kv_str(&mut out, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut out, 2, "command", "diff", true);
    push_json_kv_str(&mut out, 2, "baseline", baseline_label, true);
    push_json_kv_str(&mut out, 2, "candidate", candidate_label, true);
    let _ = writeln!(out, "  \"passed\": {},", diff.passed);

    out.push_str("  \"regressions\": [");
    if diff.regressions.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, reg) in diff.regressions.iter().enumerate() {
            let comma = if i + 1 < diff.regressions.len() {
                ","
            } else {
                ""
            };
            push_json_regression(&mut out, 4, reg, comma);
        }
        out.push_str("  ],\n");
    }

    push_json_diff_improvements(&mut out, 2, &diff.improvements);
    out.push_str("}\n");
    out
}

fn push_json_diff_improvements(out: &mut String, indent: usize, imp: &DiffImprovements) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    let item_pad = " ".repeat(indent + 4);
    let _ = writeln!(out, "{pad}\"improvements\": {{");
    push_json_str_array_field(out, indent + 2, "removed_needed", &imp.removed_needed, true);

    let _ = write!(out, "{inner}\"lowered_versions\": [");
    if imp.lowered_versions.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (fam, old_v, new_v)) in imp.lowered_versions.iter().enumerate() {
            let comma = if i + 1 < imp.lowered_versions.len() {
                ","
            } else {
                ""
            };
            let next = new_v
                .as_ref()
                .map_or_else(|| "null".to_string(), |v| json_str(&v.to_string()));
            let _ = writeln!(
                out,
                "{item_pad}{{\"family\": {}, \"baseline\": {}, \"candidate\": {}}}{comma}",
                json_str(fam),
                json_str(&old_v.to_string()),
                next
            );
        }
        let _ = writeln!(out, "{inner}],");
    }

    let _ = write!(out, "{inner}\"removed_abi_tags\": [");
    if imp.removed_abi_tags.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (lib, tag)) in imp.removed_abi_tags.iter().enumerate() {
            let comma = if i + 1 < imp.removed_abi_tags.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{item_pad}{{\"library\": {}, \"tag\": {}}}{comma}",
                json_str(lib),
                json_str(tag)
            );
        }
        let _ = writeln!(out, "{inner}],");
    }

    let _ = write!(out, "{inner}\"removed_rpath\": [");
    if imp.removed_rpath.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (kind, val)) in imp.removed_rpath.iter().enumerate() {
            let comma = if i + 1 < imp.removed_rpath.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{item_pad}{{\"kind\": {}, \"value\": {}}}{comma}",
                json_str(kind),
                json_str(val)
            );
        }
        let _ = writeln!(out, "{inner}],");
    }

    let _ = write!(out, "{inner}\"hardening_improved\": [");
    if imp.hardening_improved.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (ctrl, before, after)) in imp.hardening_improved.iter().enumerate() {
            let comma = if i + 1 < imp.hardening_improved.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{item_pad}{{\"control\": {}, \"baseline\": {}, \"candidate\": {}}}{comma}",
                json_str(ctrl),
                json_str(before),
                json_str(after)
            );
        }
        let _ = writeln!(out, "{inner}],");
    }

    match imp.lowered_x86_isa_note {
        Some((before, after)) => {
            let next = after.map_or_else(|| "null".to_string(), |v| v.to_string());
            let _ = writeln!(
                out,
                "{inner}\"lowered_x86_isa_note\": {{\"baseline\": {before}, \"candidate\": {next}}},"
            );
        }
        None => {
            let _ = writeln!(out, "{inner}\"lowered_x86_isa_note\": null,");
        }
    }
    push_json_str_array_field(out, indent + 2, "added_verdefs", &imp.added_verdefs, true);
    push_json_str_array_field(out, indent + 2, "added_exports", &imp.added_exports, false);

    let _ = writeln!(out, "{pad}}}");
}

fn distro_json_prefixes() -> &'static [String] {
    static PREFIXES: OnceLock<Vec<String>> = OnceLock::new();
    PREFIXES.get_or_init(|| {
        DISTRO_BASELINES
            .iter()
            .map(|b| {
                let mut s = String::with_capacity(128);
                s.push_str("{\"id\": ");
                push_json_str(&mut s, b.id);
                s.push_str(", \"name\": ");
                push_json_str(&mut s, b.display_name);
                s.push_str(", \"glibc\": ");
                push_json_str(&mut s, b.glibc);
                s.push_str(", \"glibcxx\": ");
                push_json_str(&mut s, b.glibcxx);
                s.push_str(", \"compatible\": ");
                s
            })
            .collect()
    })
}

fn push_json_analysis_fields(
    out: &mut String,
    indent: usize,
    analysis: &BinaryAnalysis,
    matrix: &[DistroCompatibility],
    trailing_comma: bool,
) {
    push_json_kv_str(out, indent, "elf_type", &analysis.elf_type, true);
    push_json_kv_str(out, indent, "machine", &analysis.machine, true);
    push_json_kv_str(
        out,
        indent,
        "endianness",
        endian_label(analysis.endianness),
        true,
    );
    push_indent(out, indent);
    out.push_str("\"is_dynamic\": ");
    push_json_bool(out, analysis.is_dynamic);
    out.push_str(",\n");
    push_indent(out, indent);
    out.push_str("\"has_dt_relr\": ");
    push_json_bool(out, analysis.has_dt_relr);
    out.push_str(",\n");
    push_indent(out, indent);
    out.push_str("\"has_textrel\": ");
    push_json_bool(out, analysis.has_textrel);
    out.push_str(",\n");
    push_json_kv_opt_str(
        out,
        indent,
        "interpreter",
        analysis.interpreter.as_deref(),
        true,
    );
    push_json_kv_opt_str(out, indent, "soname", analysis.soname.as_deref(), true);
    push_json_kv_opt_str(out, indent, "rpath", analysis.rpath.as_deref(), true);
    push_json_kv_opt_str(out, indent, "runpath", analysis.runpath.as_deref(), true);
    push_json_str_array_field(out, indent, "needed", &analysis.needed, true);

    push_indent(out, indent);
    out.push_str("\"hardening\": {\"pie\": ");
    push_json_str(out, analysis.hardening.pie.as_str());
    out.push_str(", \"relro\": ");
    push_json_str(out, analysis.hardening.relro.as_str());
    out.push_str(", \"nx\": ");
    push_json_str(out, analysis.hardening.nx.as_str());
    out.push_str(", \"stack_canary\": ");
    push_json_bool(out, analysis.hardening.stack_canary);
    out.push_str("},\n");

    push_indent(out, indent);
    out.push_str("\"has_fortify_symbols\": ");
    push_json_bool(out, analysis.has_fortify_symbols());
    out.push_str(",\n");
    push_json_str_array_field(
        out,
        indent,
        "fortified_symbols",
        &analysis.fortified_symbols,
        true,
    );

    push_indent(out, indent);
    out.push_str("\"gnu_properties\": {\"cet_ibt\": ");
    push_json_bool(out, analysis.gnu_properties.cet_ibt);
    out.push_str(", \"cet_shstk\": ");
    push_json_bool(out, analysis.gnu_properties.cet_shstk);
    out.push_str(", \"aarch64_bti\": ");
    push_json_bool(out, analysis.gnu_properties.aarch64_bti);
    out.push_str(", \"aarch64_pac\": ");
    push_json_bool(out, analysis.gnu_properties.aarch64_pac);
    out.push_str(", \"x86_isa_needed\": ");
    match analysis.gnu_properties.x86_isa_needed {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
    out.push_str(", \"x86_isa_level\": ");
    match analysis.gnu_properties.x86_isa_level() {
        Some(lvl) => {
            let _ = write!(out, "{lvl}");
        }
        None => out.push_str("null"),
    }
    out.push_str("},\n");

    push_indent(out, indent);
    out.push_str("\"max_versions\": {");
    for (i, (fam, ver)) in analysis.max_versions.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(out, fam);
        out.push_str(": \"");
        let _ = write!(out, "{ver}");
        out.push('"');
    }
    out.push_str("},\n");

    push_indent(out, indent);
    out.push_str("\"abi_tags\": [");
    if analysis.abi_tags.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, tag) in analysis.abi_tags.iter().enumerate() {
            push_indent(out, indent + 2);
            out.push_str("{\"library\": ");
            push_json_str(out, &tag.library);
            out.push_str(", \"tag\": ");
            push_json_str(out, &tag.tag);
            out.push_str(", \"symbol_count\": ");
            let _ = write!(out, "{}", tag.symbol_count);
            out.push('}');
            if i + 1 < analysis.abi_tags.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }

    push_indent(out, indent);
    out.push_str("\"requirements\": [");
    if analysis.requirements.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, req) in analysis.requirements.iter().enumerate() {
            push_indent(out, indent + 2);
            out.push_str("{\"library\": ");
            push_json_str(out, &req.library);
            out.push_str(", \"raw_tag\": ");
            push_json_str(out, &req.raw_tag);
            out.push_str(", \"symbols\": [");
            push_json_symbols_inline(out, &req.symbols);
            out.push_str("]}");
            if i + 1 < analysis.requirements.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }

    if !analysis.verdefs.is_empty() {
        push_indent(out, indent);
        out.push_str("\"verdefs\": [\n");
        for (i, vd) in analysis.verdefs.iter().enumerate() {
            push_indent(out, indent + 2);
            let _ = write!(out, "{{\"index\": {}, \"name\": ", vd.index);
            push_json_str(out, &vd.name);
            out.push_str(", \"parents\": [");
            for (pi, parent) in vd.parents.iter().enumerate() {
                if pi > 0 {
                    out.push_str(", ");
                }
                push_json_str(out, parent);
            }
            out.push_str("], \"is_base\": ");
            push_json_bool(out, vd.is_base);
            out.push_str(", \"is_weak\": ");
            push_json_bool(out, vd.is_weak);
            let _ = write!(out, ", \"hash\": {}}}", vd.hash);
            if i + 1 < analysis.verdefs.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }

    if !analysis.exported_symbols.is_empty() {
        push_indent(out, indent);
        out.push_str("\"exported_symbols\": [\n");
        for (i, sym) in analysis.exported_symbols.iter().enumerate() {
            push_indent(out, indent + 2);
            out.push_str("{\"name\": ");
            push_json_str(out, &sym.name);
            out.push_str(", \"qualified_name\": ");
            push_json_str(out, &sym.qualified_name());
            out.push_str(", \"version\": ");
            match &sym.version {
                Some(v) => push_json_str(out, v),
                None => out.push_str("null"),
            }
            out.push_str(", \"is_default_version\": ");
            push_json_bool(out, sym.is_default_version);
            out.push_str(", \"type\": ");
            push_json_str(out, &sym.sym_type.to_string());
            out.push_str(", \"binding\": ");
            push_json_str(out, sym.binding.as_str());
            out.push_str(", \"visibility\": ");
            push_json_str(out, sym.visibility.as_str());
            let _ = write!(out, ", \"size\": {}}}", sym.size);
            if i + 1 < analysis.exported_symbols.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }

    push_indent(out, indent);
    out.push_str("\"distro_compatibility\": [");
    if matrix.is_empty() {
        out.push(']');
        if trailing_comma {
            out.push(',');
        }
        out.push('\n');
    } else {
        let prefixes = distro_json_prefixes();
        out.push('\n');
        for (i, entry) in matrix.iter().enumerate() {
            push_indent(out, indent + 2);
            if let Some(prefix) = prefixes.get(i).filter(|_| {
                DISTRO_BASELINES
                    .get(i)
                    .map(|b| b.id == entry.baseline.id)
                    .unwrap_or(false)
            }) {
                out.push_str(prefix);
            } else {
                out.push_str("{\"id\": ");
                push_json_str(out, entry.baseline.id);
                out.push_str(", \"name\": ");
                push_json_str(out, entry.baseline.display_name);
                out.push_str(", \"glibc\": ");
                push_json_str(out, entry.baseline.glibc);
                out.push_str(", \"glibcxx\": ");
                push_json_str(out, entry.baseline.glibcxx);
                out.push_str(", \"compatible\": ");
            }
            push_json_bool(out, entry.compatible);
            out.push_str(", \"reasons\": [");
            for (ri, reason) in entry.reasons.iter().enumerate() {
                if ri > 0 {
                    out.push_str(", ");
                }
                push_json_str(out, reason);
            }
            out.push_str("]}");
            if i + 1 < matrix.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent);
        out.push(']');
        if trailing_comma {
            out.push(',');
        }
        out.push('\n');
    }
}

fn push_json_violation(
    out: &mut String,
    indent: usize,
    violation: &Violation,
    symbol_limit: usize,
    comma: &str,
) {
    let pad = " ".repeat(indent);
    let (rule_id, message) = violation_summary_with_limit(violation, symbol_limit);
    match violation {
        Violation::VersionExceeded {
            library,
            family,
            raw_tag,
            required,
            max_allowed,
            symbols,
        } => {
            let _ = write!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"version_exceeded\", \"library\": {}, \"family\": {}, \"raw_tag\": {}, \"required\": {}, \"max_allowed\": {}, \"message\": {}, \"symbols\": [",
                json_str(rule_id),
                json_str(library),
                json_str(family),
                json_str(raw_tag),
                json_str(&required.to_string()),
                json_str(&max_allowed.to_string()),
                json_str(&message)
            );
            push_json_symbols_inline(out, symbols);
            let _ = writeln!(out, "]}}{comma}");
        }
        Violation::ForbiddenAbiTag {
            library,
            tag,
            symbols,
        } => {
            let _ = write!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"forbidden_abi_tag\", \"library\": {}, \"tag\": {}, \"message\": {}, \"symbols\": [",
                json_str(rule_id),
                json_str(library),
                json_str(tag),
                json_str(&message)
            );
            push_json_symbols_inline(out, symbols);
            let _ = writeln!(out, "]}}{comma}");
        }
        Violation::ForbiddenRpath { kind, value } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"forbidden_rpath\", \"entry\": {}, \"value\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(kind),
                json_str(value),
                json_str(&message)
            );
        }
        Violation::MissingPie { actual } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_pie\", \"actual\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(actual.as_str()),
                json_str(&message)
            );
        }
        Violation::InsufficientRelro { actual, required } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"insufficient_relro\", \"actual\": {}, \"required\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(actual.as_str()),
                json_str(required.as_str()),
                json_str(&message)
            );
        }
        Violation::MissingNx { actual } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_nx\", \"actual\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(actual.as_str()),
                json_str(&message)
            );
        }
        Violation::MissingStackCanary => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_stack_canary\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::IncompatibleLibc {
            detected,
            expected,
            detail,
        } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"incompatible_libc\", \"detected\": {}, \"expected\": {}, \"detail\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(detected),
                json_str(expected),
                json_str(detail),
                json_str(&message)
            );
        }
        Violation::ForbiddenNeeded { library } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"forbidden_needed\", \"library\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(library),
                json_str(&message)
            );
        }
        Violation::DisallowedNeeded { library } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"disallowed_needed\", \"library\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(library),
                json_str(&message)
            );
        }
        Violation::MissingFortify => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_fortify\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::ForbiddenTextrel => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"forbidden_textrel\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::MissingCet => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_cet\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::MissingBti => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_bti\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::MissingPac => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"missing_pac\", \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::X86IsaNoteExceeded { found, max } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"x86_isa_note_exceeded\", \"found\": {found}, \"max\": {max}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        Violation::RemovedExportedSymbol { symbol } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"removed_exported_symbol\", \"symbol\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(symbol),
                json_str(&message)
            );
        }
        Violation::ExportedVersionDefChanged { version, detail } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"exported_version_def_changed\", \"version\": {}, \"detail\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(version),
                json_str(detail),
                json_str(&message)
            );
        }
        Violation::IncompatibleExportChange { symbol, detail } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"incompatible_export_change\", \"symbol\": {}, \"detail\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(symbol),
                json_str(detail),
                json_str(&message)
            );
        }
    }
}

fn push_json_regression(out: &mut String, indent: usize, reg: &DiffRegression, comma: &str) {
    let pad = " ".repeat(indent);
    let (rule_id, message) = regression_summary(reg);
    match reg {
        DiffRegression::AddedNeeded { library } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"added_needed\", \"library\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(library),
                json_str(&message)
            );
        }
        DiffRegression::VersionBumped {
            family,
            baseline_max,
            candidate_max,
            library,
            raw_tag,
            symbols,
        } => {
            let base_json = baseline_max
                .as_ref()
                .map_or_else(|| "null".to_string(), |v| json_str(&v.to_string()));
            let _ = write!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"version_bumped\", \"family\": {}, \"baseline_max\": {}, \"candidate_max\": {}, \"library\": {}, \"raw_tag\": {}, \"message\": {}, \"symbols\": [",
                json_str(rule_id),
                json_str(family),
                base_json,
                json_str(&candidate_max.to_string()),
                json_str(library),
                json_str(raw_tag),
                json_str(&message)
            );
            push_json_symbols_inline(out, symbols);
            let _ = writeln!(out, "]}}{comma}");
        }
        DiffRegression::AddedAbiTag {
            library,
            tag,
            symbols,
        } => {
            let _ = write!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"added_abi_tag\", \"library\": {}, \"tag\": {}, \"message\": {}, \"symbols\": [",
                json_str(rule_id),
                json_str(library),
                json_str(tag),
                json_str(&message)
            );
            push_json_symbols_inline(out, symbols);
            let _ = writeln!(out, "]}}{comma}");
        }
        DiffRegression::AddedRpath { kind, value } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"added_rpath\", \"entry\": {}, \"value\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(kind),
                json_str(value),
                json_str(&message)
            );
        }
        DiffRegression::HardeningRegressed {
            control,
            baseline,
            candidate,
        } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"hardening_regressed\", \"control\": {}, \"baseline\": {}, \"candidate\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(control),
                json_str(baseline),
                json_str(candidate),
                json_str(&message)
            );
        }
        DiffRegression::InterpreterChanged {
            baseline,
            candidate,
        } => {
            let base_json = baseline
                .as_deref()
                .map_or_else(|| "null".to_string(), json_str);
            let cand_json = candidate
                .as_deref()
                .map_or_else(|| "null".to_string(), json_str);
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"interpreter_changed\", \"baseline\": {base_json}, \"candidate\": {cand_json}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        DiffRegression::X86IsaNoteBumped { before, after } => {
            let before_json = before.map_or_else(|| "null".to_string(), |v| v.to_string());
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"x86_isa_note_bumped\", \"before\": {before_json}, \"after\": {after}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(&message)
            );
        }
        DiffRegression::RemovedExportedSymbol { symbol } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"removed_exported_symbol\", \"symbol\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(symbol),
                json_str(&message)
            );
        }
        DiffRegression::ExportedVersionDefChanged { version, detail } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"exported_version_def_changed\", \"version\": {}, \"detail\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(version),
                json_str(detail),
                json_str(&message)
            );
        }
        DiffRegression::IncompatibleExportChange { symbol, detail } => {
            let _ = writeln!(
                out,
                "{pad}{{\"rule_id\": {}, \"kind\": \"incompatible_export_change\", \"symbol\": {}, \"detail\": {}, \"message\": {}}}{comma}",
                json_str(rule_id),
                json_str(symbol),
                json_str(detail),
                json_str(&message)
            );
        }
    }
}

fn push_json_symbols_inline(out: &mut String, symbols: &[AttributedSymbol]) {
    for (i, sym) in symbols.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"name\": ");
        push_json_str(out, &sym.name);
        out.push_str(", \"weak\": ");
        push_json_bool(out, sym.is_weak);
        out.push_str(", \"hidden\": ");
        push_json_bool(out, sym.is_hidden);
        out.push('}');
    }
}

struct SarifRule {
    id: &'static str,
    name: &'static str,
    short_description: &'static str,
}

const CHECK_SARIF_RULES: &[SarifRule] = &[
    SarifRule {
        id: "BC001",
        name: "SymbolVersionExceeded",
        short_description: "Binary imports a versioned symbol newer than the configured floor.",
    },
    SarifRule {
        id: "BC002",
        name: "ForbiddenAbiTag",
        short_description: "Binary requires a forbidden linker ABI tag in .gnu.version_r.",
    },
    SarifRule {
        id: "BC003",
        name: "ForbiddenRpath",
        short_description: "Binary contains a forbidden DT_RPATH or DT_RUNPATH entry.",
    },
    SarifRule {
        id: "BC004",
        name: "MissingPie",
        short_description: "Binary is not compiled as a position-independent executable or DSO.",
    },
    SarifRule {
        id: "BC005",
        name: "InsufficientRelro",
        short_description: "Binary does not meet the required RELRO protection level.",
    },
    SarifRule {
        id: "BC006",
        name: "MissingNx",
        short_description: "Binary lacks a non-executable PT_GNU_STACK segment.",
    },
    SarifRule {
        id: "BC007",
        name: "MissingStackCanary",
        short_description: "Binary has no stack canary symbol reference.",
    },
    SarifRule {
        id: "BC008",
        name: "IncompatibleLibc",
        short_description: "Binary dynamically links against a C library incompatible with the target distribution.",
    },
    SarifRule {
        id: "BC009",
        name: "ForbiddenNeededLibrary",
        short_description: "Binary declares a forbidden DT_NEEDED shared library dependency.",
    },
    SarifRule {
        id: "BC010",
        name: "DisallowedNeededLibrary",
        short_description: "Binary declares a DT_NEEDED shared library outside the configured allowlist.",
    },
    SarifRule {
        id: "BC011",
        name: "MissingFortify",
        short_description: "Dynamic glibc binary imports no _FORTIFY_SOURCE __*_chk symbols.",
    },
    SarifRule {
        id: "BC012",
        name: "ForbiddenTextrel",
        short_description: "Binary contains text relocations (DT_TEXTREL or DF_TEXTREL), requiring writable executable code at load time.",
    },
    SarifRule {
        id: "BC013",
        name: "MissingCet",
        short_description: "x86-64 binary lacks Intel CET (IBT and SHSTK) GNU property flags.",
    },
    SarifRule {
        id: "BC014",
        name: "MissingBti",
        short_description: "AArch64 binary lacks ARM64 BTI GNU property flag.",
    },
    SarifRule {
        id: "BC015",
        name: "MissingPac",
        short_description: "AArch64 binary lacks ARM64 PAC GNU property flag.",
    },
    SarifRule {
        id: "BC016",
        name: "X86IsaNoteExceeded",
        short_description: "Binary GNU_PROPERTY_X86_ISA_1_NEEDED level exceeds the configured x86-64 ISA ceiling.",
    },
    SarifRule {
        id: "BC201",
        name: "RemovedExportedSymbol",
        short_description: "Candidate shared library removed a previously exported dynamic symbol.",
    },
    SarifRule {
        id: "BC202",
        name: "ExportedVersionDefChanged",
        short_description: "Candidate shared library removed a DT_VERDEF version definition or changed its parent inheritance.",
    },
    SarifRule {
        id: "BC203",
        name: "IncompatibleExportChange",
        short_description: "Candidate shared library changed an exported symbol type, visibility, or demoted a default @@VER version.",
    },
];

const DIFF_SARIF_RULES: &[SarifRule] = &[
    SarifRule {
        id: "BC101",
        name: "AddedNeededLibrary",
        short_description: "Candidate binary introduced a new DT_NEEDED shared library dependency.",
    },
    SarifRule {
        id: "BC102",
        name: "SymbolVersionBumped",
        short_description: "Candidate binary raised a required symbol version floor.",
    },
    SarifRule {
        id: "BC103",
        name: "AddedAbiTag",
        short_description: "Candidate binary introduced a new non-numeric ABI tag.",
    },
    SarifRule {
        id: "BC104",
        name: "AddedRpath",
        short_description: "Candidate binary introduced a DT_RPATH or DT_RUNPATH entry.",
    },
    SarifRule {
        id: "BC105",
        name: "HardeningRegressed",
        short_description: "Candidate binary weakened a binary hardening control.",
    },
    SarifRule {
        id: "BC106",
        name: "InterpreterChanged",
        short_description: "Candidate binary changed its PT_INTERP dynamic linker path.",
    },
    SarifRule {
        id: "BC107",
        name: "X86IsaNoteBumped",
        short_description: "Candidate binary raised its required GNU_PROPERTY_X86_ISA_1_NEEDED microarchitecture level.",
    },
    SarifRule {
        id: "BC201",
        name: "RemovedExportedSymbol",
        short_description: "Candidate shared library removed a previously exported dynamic symbol.",
    },
    SarifRule {
        id: "BC202",
        name: "ExportedVersionDefChanged",
        short_description: "Candidate shared library removed or altered an exported DT_VERDEF symbol version definition.",
    },
    SarifRule {
        id: "BC203",
        name: "IncompatibleExportChange",
        short_description: "Candidate shared library changed an exported symbol's type, visibility, or default version status.",
    },
];

fn render_scan_sarif(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let normalized_uri = normalize_sarif_uri(path_label);
    let isa_needed_json = analysis
        .gnu_properties
        .x86_isa_needed
        .map_or_else(|| "null".to_string(), |v| v.to_string());
    let isa_level_json = analysis
        .gnu_properties
        .x86_isa_level()
        .map_or_else(|| "null".to_string(), |lvl| lvl.to_string());
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "$schema", SARIF_SCHEMA_URI, true);
    push_json_kv_str(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    push_sarif_tool(&mut out, 6, &[]);
    out.push_str("      \"invocations\": [{\"executionSuccessful\": true}],\n");
    let _ = writeln!(
        out,
        "      \"artifacts\": [{{\"location\": {{\"uri\": {}}}}}],\n      \"results\": [],\n      \"properties\": {{\"command\": \"scan\", \"path\": {}, \"elf_type\": {}, \"machine\": {}, \"pie\": {}, \"relro\": {}, \"nx\": {}, \"stack_canary\": {}, \"has_dt_relr\": {}, \"has_textrel\": {}, \"has_fortify_symbols\": {}, \"gnu_properties\": {{\"cet_ibt\": {}, \"cet_shstk\": {}, \"aarch64_bti\": {}, \"aarch64_pac\": {}, \"x86_isa_needed\": {isa_needed_json}, \"x86_isa_level\": {isa_level_json}}}}}",
        json_str(&normalized_uri),
        json_str(path_label),
        json_str(&analysis.elf_type),
        json_str(&analysis.machine),
        json_str(analysis.hardening.pie.as_str()),
        json_str(analysis.hardening.relro.as_str()),
        json_str(analysis.hardening.nx.as_str()),
        analysis.hardening.stack_canary,
        analysis.has_dt_relr,
        analysis.has_textrel,
        analysis.has_fortify_symbols(),
        analysis.gnu_properties.cet_ibt,
        analysis.gnu_properties.cet_shstk,
        analysis.gnu_properties.aarch64_bti,
        analysis.gnu_properties.aarch64_pac
    );
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn render_check_sarif_with_limit(
    path_label: &str,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let items: Vec<(&'static str, String)> = eval
        .violations
        .iter()
        .map(|v| violation_summary_with_limit(v, symbol_limit))
        .collect();
    render_sarif_envelope(
        path_label,
        CHECK_SARIF_RULES,
        &items,
        None,
        &eval.suppressed_symbols,
    )
}

fn render_diff_sarif(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let items: Vec<(&'static str, String)> =
        diff.regressions.iter().map(regression_summary).collect();
    render_sarif_envelope(
        candidate_label,
        DIFF_SARIF_RULES,
        &items,
        Some(baseline_label),
        &[],
    )
}

fn render_sarif_envelope(
    artifact_uri: &str,
    rules: &[SarifRule],
    results: &[(&'static str, String)],
    baseline_label: Option<&str>,
    suppressed_symbols: &[String],
) -> String {
    let normalized_uri = normalize_sarif_uri(artifact_uri);
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "$schema", SARIF_SCHEMA_URI, true);
    push_json_kv_str(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    push_sarif_tool(&mut out, 6, rules);
    out.push_str("      \"invocations\": [{\"executionSuccessful\": true}],\n");
    let has_props = baseline_label.is_some() || !suppressed_symbols.is_empty();
    let results_comma = if has_props { "," } else { "" };
    out.push_str("      \"results\": [");
    if results.is_empty() {
        let _ = writeln!(out, "]{results_comma}");
    } else {
        out.push('\n');
        for (i, (rule_id, msg)) in results.iter().enumerate() {
            let rule_index = rules
                .iter()
                .position(|r| r.id == *rule_id)
                .expect("SARIF result ruleId must exist in tool.driver.rules");
            let comma = if i + 1 < results.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        {{\"ruleId\": {}, \"ruleIndex\": {rule_index}, \"level\": \"error\", \"message\": {{\"text\": {}}}, \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]}}{comma}",
                json_str(rule_id),
                json_str(msg),
                json_str(&normalized_uri)
            );
        }
        let _ = writeln!(out, "      ]{results_comma}");
    }
    if let Some(baseline) = baseline_label {
        let baseline_uri = normalize_sarif_uri(baseline);
        let _ = writeln!(
            out,
            "      \"properties\": {{\"command\": \"diff\", \"baseline\": {}, \"baselineUri\": {}, \"candidate\": {}}}",
            json_str(baseline),
            json_str(&baseline_uri),
            json_str(artifact_uri)
        );
    } else if !suppressed_symbols.is_empty() {
        let body = suppressed_symbols
            .iter()
            .map(|s| json_str(s))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "      \"properties\": {{\"command\": \"check\", \"suppressedSymbols\": [{body}]}}"
        );
    }
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn render_scan_github(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let mut out = String::new();
    let matrix = evaluate_distro_matrix(analysis);
    let ok_count = matrix.iter().filter(|entry| entry.compatible).count();
    let incompat: Vec<&str> = matrix
        .iter()
        .filter(|entry| !entry.compatible)
        .map(|entry| entry.baseline.id)
        .collect();
    let max_vers = if analysis.max_versions.is_empty() {
        "none".to_string()
    } else {
        analysis
            .max_versions
            .iter()
            .map(|(k, v)| format!("{k}_{v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let gnu_prop_suffix = gnu_properties_label(&analysis.gnu_properties)
        .map(|label| format!("; gnu-property={label}"))
        .unwrap_or_default();
    let summary = format!(
        "{} ({}, {}); PIE={}, RELRO={}, NX={}, canary={}, fortify={}{}{}; max-versions={}; distros={}/{} compatible",
        analysis.elf_type,
        analysis.machine,
        if analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        },
        analysis.hardening.pie.as_str(),
        analysis.hardening.relro.as_str(),
        analysis.hardening.nx.as_str(),
        canary_label(analysis.hardening.stack_canary),
        if analysis.has_fortify_symbols() {
            "present"
        } else {
            "none"
        },
        if analysis.has_textrel {
            ", textrel=present"
        } else {
            ""
        },
        gnu_prop_suffix,
        max_vers,
        ok_count,
        matrix.len()
    );
    let file_prop = github_escape_property(path_label);
    let _ = writeln!(
        out,
        "::notice file={file_prop},title={}::{}",
        github_escape_property("bincompat scan"),
        github_escape_data(&summary)
    );
    if analysis.has_textrel {
        let _ = writeln!(
            out,
            "::warning file={file_prop},title={}::{}",
            github_escape_property("bincompat text relocations"),
            github_escape_data("binary contains text relocations (DT_TEXTREL/DF_TEXTREL)")
        );
    }
    if !incompat.is_empty() {
        let _ = writeln!(
            out,
            "::warning file={file_prop},title={}::{}",
            github_escape_property("bincompat distro compatibility"),
            github_escape_data(&format!("incompatible with {}", incompat.join(", ")))
        );
    }
    out
}

fn render_check_github_with_limit(
    path_label: &str,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let mut out = String::new();
    let file_prop = github_escape_property(path_label);
    if eval.passed {
        let supp_suffix = if eval.suppressed_symbols.is_empty() {
            String::new()
        } else {
            format!(", {} suppressed symbol(s)", eval.suppressed_symbols.len())
        };
        let _ = writeln!(
            out,
            "::notice file={file_prop},title={}::{}",
            github_escape_property("bincompat check PASS"),
            github_escape_data(&format!(
                "PASS ({path_label}): 0 policy violations{supp_suffix}"
            ))
        );
        return out;
    }
    for violation in &eval.violations {
        let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
        let _ = writeln!(
            out,
            "::error file={file_prop},title={}::{}",
            github_escape_property(&format!("bincompat {rule_id}")),
            github_escape_data(&msg)
        );
    }
    out
}

fn render_diff_github(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let mut out = String::new();
    let file_prop = github_escape_property(candidate_label);
    if diff.passed {
        let _ = writeln!(
            out,
            "::notice file={file_prop},title={}::{}",
            github_escape_property("bincompat diff PASS"),
            github_escape_data(&format!(
                "PASS ({baseline_label} -> {candidate_label}): 0 regressions"
            ))
        );
        return out;
    }
    for reg in &diff.regressions {
        let (rule_id, msg) = regression_summary(reg);
        let _ = writeln!(
            out,
            "::error file={file_prop},title={}::{}",
            github_escape_property(&format!("bincompat {rule_id}")),
            github_escape_data(&msg)
        );
    }
    out
}

fn push_max_versions_short(out: &mut String, analysis: &BinaryAnalysis) {
    if analysis.max_versions.is_empty() {
        out.push_str("(none)");
    } else {
        for (i, (k, v)) in analysis.max_versions.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(k);
            out.push('_');
            let _ = write!(out, "{v}");
        }
    }
}

fn max_versions_short(analysis: &BinaryAnalysis) -> String {
    let mut out = String::with_capacity(if analysis.max_versions.is_empty() {
        6
    } else {
        analysis.max_versions.len() * 14
    });
    push_max_versions_short(&mut out, analysis);
    out
}

fn push_hardening_short(out: &mut String, analysis: &BinaryAnalysis) {
    out.push_str("PIE=");
    out.push_str(analysis.hardening.pie.as_str());
    out.push_str(", RELRO=");
    out.push_str(analysis.hardening.relro.as_str());
    out.push_str(", NX=");
    out.push_str(analysis.hardening.nx.as_str());
    out.push_str(", canary=");
    out.push_str(canary_label(analysis.hardening.stack_canary));
    if analysis.has_fortify_symbols() {
        out.push_str(", fortify=present");
    }
    if analysis.has_textrel {
        out.push_str(", textrel=present");
    }
    if let Some(gnu_props) = gnu_properties_label(&analysis.gnu_properties) {
        out.push_str(", ");
        out.push_str(&gnu_props);
    }
}

fn hardening_short(analysis: &BinaryAnalysis) -> String {
    let mut out = String::with_capacity(64);
    push_hardening_short(&mut out, analysis);
    out
}

fn render_batch_scan_text(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
    all_symbols: bool,
) -> String {
    let mut out = String::with_capacity(entries.len().saturating_mul(160) + 256);
    let excl_header = if excluded > 0 {
        format!(", excluded: {excluded}")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "bincompat scan (batch: {} binary/binaries, skipped non-ELF: {skipped_non_elf}{excl_header})",
        entries.len()
    );

    let path_width = entries
        .iter()
        .map(|e| e.path.len())
        .max()
        .unwrap_or(4)
        .max(20);
    let elf_labels: Vec<String> = entries
        .iter()
        .map(|e| format!("{} ({})", e.analysis.elf_type, e.analysis.machine))
        .collect();
    let elf_width = elf_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(3)
        .max(16);
    let ver_labels: Vec<String> = entries
        .iter()
        .map(|e| max_versions_short(&e.analysis))
        .collect();
    let ver_width = ver_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(12)
        .max(14);
    let divider_width = (path_width + elf_width + ver_width + 36).max(78);

    let _ = writeln!(
        out,
        "  {:<pw$}  {:<ew$}  {:<8}  {:<vw$}  HARDENING",
        "PATH",
        "ELF",
        "LINKING",
        "MAX-VERSIONS",
        pw = path_width,
        ew = elf_width,
        vw = ver_width
    );
    let _ = writeln!(out, "  {}", "-".repeat(divider_width));

    for ((entry, elf_lbl), ver_lbl) in entries.iter().zip(&elf_labels).zip(&ver_labels) {
        let linking = if entry.analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        };
        let _ = write!(
            out,
            "  {:<pw$}  {:<ew$}  {:<8}  {:<vw$}  ",
            entry.path,
            elf_lbl,
            linking,
            ver_lbl,
            pw = path_width,
            ew = elf_width,
            vw = ver_width
        );
        push_hardening_short(&mut out, &entry.analysis);
        out.push('\n');
    }

    if all_symbols {
        for entry in entries {
            if entry.analysis.requirements.is_empty() && entry.analysis.fortified_symbols.is_empty()
            {
                continue;
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "Symbols ({}):", entry.path);
            if !entry.analysis.fortified_symbols.is_empty() {
                let _ = writeln!(
                    out,
                    "  fortify: {}",
                    entry.analysis.fortified_symbols.join(", ")
                );
            }
            for req in &entry.analysis.requirements {
                let syms = format_symbol_preview(&req.symbols, usize::MAX);
                let _ = writeln!(out, "  {} {}: {}", req.library, req.raw_tag, syms);
            }
        }
    }

    let _ = writeln!(out);
    let excl_summary = if excluded > 0 {
        format!(", excluded={excluded}")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Summary: scanned={}, skipped={skipped_non_elf}{excl_summary}",
        entries.len()
    );
    out
}

fn render_batch_check_text(
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let failed = scanned - passed;
    let overall_passed = failed == 0 && !(tree_ctx.fail_on_missing && !tree_ctx.missing.is_empty());
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let rules = policy_rule_labels(policy);
    let rules_str = if rules.is_empty() {
        "(none)".to_string()
    } else {
        rules.join(", ")
    };

    let mut out = String::new();
    let mode_label = if tree_ctx.tree_mode { "tree" } else { "batch" };
    let _ = writeln!(
        out,
        "bincompat check ({mode_label}: {scanned} binary/binaries, rules: {rules_str})"
    );

    let path_width = entries
        .iter()
        .map(|e| e.path.len())
        .max()
        .unwrap_or(4)
        .max(20);
    let divider_width = (path_width + 38).max(78);

    let _ = writeln!(
        out,
        "  {:<6}  {:>10}  {:<pw$}  MAX-VERSIONS",
        "STATUS",
        "VIOLATIONS",
        "PATH",
        pw = path_width
    );
    let _ = writeln!(out, "  {}", "-".repeat(divider_width));

    for entry in entries {
        let status = if entry.evaluation.passed {
            "PASS"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "  {:<6}  {:>10}  {:<pw$}  {}",
            status,
            entry.evaluation.violations.len(),
            entry.path,
            max_versions_short(&entry.analysis),
            pw = path_width
        );
    }

    if failed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "Violations:");
        for entry in entries {
            if entry.evaluation.passed {
                continue;
            }
            let _ = writeln!(
                out,
                "  {} ({} violation(s)):",
                entry.path,
                entry.evaluation.violations.len()
            );
            for violation in &entry.evaluation.violations {
                let mut buf = String::new();
                write_violation_text_with_limit(&mut buf, violation, symbol_limit);
                for line in buf.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            }
        }
    }

    if total_suppressed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "Suppressed Symbols ({total_suppressed}):");
        for entry in entries {
            if entry.evaluation.suppressed_symbols.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "  {}: {}",
                entry.path,
                entry.evaluation.suppressed_symbols.join(", ")
            );
        }
    }

    if !tree_ctx.missing.is_empty() {
        let _ = writeln!(out);
        let note = if tree_ctx.fail_on_missing {
            " (failing due to --fail-on-missing)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "Missing Dependencies ({}){note}:",
            tree_ctx.missing.len()
        );
        for lib in tree_ctx.missing {
            let _ = writeln!(out, "  - {lib}");
        }
    }

    let _ = writeln!(out);
    let overall = if overall_passed { "PASS" } else { "FAIL" };
    let excl_part = if excluded > 0 {
        format!(", excluded: {excluded}")
    } else {
        String::new()
    };
    let supp_part = if total_suppressed > 0 {
        format!(", suppressed: {total_suppressed}")
    } else {
        String::new()
    };
    let miss_part = if tree_ctx.tree_mode && !tree_ctx.missing.is_empty() {
        format!(", missing: {}", tree_ctx.missing.len())
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Policy Status: {overall} (scanned: {scanned}, passed: {passed}, failed: {failed}, skipped: {skipped_non_elf}{excl_part}{supp_part}{miss_part})"
    );
    out
}

fn push_batch_scan_json_entry(out: &mut String, entry: &BatchScanEntry, has_next: bool) {
    let matrix = evaluate_distro_matrix(&entry.analysis);
    out.push_str("    {\n");
    push_json_kv_str(out, 6, "path", &entry.path, true);
    push_json_analysis_fields(out, 6, &entry.analysis, &matrix, false);
    if has_next {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

const JSON_PARALLEL_THRESHOLD: usize = 64;
const JSON_WINDOW_ENTRIES: usize = 256;

fn json_worker_count(window_len: usize) -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(window_len)
}

fn write_batch_scan_json<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
) -> std::io::Result<()> {
    let mut buf = String::with_capacity(16 * 1024);
    buf.push_str("{\n");
    push_json_kv_str(&mut buf, 2, "schema_version", "1", true);
    push_json_kv_str(&mut buf, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut buf, 2, "command", "scan", true);
    let _ = writeln!(
        buf,
        "  \"summary\": {{\"scanned\": {}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}}},",
        entries.len()
    );
    buf.push_str("  \"results\": [");
    if entries.is_empty() {
        buf.push_str("]\n}\n");
        writer.write_all(buf.as_bytes())?;
        return Ok(());
    }
    buf.push('\n');
    writer.write_all(buf.as_bytes())?;

    let total = entries.len();
    let workers = if total >= JSON_PARALLEL_THRESHOLD {
        json_worker_count(total)
    } else {
        1
    };
    if workers <= 1 {
        for (i, entry) in entries.iter().enumerate() {
            buf.clear();
            push_batch_scan_json_entry(&mut buf, entry, i + 1 < total);
            writer.write_all(buf.as_bytes())?;
        }
    } else {
        // Format bounded windows of entries in parallel so peak memory stays
        // small while utilizing multiple cores for large JSON batches.
        for (win_idx, window) in entries.chunks(JSON_WINDOW_ENTRIES).enumerate() {
            let base = win_idx * JSON_WINDOW_ENTRIES;
            let chunk_size = window.len().div_ceil(workers);
            let parts: Vec<String> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for (c_idx, slice) in window.chunks(chunk_size).enumerate() {
                    let start = base + c_idx * chunk_size;
                    handles.push(scope.spawn(move || {
                        let mut local = String::with_capacity(slice.len().saturating_mul(2048));
                        for (j, entry) in slice.iter().enumerate() {
                            push_batch_scan_json_entry(&mut local, entry, start + j + 1 < total);
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("json worker panicked"))
                    .collect()
            });
            for part in parts {
                writer.write_all(part.as_bytes())?;
            }
        }
    }
    writer.write_all(b"  ]\n}\n")
}

fn render_batch_scan_json(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
) -> String {
    let mut out = String::with_capacity(entries.len().saturating_mul(2048) + 256);
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "schema_version", "1", true);
    push_json_kv_str(&mut out, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut out, 2, "command", "scan", true);
    let _ = writeln!(
        out,
        "  \"summary\": {{\"scanned\": {}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}}},",
        entries.len()
    );
    out.push_str("  \"results\": [");
    if entries.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (i, entry) in entries.iter().enumerate() {
            push_batch_scan_json_entry(&mut out, entry, i + 1 < entries.len());
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn push_batch_check_json_entry(
    out: &mut String,
    entry: &BatchCheckEntry,
    symbol_limit: usize,
    has_next: bool,
) {
    let matrix = evaluate_distro_matrix(&entry.analysis);
    out.push_str("    {\n");
    push_json_kv_str(out, 6, "path", &entry.path, true);
    out.push_str("      \"passed\": ");
    push_json_bool(out, entry.evaluation.passed);
    out.push_str(",\n");
    out.push_str("      \"violations\": [");
    if entry.evaluation.violations.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (vi, violation) in entry.evaluation.violations.iter().enumerate() {
            let v_comma = if vi + 1 < entry.evaluation.violations.len() {
                ","
            } else {
                ""
            };
            push_json_violation(out, 8, violation, symbol_limit, v_comma);
        }
        out.push_str("      ],\n");
    }
    push_json_str_array_field(
        out,
        6,
        "suppressed_symbols",
        &entry.evaluation.suppressed_symbols,
        true,
    );
    if entry.evaluation.suppressed_baseline_violations > 0 {
        let _ = writeln!(
            out,
            "      \"suppressed_baseline_violations\": {},",
            entry.evaluation.suppressed_baseline_violations
        );
    }
    push_json_analysis_fields(out, 6, &entry.analysis, &matrix, false);
    if has_next {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

fn write_batch_check_json<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> std::io::Result<()> {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let failed = scanned - passed;
    let overall_passed = failed == 0 && !(tree_ctx.fail_on_missing && !tree_ctx.missing.is_empty());
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let total_baseline_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_baseline_violations)
        .sum();
    let include_baseline_summary = policy.check_baseline.is_some() || total_baseline_suppressed > 0;
    let baseline_summary_suffix = if include_baseline_summary {
        format!(", \"suppressed_baseline_violations\": {total_baseline_suppressed}")
    } else {
        String::new()
    };
    let rules = policy_rule_labels(policy);

    let mut buf = String::with_capacity(16 * 1024);
    buf.push_str("{\n");
    push_json_kv_str(&mut buf, 2, "schema_version", "1", true);
    push_json_kv_str(&mut buf, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut buf, 2, "command", "check", true);
    if tree_ctx.tree_mode {
        buf.push_str("  \"tree\": true,\n");
    }
    buf.push_str("  \"passed\": ");
    push_json_bool(&mut buf, overall_passed);
    buf.push_str(",\n");
    push_json_str_array_field(&mut buf, 2, "rules", &rules, true);
    if tree_ctx.tree_mode {
        push_json_str_array_field(&mut buf, 2, "missing_dependencies", tree_ctx.missing, true);
        let _ = writeln!(
            buf,
            "  \"summary\": {{\"scanned\": {scanned}, \"passed\": {passed}, \"failed\": {failed}, \"missing_dependencies\": {}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}, \"suppressed_symbols\": {total_suppressed}{baseline_summary_suffix}}},",
            tree_ctx.missing.len()
        );
    } else {
        let _ = writeln!(
            buf,
            "  \"summary\": {{\"scanned\": {scanned}, \"passed\": {passed}, \"failed\": {failed}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}, \"suppressed_symbols\": {total_suppressed}{baseline_summary_suffix}}},"
        );
    }
    buf.push_str("  \"results\": [");
    if entries.is_empty() {
        buf.push_str("]\n}\n");
        writer.write_all(buf.as_bytes())?;
        return Ok(());
    }
    buf.push('\n');
    writer.write_all(buf.as_bytes())?;

    let total = entries.len();
    let workers = if total >= JSON_PARALLEL_THRESHOLD {
        json_worker_count(total)
    } else {
        1
    };
    if workers <= 1 {
        for (i, entry) in entries.iter().enumerate() {
            buf.clear();
            push_batch_check_json_entry(&mut buf, entry, symbol_limit, i + 1 < total);
            writer.write_all(buf.as_bytes())?;
        }
    } else {
        for (win_idx, window) in entries.chunks(JSON_WINDOW_ENTRIES).enumerate() {
            let base = win_idx * JSON_WINDOW_ENTRIES;
            let chunk_size = window.len().div_ceil(workers);
            let parts: Vec<String> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for (c_idx, slice) in window.chunks(chunk_size).enumerate() {
                    let start = base + c_idx * chunk_size;
                    handles.push(scope.spawn(move || {
                        let mut local = String::with_capacity(slice.len().saturating_mul(2048));
                        for (j, entry) in slice.iter().enumerate() {
                            push_batch_check_json_entry(
                                &mut local,
                                entry,
                                symbol_limit,
                                start + j + 1 < total,
                            );
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("json worker panicked"))
                    .collect()
            });
            for part in parts {
                writer.write_all(part.as_bytes())?;
            }
        }
    }
    writer.write_all(b"  ]\n}\n")
}

fn render_batch_check_json(
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let mut bytes = Vec::with_capacity(entries.len().saturating_mul(2048) + 256);
    write_batch_check_json(
        &mut bytes,
        entries,
        policy,
        skipped_non_elf,
        excluded,
        symbol_limit,
        tree_ctx,
    )
    .expect("in-memory write cannot fail");
    String::from_utf8(bytes).expect("JSON output is valid UTF-8")
}

fn render_batch_scan_markdown(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
    all_symbols: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## bincompat scan ({} binary/binaries)", entries.len());
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Binary | ELF | Linking | Max Versions | Hardening | Distros |"
    );
    let _ = writeln!(out, "| --- | --- | --- | --- | --- | ---: |");
    for entry in entries {
        let matrix = evaluate_distro_matrix(&entry.analysis);
        let ok_count = matrix.iter().filter(|m| m.compatible).count();
        let linking = if entry.analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        };
        let _ = writeln!(
            out,
            "| {} | {} ({}) | {linking} | {} | {} | {ok_count}/{} |",
            md_code(&entry.path),
            md_escape(&entry.analysis.elf_type),
            md_escape(&entry.analysis.machine),
            md_code(&max_versions_short(&entry.analysis)),
            md_escape(&hardening_short(&entry.analysis)),
            matrix.len()
        );
    }
    if all_symbols {
        for entry in entries {
            if entry.analysis.requirements.is_empty() && entry.analysis.fortified_symbols.is_empty()
            {
                continue;
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "### Symbols: {}", md_code(&entry.path));
            let _ = writeln!(out);
            if !entry.analysis.fortified_symbols.is_empty() {
                let _ = writeln!(
                    out,
                    "- Fortify: {}",
                    md_code(&entry.analysis.fortified_symbols.join(", "))
                );
            }
            for req in &entry.analysis.requirements {
                let syms = format_symbol_preview(&req.symbols, usize::MAX);
                let _ = writeln!(
                    out,
                    "- {} {}: {}",
                    md_code(&req.library),
                    md_code(&req.raw_tag),
                    md_code(&syms)
                );
            }
        }
    }
    let _ = writeln!(out);
    let excl_part = if excluded > 0 {
        format!(", {excluded} excluded")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Summary: {} scanned, {skipped_non_elf} skipped non-ELF{excl_part}.",
        entries.len()
    );
    out
}

fn render_batch_check_markdown(
    entries: &[BatchCheckEntry],
    policy: &Policy,
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let failed = scanned - passed;
    let overall_passed = failed == 0 && !(tree_ctx.fail_on_missing && !tree_ctx.missing.is_empty());
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let status_word = if overall_passed { "PASS" } else { "FAIL" };
    let rules = policy_rule_labels(policy);
    let rules_str = if rules.is_empty() {
        "(none)".to_string()
    } else {
        rules
            .iter()
            .map(|r| md_code(r))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut out = String::new();
    let heading = if tree_ctx.tree_mode {
        "bincompat check --tree"
    } else {
        "bincompat check"
    };
    let _ = writeln!(
        out,
        "## {heading}: {status_word} ({passed}/{scanned} passed)"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Rules: {rules_str}");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Status | Binary | Max Versions | Violations |");
    let _ = writeln!(out, "| --- | --- | --- | ---: |");
    for entry in entries {
        let st = if entry.evaluation.passed {
            "PASS"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "| {st} | {} | {} | {} |",
            md_code(&entry.path),
            md_code(&max_versions_short(&entry.analysis)),
            entry.evaluation.violations.len()
        );
    }

    if failed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Violations");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Binary | Rule | Detail |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for entry in entries {
            for violation in &entry.evaluation.violations {
                let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
                let _ = writeln!(
                    out,
                    "| {} | `{rule_id}` | {} |",
                    md_code(&entry.path),
                    md_escape(&msg)
                );
            }
        }
    }

    if total_suppressed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Suppressed Symbols");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Binary | Symbols |");
        let _ = writeln!(out, "| --- | --- |");
        for entry in entries {
            if entry.evaluation.suppressed_symbols.is_empty() {
                continue;
            }
            let syms = entry
                .evaluation
                .suppressed_symbols
                .iter()
                .map(|s| md_code(s))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "| {} | {syms} |", md_code(&entry.path));
        }
    }

    if !tree_ctx.missing.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Missing Dependencies");
        let _ = writeln!(out);
        for lib in tree_ctx.missing {
            let _ = writeln!(out, "- {}", md_code(lib));
        }
    }

    let _ = writeln!(out);
    let excl_part = if excluded > 0 {
        format!(", {excluded} excluded")
    } else {
        String::new()
    };
    let supp_part = if total_suppressed > 0 {
        format!(", {total_suppressed} suppressed symbol(s)")
    } else {
        String::new()
    };
    let miss_part = if tree_ctx.tree_mode && !tree_ctx.missing.is_empty() {
        format!(
            ", {} missing dependency/dependencies",
            tree_ctx.missing.len()
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Summary: {scanned} scanned, {passed} passed, {failed} failed, {skipped_non_elf} skipped non-ELF{excl_part}{supp_part}{miss_part}."
    );
    out
}

fn push_sarif_artifacts(out: &mut String, uris: &[String]) {
    out.push_str("      \"artifacts\": [");
    if uris.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, uri) in uris.iter().enumerate() {
            let comma = if i + 1 < uris.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        {{\"location\": {{\"uri\": {}}}}}{comma}",
                json_str(uri)
            );
        }
        out.push_str("      ],\n");
    }
}

fn render_batch_scan_sarif(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "$schema", SARIF_SCHEMA_URI, true);
    push_json_kv_str(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    push_sarif_tool(&mut out, 6, &[]);
    out.push_str("      \"invocations\": [{\"executionSuccessful\": true}],\n");
    out.push_str("      \"artifacts\": [");
    if entries.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, entry) in entries.iter().enumerate() {
            let comma = if i + 1 < entries.len() { "," } else { "" };
            let uri = normalize_sarif_uri(&entry.path);
            let props = &entry.analysis.gnu_properties;
            let isa_needed_json = props
                .x86_isa_needed
                .map_or_else(|| "null".to_string(), |v| v.to_string());
            let isa_level_json = props
                .x86_isa_level()
                .map_or_else(|| "null".to_string(), |lvl| lvl.to_string());
            let _ = writeln!(
                out,
                "        {{\"location\": {{\"uri\": {}}}, \"properties\": {{\"elf_type\": {}, \"machine\": {}, \"gnu_properties\": {{\"cet_ibt\": {}, \"cet_shstk\": {}, \"aarch64_bti\": {}, \"aarch64_pac\": {}, \"x86_isa_needed\": {isa_needed_json}, \"x86_isa_level\": {isa_level_json}}}}}}}{comma}",
                json_str(&uri),
                json_str(&entry.analysis.elf_type),
                json_str(&entry.analysis.machine),
                props.cet_ibt,
                props.cet_shstk,
                props.aarch64_bti,
                props.aarch64_pac,
            );
        }
        out.push_str("      ],\n");
    }
    out.push_str("      \"results\": [],\n");
    let _ = writeln!(
        out,
        "      \"properties\": {{\"command\": \"scan\", \"scanned\": {}, \"skippedNonElf\": {skipped_non_elf}, \"excluded\": {excluded}}}",
        entries.len()
    );
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn render_batch_check_sarif(
    entries: &[BatchCheckEntry],
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let failed = scanned - passed;
    let execution_ok = !(tree_ctx.fail_on_missing && !tree_ctx.missing.is_empty());
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let uris: Vec<String> = entries
        .iter()
        .map(|e| normalize_sarif_uri(&e.path))
        .collect();

    let mut items: Vec<(String, &'static str, String)> = Vec::new();
    for (entry, uri) in entries.iter().zip(&uris) {
        for violation in &entry.evaluation.violations {
            let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
            items.push((uri.clone(), rule_id, msg));
        }
    }

    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "$schema", SARIF_SCHEMA_URI, true);
    push_json_kv_str(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    push_sarif_tool(&mut out, 6, CHECK_SARIF_RULES);
    if tree_ctx.missing.is_empty() {
        let _ = writeln!(
            out,
            "      \"invocations\": [{{\"executionSuccessful\": {execution_ok}}}],"
        );
    } else {
        let level = if tree_ctx.fail_on_missing {
            "error"
        } else {
            "warning"
        };
        out.push_str("      \"invocations\": [{\n");
        let _ = writeln!(out, "        \"executionSuccessful\": {execution_ok},");
        out.push_str("        \"toolExecutionNotifications\": [\n");
        for (i, lib) in tree_ctx.missing.iter().enumerate() {
            let comma = if i + 1 < tree_ctx.missing.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "          {{\"level\": \"{level}\", \"message\": {{\"text\": {}}}}}{comma}",
                json_str(&format!("unresolved DT_NEEDED dependency: {lib}"))
            );
        }
        out.push_str("        ]\n");
        out.push_str("      }],\n");
    }
    push_sarif_artifacts(&mut out, &uris);
    out.push_str("      \"results\": [");
    if items.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (uri, rule_id, msg)) in items.iter().enumerate() {
            let rule_index = CHECK_SARIF_RULES
                .iter()
                .position(|r| r.id == *rule_id)
                .expect("SARIF result ruleId must exist in tool.driver.rules");
            let comma = if i + 1 < items.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        {{\"ruleId\": {}, \"ruleIndex\": {rule_index}, \"level\": \"error\", \"message\": {{\"text\": {}}}, \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]}}{comma}",
                json_str(rule_id),
                json_str(msg),
                json_str(uri)
            );
        }
        out.push_str("      ],\n");
    }
    if tree_ctx.tree_mode {
        let _ = writeln!(
            out,
            "      \"properties\": {{\"command\": \"check\", \"tree\": true, \"scanned\": {scanned}, \"passed\": {passed}, \"failed\": {failed}, \"missingDependencies\": {}, \"skippedNonElf\": {skipped_non_elf}, \"excluded\": {excluded}, \"suppressedSymbols\": {total_suppressed}}}",
            tree_ctx.missing.len()
        );
    } else {
        let _ = writeln!(
            out,
            "      \"properties\": {{\"command\": \"check\", \"scanned\": {scanned}, \"passed\": {passed}, \"failed\": {failed}, \"skippedNonElf\": {skipped_non_elf}, \"excluded\": {excluded}, \"suppressedSymbols\": {total_suppressed}}}"
        );
    }
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn render_batch_scan_github(entries: &[BatchScanEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&render_scan_github(&entry.path, &entry.analysis));
    }
    out
}

fn render_batch_check_github(
    entries: &[BatchCheckEntry],
    skipped_non_elf: usize,
    excluded: usize,
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let scanned = entries.len();
    let passed = entries.iter().filter(|e| e.evaluation.passed).count();
    let overall_passed =
        passed == scanned && !(tree_ctx.fail_on_missing && !tree_ctx.missing.is_empty());
    let total_suppressed: usize = entries
        .iter()
        .map(|e| e.evaluation.suppressed_symbols.len())
        .sum();
    let mut out = String::new();
    if overall_passed {
        let excl_part = if excluded > 0 {
            format!(", excluded {excluded}")
        } else {
            String::new()
        };
        let supp_part = if total_suppressed > 0 {
            format!(", suppressed {total_suppressed} symbol(s)")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "::notice title={}::{}",
            github_escape_property("bincompat check PASS"),
            github_escape_data(&format!(
                "PASS: {passed}/{scanned} binaries passed policy checks (skipped {skipped_non_elf} non-ELF{excl_part}{supp_part})"
            ))
        );
        for lib in tree_ctx.missing {
            let _ = writeln!(
                out,
                "::warning title={}::{}",
                github_escape_property("bincompat missing dependency"),
                github_escape_data(&format!("unresolved DT_NEEDED library: {lib}"))
            );
        }
        return out;
    }
    for entry in entries {
        if entry.evaluation.passed {
            continue;
        }
        let file_prop = github_escape_property(&entry.path);
        for violation in &entry.evaluation.violations {
            let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
            let _ = writeln!(
                out,
                "::error file={file_prop},title={}::{}",
                github_escape_property(&format!("bincompat {rule_id}")),
                github_escape_data(&msg)
            );
        }
    }
    for lib in tree_ctx.missing {
        let level = if tree_ctx.fail_on_missing {
            "error"
        } else {
            "warning"
        };
        let _ = writeln!(
            out,
            "::{level} title={}::{}",
            github_escape_property("bincompat missing dependency"),
            github_escape_data(&format!("unresolved DT_NEEDED library: {lib}"))
        );
    }
    out
}

fn render_batch_diff_text(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let failed = report.failed_count();
    let total_regressions = report.total_regressions();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "bincompat diff (batch): {} -> {}",
        report.baseline_root, report.candidate_root
    );

    if !report.entries.is_empty() {
        let path_width = report
            .entries
            .iter()
            .map(|e| e.relative_path.len())
            .max()
            .unwrap_or(4)
            .max(20);
        let divider_width = (path_width + 38).max(78);

        let _ = writeln!(
            out,
            "  {:<6}  {:>11}  {:>12}  PATH",
            "STATUS", "REGRESSIONS", "IMPROVEMENTS"
        );
        let _ = writeln!(out, "  {}", "-".repeat(divider_width));
        for entry in &report.entries {
            let status = if entry.diff.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "  {:<6}  {:>11}  {:>12}  {}",
                status,
                entry.diff.regressions.len(),
                diff_improvement_count(&entry.diff.improvements),
                entry.relative_path
            );
        }
    }

    if failed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "Regressions:");
        for entry in &report.entries {
            if entry.diff.passed {
                continue;
            }
            let _ = writeln!(
                out,
                "  {} ({} regression(s)):",
                entry.relative_path,
                entry.diff.regressions.len()
            );
            for reg in &entry.diff.regressions {
                write_diff_regression_text(&mut out, "    ", reg);
            }
        }
    }

    let any_improvements = report
        .entries
        .iter()
        .any(|e| !e.diff.improvements.is_empty());
    if any_improvements {
        let _ = writeln!(out);
        let _ = writeln!(out, "Improvements:");
        for entry in &report.entries {
            if entry.diff.improvements.is_empty() {
                continue;
            }
            let _ = writeln!(out, "  {}:", entry.relative_path);
            write_diff_improvements_text(&mut out, "    ", &entry.diff.improvements);
        }
    }

    if !report.added.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Added Binaries ({}):", report.added.len());
        for path in &report.added {
            let _ = writeln!(out, "  + {path}");
        }
    }

    if !report.removed.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Removed Binaries ({}):", report.removed.len());
        for path in &report.removed {
            let _ = writeln!(out, "  - {path}");
        }
    }

    let _ = writeln!(out);
    let overall = if report.passed { "PASS" } else { "FAIL" };
    let excl_part = if report.baseline_excluded > 0 || report.candidate_excluded > 0 {
        format!(
            ", excluded: {}/{}",
            report.baseline_excluded, report.candidate_excluded
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Diff Status: {overall} (matched: {matched}, passed: {passed}, failed: {failed}, regressions: {total_regressions}, added: {}, removed: {}, skipped: {}/{}{excl_part})",
        report.added.len(),
        report.removed.len(),
        report.baseline_skipped_non_elf,
        report.candidate_skipped_non_elf
    );
    out
}

fn render_batch_diff_json(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let failed = report.failed_count();
    let total_regressions = report.total_regressions();

    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "schema_version", "1", true);
    push_json_kv_str(&mut out, 2, "tool_version", VERSION_STR, true);
    push_json_kv_str(&mut out, 2, "command", "diff", true);
    push_json_kv_str(&mut out, 2, "baseline", &report.baseline_root, true);
    push_json_kv_str(&mut out, 2, "candidate", &report.candidate_root, true);
    let _ = writeln!(out, "  \"passed\": {},", report.passed);
    let _ = writeln!(
        out,
        "  \"summary\": {{\"matched\": {matched}, \"passed\": {passed}, \"failed\": {failed}, \"regressions\": {total_regressions}, \"added\": {}, \"removed\": {}, \"baseline_skipped_non_elf\": {}, \"candidate_skipped_non_elf\": {}, \"baseline_excluded\": {}, \"candidate_excluded\": {}}},",
        report.added.len(),
        report.removed.len(),
        report.baseline_skipped_non_elf,
        report.candidate_skipped_non_elf,
        report.baseline_excluded,
        report.candidate_excluded
    );
    push_json_str_array_field(&mut out, 2, "added", &report.added, true);
    push_json_str_array_field(&mut out, 2, "removed", &report.removed, true);

    out.push_str("  \"results\": [");
    if report.entries.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (i, entry) in report.entries.iter().enumerate() {
            let comma = if i + 1 < report.entries.len() {
                ","
            } else {
                ""
            };
            out.push_str("    {\n");
            push_json_kv_str(&mut out, 6, "path", &entry.relative_path, true);
            push_json_kv_str(&mut out, 6, "baseline_path", &entry.baseline_path, true);
            push_json_kv_str(&mut out, 6, "candidate_path", &entry.candidate_path, true);
            let _ = writeln!(out, "      \"passed\": {},", entry.diff.passed);
            out.push_str("      \"regressions\": [");
            if entry.diff.regressions.is_empty() {
                out.push_str("],\n");
            } else {
                out.push('\n');
                for (ri, reg) in entry.diff.regressions.iter().enumerate() {
                    let r_comma = if ri + 1 < entry.diff.regressions.len() {
                        ","
                    } else {
                        ""
                    };
                    push_json_regression(&mut out, 8, reg, r_comma);
                }
                out.push_str("      ],\n");
            }
            push_json_diff_improvements(&mut out, 6, &entry.diff.improvements);
            let _ = writeln!(out, "    }}{comma}");
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn render_batch_diff_markdown(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let failed = report.failed_count();
    let total_regressions = report.total_regressions();
    let status_word = if report.passed { "PASS" } else { "FAIL" };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "## bincompat diff: {} -> {}",
        md_code(&report.baseline_root),
        md_code(&report.candidate_root)
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Status: **{status_word}** ({passed}/{matched} matched passed, {total_regressions} regression(s))"
    );

    if !report.entries.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "| Status | Binary | Regressions | Improvements |");
        let _ = writeln!(out, "| --- | --- | ---: | ---: |");
        for entry in &report.entries {
            let st = if entry.diff.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "| {st} | {} | {} | {} |",
                md_code(&entry.relative_path),
                entry.diff.regressions.len(),
                diff_improvement_count(&entry.diff.improvements)
            );
        }
    }

    if failed > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Regressions");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Binary | Rule | Detail |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for entry in &report.entries {
            for reg in &entry.diff.regressions {
                let (rule_id, msg) = regression_summary(reg);
                let _ = writeln!(
                    out,
                    "| {} | `{rule_id}` | {} |",
                    md_code(&entry.relative_path),
                    md_escape(&msg)
                );
            }
        }
    }

    if report
        .entries
        .iter()
        .any(|e| !e.diff.improvements.is_empty())
    {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Improvements");
        let _ = writeln!(out);
        for entry in &report.entries {
            if entry.diff.improvements.is_empty() {
                continue;
            }
            let prefix = md_code(&entry.relative_path);
            for lib in &entry.diff.improvements.removed_needed {
                let _ = writeln!(out, "- {prefix}: removed `DT_NEEDED` {}", md_code(lib));
            }
            for (family, old_v, new_v) in &entry.diff.improvements.lowered_versions {
                let next = new_v
                    .as_ref()
                    .map_or_else(|| "none".to_string(), ToString::to_string);
                let _ = writeln!(
                    out,
                    "- {prefix}: lowered {} floor `{old_v}` -> `{next}`",
                    md_code(family)
                );
            }
            for (library, tag) in &entry.diff.improvements.removed_abi_tags {
                let _ = writeln!(
                    out,
                    "- {prefix}: removed ABI tag {} ({})",
                    md_code(tag),
                    md_code(library)
                );
            }
            for (kind, value) in &entry.diff.improvements.removed_rpath {
                let _ = writeln!(
                    out,
                    "- {prefix}: removed {} {}",
                    md_code(kind),
                    md_code(value)
                );
            }
            for (control, before, after) in &entry.diff.improvements.hardening_improved {
                let _ = writeln!(
                    out,
                    "- {prefix}: hardening {} improved {} -> {}",
                    md_code(control),
                    md_code(before),
                    md_code(after)
                );
            }
            if let Some((before, after)) = entry.diff.improvements.lowered_x86_isa_note {
                let next = after.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
                let _ = writeln!(
                    out,
                    "- {prefix}: lowered `GNU_PROPERTY_X86_ISA_1_NEEDED` `x86-64-v{before}` -> `{next}`"
                );
            }
            for ver in &entry.diff.improvements.added_verdefs {
                let _ = writeln!(out, "- {prefix}: added version definition {}", md_code(ver));
            }
            for sym in &entry.diff.improvements.added_exports {
                let _ = writeln!(out, "- {prefix}: added exported symbol {}", md_code(sym));
            }
        }
    }

    if !report.added.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Added Binaries ({})", report.added.len());
        let _ = writeln!(out);
        for path in &report.added {
            let _ = writeln!(out, "- {}", md_code(path));
        }
    }

    if !report.removed.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "### Removed Binaries ({})", report.removed.len());
        let _ = writeln!(out);
        for path in &report.removed {
            let _ = writeln!(out, "- {}", md_code(path));
        }
    }

    let _ = writeln!(out);
    let excl_part = if report.baseline_excluded > 0 || report.candidate_excluded > 0 {
        format!(
            ", {}/{} excluded",
            report.baseline_excluded, report.candidate_excluded
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "Summary: {matched} matched, {passed} passed, {failed} failed, {} added, {} removed, {}/{} skipped non-ELF{excl_part}.",
        report.added.len(),
        report.removed.len(),
        report.baseline_skipped_non_elf,
        report.candidate_skipped_non_elf
    );
    out
}

fn render_batch_diff_sarif(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let failed = report.failed_count();
    let uris: Vec<String> = report
        .entries
        .iter()
        .map(|e| normalize_sarif_uri(&e.candidate_path))
        .collect();

    let mut items: Vec<(String, &'static str, String)> = Vec::new();
    for (entry, uri) in report.entries.iter().zip(&uris) {
        for reg in &entry.diff.regressions {
            let (rule_id, msg) = regression_summary(reg);
            items.push((uri.clone(), rule_id, msg));
        }
    }

    let mut out = String::new();
    out.push_str("{\n");
    push_json_kv_str(&mut out, 2, "$schema", SARIF_SCHEMA_URI, true);
    push_json_kv_str(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    push_sarif_tool(&mut out, 6, DIFF_SARIF_RULES);
    out.push_str("      \"invocations\": [{\"executionSuccessful\": true}],\n");
    push_sarif_artifacts(&mut out, &uris);
    out.push_str("      \"results\": [");
    if items.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (i, (uri, rule_id, msg)) in items.iter().enumerate() {
            let rule_index = DIFF_SARIF_RULES
                .iter()
                .position(|r| r.id == *rule_id)
                .expect("SARIF result ruleId must exist in tool.driver.rules");
            let comma = if i + 1 < items.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "        {{\"ruleId\": {}, \"ruleIndex\": {rule_index}, \"level\": \"error\", \"message\": {{\"text\": {}}}, \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]}}{comma}",
                json_str(rule_id),
                json_str(msg),
                json_str(uri)
            );
        }
        out.push_str("      ],\n");
    }
    let added_json = report
        .added
        .iter()
        .map(|s| json_str(s))
        .collect::<Vec<_>>()
        .join(", ");
    let removed_json = report
        .removed
        .iter()
        .map(|s| json_str(s))
        .collect::<Vec<_>>()
        .join(", ");
    let baseline_uri = normalize_sarif_uri(&report.baseline_root);
    let candidate_uri = normalize_sarif_uri(&report.candidate_root);
    let _ = writeln!(
        out,
        "      \"properties\": {{\"command\": \"diff\", \"baseline\": {}, \"baselineUri\": {}, \"candidate\": {}, \"candidateUri\": {}, \"matched\": {matched}, \"passed\": {passed}, \"failed\": {failed}, \"added\": [{added_json}], \"removed\": [{removed_json}], \"baselineSkippedNonElf\": {}, \"candidateSkippedNonElf\": {}, \"baselineExcluded\": {}, \"candidateExcluded\": {}}}",
        json_str(&report.baseline_root),
        json_str(&baseline_uri),
        json_str(&report.candidate_root),
        json_str(&candidate_uri),
        report.baseline_skipped_non_elf,
        report.candidate_skipped_non_elf,
        report.baseline_excluded,
        report.candidate_excluded
    );
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn render_batch_diff_github(report: &BatchDiffReport) -> String {
    let matched = report.entries.len();
    let passed = report.passed_count();
    let mut out = String::new();

    if report.passed {
        let excl_part = if report.baseline_excluded > 0 || report.candidate_excluded > 0 {
            format!(
                ", excluded {}/{}",
                report.baseline_excluded, report.candidate_excluded
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "::notice title={}::{}",
            github_escape_property("bincompat diff PASS"),
            github_escape_data(&format!(
                "PASS ({} -> {}): {passed}/{matched} matched binaries passed, 0 regressions (added: {}, removed: {}{excl_part})",
                report.baseline_root,
                report.candidate_root,
                report.added.len(),
                report.removed.len()
            ))
        );
    } else {
        for entry in &report.entries {
            if entry.diff.passed {
                continue;
            }
            let file_prop = github_escape_property(&entry.candidate_path);
            for reg in &entry.diff.regressions {
                let (rule_id, msg) = regression_summary(reg);
                let _ = writeln!(
                    out,
                    "::error file={file_prop},title={}::{}",
                    github_escape_property(&format!("bincompat {rule_id}")),
                    github_escape_data(&msg)
                );
            }
        }
    }

    if !report.added.is_empty() || !report.removed.is_empty() {
        let mut parts = Vec::new();
        if !report.added.is_empty() {
            parts.push(format!("added: {}", report.added.join(", ")));
        }
        if !report.removed.is_empty() {
            parts.push(format!("removed: {}", report.removed.join(", ")));
        }
        let _ = writeln!(
            out,
            "::notice title={}::{}",
            github_escape_property("bincompat diff inventory"),
            github_escape_data(&parts.join("; "))
        );
    }

    out
}

fn push_sarif_tool(out: &mut String, indent: usize, rules: &[SarifRule]) {
    let pad = " ".repeat(indent);
    let _ = writeln!(out, "{pad}\"tool\": {{");
    let _ = writeln!(out, "{pad}  \"driver\": {{");
    push_json_kv_str(out, indent + 4, "name", "bincompat", true);
    push_json_kv_str(out, indent + 4, "version", VERSION_STR, true);
    push_json_kv_str(out, indent + 4, "informationUri", TOOL_INFO_URI, true);
    let _ = write!(out, "{pad}    \"rules\": [");
    if rules.is_empty() {
        out.push_str("]\n");
    } else {
        out.push('\n');
        for (i, rule) in rules.iter().enumerate() {
            let comma = if i + 1 < rules.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "{pad}      {{\"id\": {}, \"name\": {}, \"shortDescription\": {{\"text\": {}}}}}{comma}",
                json_str(rule.id),
                json_str(rule.name),
                json_str(rule.short_description)
            );
        }
        let _ = writeln!(out, "{pad}    ]");
    }
    let _ = writeln!(out, "{pad}  }}");
    let _ = writeln!(out, "{pad}}},");
}

pub(crate) fn violation_summary_with_limit(
    violation: &Violation,
    symbol_limit: usize,
) -> (&'static str, String) {
    match violation {
        Violation::VersionExceeded {
            library,
            family,
            raw_tag,
            required,
            max_allowed,
            symbols,
        } => {
            let preview = format_symbol_preview(symbols, symbol_limit);
            (
                "BC001",
                format!(
                    "{raw_tag} ({library}) exceeds max {family} {max_allowed} (found {required}; symbols: {preview})"
                ),
            )
        }
        Violation::ForbiddenAbiTag {
            library,
            tag,
            symbols,
        } => {
            let preview = format_symbol_preview(symbols, symbol_limit);
            (
                "BC002",
                format!("forbidden ABI tag {tag} required by {library} ({preview})"),
            )
        }
        Violation::ForbiddenRpath { kind, value } => (
            "BC003",
            format!("forbidden {kind} entry present: {value}"),
        ),
        Violation::MissingPie { actual } => (
            "BC004",
            format!(
                "PIE required, found {} (compile with -fPIE -pie)",
                actual.as_str()
            ),
        ),
        Violation::InsufficientRelro { actual, required } => (
            "BC005",
            format!(
                "RELRO={} required, found {} (link with {})",
                required.as_str(),
                actual.as_str(),
                relro_hint(*required)
            ),
        ),
        Violation::MissingNx { actual } => (
            "BC006",
            format!(
                "NX stack required, found {} (link with -Wl,-z,noexecstack)",
                actual.as_str()
            ),
        ),
        Violation::MissingStackCanary => (
            "BC007",
            "stack canary required, no __stack_chk_fail/__stack_chk_guard reference found (compile with -fstack-protector-strong)".to_string(),
        ),
        Violation::IncompatibleLibc {
            detected,
            expected,
            detail,
        } => (
            "BC008",
            format!("dynamic {detected} binary ({detail}) is incompatible with {expected} target"),
        ),
        Violation::ForbiddenNeeded { library } => (
            "BC009",
            format!("forbidden DT_NEEDED library present: {library}"),
        ),
        Violation::DisallowedNeeded { library } => (
            "BC010",
            format!("DT_NEEDED library not in allowlist: {library}"),
        ),
        Violation::MissingFortify => (
            "BC011",
            "_FORTIFY_SOURCE required, no __*_chk dynamic symbol found (compile with -O2 -D_FORTIFY_SOURCE=2)".to_string(),
        ),
        Violation::ForbiddenTextrel => (
            "BC012",
            "text relocations forbidden, found DT_TEXTREL/DF_TEXTREL (recompile objects with -fPIC/-fPIE)".to_string(),
        ),
        Violation::MissingCet => (
            "BC013",
            "Intel CET (IBT + SHSTK) required on x86-64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -fcf-protection=full)".to_string(),
        ),
        Violation::MissingBti => (
            "BC014",
            "ARM64 BTI required on aarch64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -mbranch-protection=bti or standard)".to_string(),
        ),
        Violation::MissingPac => (
            "BC015",
            "ARM64 PAC required on aarch64, missing from PT_GNU_PROPERTY/.note.gnu.property (compile with -mbranch-protection=pac-ret or standard)".to_string(),
        ),
        Violation::X86IsaNoteExceeded { found, max } => (
            "BC016",
            format!("GNU_PROPERTY_X86_ISA_1_NEEDED requires x86-64-v{found}, exceeding max x86-64-v{max}"),
        ),
        Violation::RemovedExportedSymbol { symbol } => (
            "BC201",
            format!("removed exported symbol: {symbol}"),
        ),
        Violation::ExportedVersionDefChanged { version, detail } => (
            "BC202",
            format!("exported version {version}: {detail}"),
        ),
        Violation::IncompatibleExportChange { symbol, detail } => (
            "BC203",
            format!("exported symbol {symbol}: {detail}"),
        ),
    }
}

pub(crate) fn regression_summary(reg: &DiffRegression) -> (&'static str, String) {
    match reg {
        DiffRegression::AddedNeeded { library } => {
            ("BC101", format!("added DT_NEEDED library: {library}"))
        }
        DiffRegression::VersionBumped {
            family,
            baseline_max,
            candidate_max,
            library,
            raw_tag,
            symbols,
        } => {
            let prev = baseline_max
                .as_ref()
                .map_or_else(|| "none".to_string(), ToString::to_string);
            let preview = format_symbol_preview(symbols, SAMPLE_SYMBOL_LIMIT);
            (
                "BC102",
                format!(
                    "{family} floor increased ({prev} -> {candidate_max}) via {raw_tag} ({library}; symbols: {preview})"
                ),
            )
        }
        DiffRegression::AddedAbiTag {
            library,
            tag,
            symbols,
        } => {
            let preview = format_symbol_preview(symbols, SAMPLE_SYMBOL_LIMIT);
            (
                "BC103",
                format!("added ABI tag {tag} ({library}; {preview})"),
            )
        }
        DiffRegression::AddedRpath { kind, value } => ("BC104", format!("added {kind}: {value}")),
        DiffRegression::HardeningRegressed {
            control,
            baseline,
            candidate,
        } => (
            "BC105",
            format!("hardening {control} regressed ({baseline} -> {candidate})"),
        ),
        DiffRegression::InterpreterChanged {
            baseline,
            candidate,
        } => {
            let prev = baseline.as_deref().unwrap_or("none");
            let next = candidate.as_deref().unwrap_or("none");
            ("BC106", format!("PT_INTERP changed ({prev} -> {next})"))
        }
        DiffRegression::X86IsaNoteBumped { before, after } => {
            let prev = before.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
            (
                "BC107",
                format!(
                    "GNU_PROPERTY_X86_ISA_1_NEEDED level increased ({prev} -> x86-64-v{after})"
                ),
            )
        }
        DiffRegression::RemovedExportedSymbol { symbol } => {
            ("BC201", format!("removed exported symbol: {symbol}"))
        }
        DiffRegression::ExportedVersionDefChanged { version, detail } => {
            ("BC202", format!("exported version {version}: {detail}"))
        }
        DiffRegression::IncompatibleExportChange { symbol, detail } => {
            ("BC203", format!("exported symbol {symbol}: {detail}"))
        }
    }
}

pub(crate) fn policy_rule_labels(policy: &Policy) -> Vec<String> {
    let mut rules = Vec::new();
    for (family, max_ver) in &policy.max_versions {
        rules.push(format!("{family}<={max_ver}"));
    }
    for tag in &policy.forbid_abi_tags {
        rules.push(format!("forbid-abi-tag={tag}"));
    }
    for lib in &policy.forbid_needed {
        rules.push(format!("forbid-needed={lib}"));
    }
    for lib in &policy.allow_needed {
        rules.push(format!("allow-needed={lib}"));
    }
    if policy.ignore_weak_symbols {
        rules.push("ignore-weak-symbols".to_string());
    }
    for sym in &policy.allow_symbols {
        rules.push(format!("allow-symbol={sym}"));
    }
    if policy.forbid_rpath {
        rules.push("forbid-rpath".to_string());
    }
    if policy.forbid_textrel {
        rules.push("forbid-textrel".to_string());
    }
    if policy.require_pie {
        rules.push("require-pie".to_string());
    }
    if let Some(relro) = policy.min_relro {
        rules.push(format!("require-relro={}", relro.as_str()));
    }
    if policy.require_nx {
        rules.push("require-nx".to_string());
    }
    if policy.require_canary {
        rules.push("require-canary".to_string());
    }
    if policy.require_fortify {
        rules.push("require-fortify".to_string());
    }
    if policy.require_cet {
        rules.push("require-cet".to_string());
    }
    if policy.require_bti {
        rules.push("require-bti".to_string());
    }
    if policy.require_pac {
        rules.push("require-pac".to_string());
    }
    if let Some(max_isa) = policy.max_x86_isa {
        rules.push(format!("max-x86-isa=v{max_isa}"));
    }
    if let Some(libc) = policy.effective_target_libc() {
        rules.push(format!("target-libc={}", libc.as_str()));
    }
    if let Some(base) = &policy.exports_baseline {
        rules.push(format!("exports-baseline={}", base.source));
    }
    if let Some(base) = &policy.check_baseline {
        rules.push(format!("baseline={}", base.source));
    }
    rules
}

pub(crate) fn gnu_properties_label(props: &GnuProperties) -> Option<String> {
    if props.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if props.cet_ibt || props.cet_shstk {
        let mut cet = Vec::new();
        if props.cet_ibt {
            cet.push("IBT");
        }
        if props.cet_shstk {
            cet.push("SHSTK");
        }
        parts.push(format!("CET={}", cet.join("+")));
    }
    if props.aarch64_bti {
        parts.push("BTI=yes".to_string());
    }
    if props.aarch64_pac {
        parts.push("PAC=yes".to_string());
    }
    if let Some(level) = props.x86_isa_level() {
        parts.push(format!("x86-64-v{level}"));
    }
    Some(parts.join(", "))
}

pub(crate) fn endian_label(e: Endianness) -> &'static str {
    match e {
        Endianness::Little => "LE",
        Endianness::Big => "BE",
    }
}

pub(crate) fn canary_label(present: bool) -> &'static str {
    if present {
        "present"
    } else {
        "absent"
    }
}

fn relro_hint(required: RelroStatus) -> &'static str {
    match required {
        RelroStatus::Full => "-Wl,-z,relro,-z,now",
        RelroStatus::Partial => "-Wl,-z,relro",
        RelroStatus::None => "",
    }
}

fn format_symbol_entry(sym: &AttributedSymbol, tag: &str) -> String {
    let mut flags = Vec::new();
    if sym.is_weak {
        flags.push("weak");
    }
    if sym.is_hidden {
        flags.push("hidden");
    }
    if flags.is_empty() {
        format!("{}@{tag}", sym.name)
    } else {
        format!("{}@{tag} [{}]", sym.name, flags.join(", "))
    }
}

pub(crate) fn format_symbol_preview(symbols: &[AttributedSymbol], limit: usize) -> String {
    if symbols.is_empty() {
        return "(tag-only)".to_string();
    }
    let shown: Vec<String> = symbols
        .iter()
        .take(limit)
        .map(|s| {
            if s.is_weak {
                format!("{} (weak)", s.name)
            } else {
                s.name.clone()
            }
        })
        .collect();
    if symbols.len() > limit {
        format!("{}, +{} more", shown.join(", "), symbols.len() - limit)
    } else {
        shown.join(", ")
    }
}

fn format_name_preview(names: &[String], limit: usize) -> String {
    let shown: Vec<&str> = names.iter().take(limit).map(String::as_str).collect();
    if names.len() > limit {
        format!("{}, +{} more", shown.join(", "), names.len() - limit)
    } else {
        shown.join(", ")
    }
}

pub(crate) fn md_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn md_code(input: &str) -> String {
    let mut sanitized = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '|' => sanitized.push_str("\\|"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                sanitized.push(' ');
            }
            '\n' => sanitized.push(' '),
            c => sanitized.push(c),
        }
    }

    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in sanitized.chars() {
        if ch == '`' {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }

    let fence = "`".repeat(max_run + 1);
    let needs_pad = sanitized.starts_with('`')
        || sanitized.ends_with('`')
        || (sanitized.starts_with(' ') && sanitized.ends_with(' ') && !sanitized.trim().is_empty());
    if needs_pad {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

fn normalize_sarif_uri(path_label: &str) -> String {
    let forward = path_label.replace('\\', "/");
    let mut trimmed = forward.as_str();
    while trimmed.len() > 2 && trimmed.starts_with("./") {
        trimmed = &trimmed[2..];
    }
    let mut out = String::with_capacity(trimmed.len());
    for &b in trimmed.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn github_escape_property(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            c => out.push(c),
        }
    }
    out
}

fn github_escape_data(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            c => out.push(c),
        }
    }
    out
}

const INDENT_SPACES: &str = "                                ";

#[inline]
fn push_indent(out: &mut String, mut indent: usize) {
    while indent > INDENT_SPACES.len() {
        out.push_str(INDENT_SPACES);
        indent -= INDENT_SPACES.len();
    }
    out.push_str(&INDENT_SPACES[..indent]);
}

#[inline]
fn push_json_bool(out: &mut String, val: bool) {
    out.push_str(if val { "true" } else { "false" });
}

const JSON_NEEDS_ESCAPE: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 0x20 {
        table[i] = true;
        i += 1;
    }
    table[b'"' as usize] = true;
    table[b'\\' as usize] = true;
    table
};

pub(crate) fn push_json_str_body(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| JSON_NEEDS_ESCAPE[usize::from(b)])
    else {
        out.push_str(input);
        return;
    };
    push_json_str_escaped(out, input, first);
}

pub(crate) fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    push_json_str_body(out, input);
    out.push('"');
}

#[cold]
fn push_json_str_escaped(out: &mut String, input: &str, first: usize) {
    let bytes = input.as_bytes();
    let mut chunk_start = 0usize;
    let mut i = first;
    while i < bytes.len() {
        let b = bytes[i];
        if JSON_NEEDS_ESCAPE[usize::from(b)] {
            if chunk_start < i {
                out.push_str(&input[chunk_start..i]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                ctrl => {
                    let _ = write!(out, "\\u{:04x}", ctrl);
                }
            }
            chunk_start = i + 1;
        }
        i += 1;
    }
    if chunk_start < bytes.len() {
        out.push_str(&input[chunk_start..]);
    }
}

fn json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    push_json_str(&mut out, input);
    out
}

fn push_json_kv_str(out: &mut String, indent: usize, key: &str, val: &str, comma: bool) {
    push_indent(out, indent);
    push_json_str(out, key);
    out.push_str(": ");
    push_json_str(out, val);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn push_json_kv_opt_str(
    out: &mut String,
    indent: usize,
    key: &str,
    val: Option<&str>,
    comma: bool,
) {
    push_indent(out, indent);
    push_json_str(out, key);
    out.push_str(": ");
    match val {
        Some(v) => push_json_str(out, v),
        None => out.push_str("null"),
    }
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn push_json_str_array_field(
    out: &mut String,
    indent: usize,
    key: &str,
    items: &[String],
    comma: bool,
) {
    push_indent(out, indent);
    push_json_str(out, key);
    out.push_str(": [");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn push_xml_escaped(out: &mut String, input: &str, is_attr: bool) {
    for ch in input.chars() {
        let code = ch as u32;
        // Strip characters illegal in XML 1.0 (keeping TAB 0x09, LF 0x0A, CR 0x0D).
        let legal_xml10 = matches!(code, 0x09 | 0x0a | 0x0d | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff);
        if !legal_xml10 {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\n' if is_attr => out.push_str("&#10;"),
            '\r' if is_attr => out.push_str("&#13;"),
            '\t' if is_attr => out.push_str("&#9;"),
            c => out.push(c),
        }
    }
}

fn xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    push_xml_escaped(&mut out, input, true);
    out
}

fn xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    push_xml_escaped(&mut out, input, false);
    out
}

fn render_scan_junit_case(out: &mut String, path_label: &str, analysis: &BinaryAnalysis) {
    let max_vers = max_versions_short(analysis);
    let summary = format!(
        "elf={} arch={} ({}) pie={} relro={} nx={} canary={} max_versions={}",
        analysis.elf_type,
        analysis.machine,
        endian_label(analysis.endianness),
        analysis.hardening.pie.as_str(),
        analysis.hardening.relro.as_str(),
        analysis.hardening.nx.as_str(),
        if analysis.hardening.stack_canary {
            "yes"
        } else {
            "no"
        },
        max_vers
    );
    let _ = writeln!(
        out,
        "    <testcase classname=\"bincompat.scan\" name=\"{}\">",
        xml_attr(path_label)
    );
    let _ = writeln!(out, "      <system-out>{}</system-out>", xml_text(&summary));
    out.push_str("    </testcase>\n");
}

fn render_scan_junit(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<testsuites name=\"bincompat\" tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">\n",
    );
    out.push_str("  <testsuite name=\"bincompat scan\" tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\">\n");
    render_scan_junit_case(&mut out, path_label, analysis);
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn render_batch_scan_junit(entries: &[BatchScanEntry]) -> String {
    let total = entries.len();
    let mut out = String::with_capacity(total.saturating_mul(256) + 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"bincompat\" tests=\"{total}\" failures=\"0\" errors=\"0\" skipped=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"bincompat scan\" tests=\"{total}\" failures=\"0\" errors=\"0\" skipped=\"0\">"
    );
    for entry in entries {
        render_scan_junit_case(&mut out, &entry.path, &entry.analysis);
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn render_check_junit_with_limit(
    path_label: &str,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let tests = if eval.passed {
        1
    } else {
        eval.violations.len()
    };
    let failures = eval.violations.len();
    let mut out = String::with_capacity(failures.saturating_mul(256) + 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"bincompat\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"bincompat check\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">"
    );
    if eval.passed {
        let _ = writeln!(
            out,
            "    <testcase classname=\"bincompat.check\" name=\"{}\"/>",
            xml_attr(path_label)
        );
    } else {
        for violation in &eval.violations {
            let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
            let name = format!("{path_label} [{rule_id}]");
            let _ = writeln!(
                out,
                "    <testcase classname=\"bincompat.check\" name=\"{}\">",
                xml_attr(&name)
            );
            let _ = writeln!(
                out,
                "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                xml_attr(rule_id),
                xml_attr(&msg),
                xml_text(&format!("{path_label}: [{rule_id}] {msg}"))
            );
            out.push_str("    </testcase>\n");
        }
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn render_batch_check_junit(
    entries: &[BatchCheckEntry],
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let mut tests = 0usize;
    let mut failures = 0usize;
    let mut skipped = 0usize;
    for entry in entries {
        if entry.evaluation.passed {
            tests += 1;
        } else {
            let n = entry.evaluation.violations.len();
            tests += n;
            failures += n;
        }
    }
    for _ in tree_ctx.missing {
        tests += 1;
        if tree_ctx.fail_on_missing {
            failures += 1;
        } else {
            skipped += 1;
        }
    }
    let suite_name = if tree_ctx.tree_mode {
        "bincompat check --tree"
    } else {
        "bincompat check"
    };
    let mut out = String::with_capacity(tests.saturating_mul(256) + 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"bincompat\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"{suite_name}\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\">"
    );
    for entry in entries {
        if entry.evaluation.passed {
            let _ = writeln!(
                out,
                "    <testcase classname=\"bincompat.check\" name=\"{}\"/>",
                xml_attr(&entry.path)
            );
        } else {
            for violation in &entry.evaluation.violations {
                let (rule_id, msg) = violation_summary_with_limit(violation, symbol_limit);
                let name = format!("{} [{rule_id}]", entry.path);
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"bincompat.check\" name=\"{}\">",
                    xml_attr(&name)
                );
                let _ = writeln!(
                    out,
                    "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                    xml_attr(rule_id),
                    xml_attr(&msg),
                    xml_text(&format!("{}: [{rule_id}] {msg}", entry.path))
                );
                out.push_str("    </testcase>\n");
            }
        }
    }
    for lib in tree_ctx.missing {
        let name = format!("missing-dependency: {lib}");
        let msg = format!("unresolved DT_NEEDED library: {lib}");
        let _ = writeln!(
            out,
            "    <testcase classname=\"bincompat.check.tree\" name=\"{}\">",
            xml_attr(&name)
        );
        if tree_ctx.fail_on_missing {
            let _ = writeln!(
                out,
                "      <failure type=\"MissingDependency\" message=\"{}\">{}</failure>",
                xml_attr(&msg),
                xml_text(&msg)
            );
        } else {
            let _ = writeln!(out, "      <skipped message=\"{}\"/>", xml_attr(&msg));
        }
        out.push_str("    </testcase>\n");
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn render_diff_junit(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let tests = if diff.passed {
        1
    } else {
        diff.regressions.len()
    };
    let failures = diff.regressions.len();
    let mut out = String::with_capacity(failures.saturating_mul(256) + 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"bincompat\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"bincompat diff\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"0\">"
    );
    if diff.passed {
        let pair = format!("{baseline_label} -> {candidate_label}");
        let _ = writeln!(
            out,
            "    <testcase classname=\"bincompat.diff\" name=\"{}\"/>",
            xml_attr(&pair)
        );
    } else {
        for reg in &diff.regressions {
            let (rule_id, msg) = regression_summary(reg);
            let name = format!("{candidate_label} [{rule_id}]");
            let _ = writeln!(
                out,
                "    <testcase classname=\"bincompat.diff\" name=\"{}\">",
                xml_attr(&name)
            );
            let _ = writeln!(
                out,
                "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                xml_attr(rule_id),
                xml_attr(&msg),
                xml_text(&format!(
                    "{baseline_label} -> {candidate_label}: [{rule_id}] {msg}"
                ))
            );
            out.push_str("    </testcase>\n");
        }
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn render_batch_diff_junit(report: &BatchDiffReport) -> String {
    let mut tests = 0usize;
    let mut failures = 0usize;
    let mut skipped = 0usize;
    for entry in &report.entries {
        if entry.diff.passed {
            tests += 1;
        } else {
            let n = entry.diff.regressions.len();
            tests += n;
            failures += n;
        }
    }
    let inventory_count = report.added.len() + report.removed.len();
    tests += inventory_count;
    skipped += inventory_count;

    let mut out = String::with_capacity(tests.saturating_mul(256) + 256);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"bincompat\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"bincompat diff\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\">"
    );
    for entry in &report.entries {
        if entry.diff.passed {
            let _ = writeln!(
                out,
                "    <testcase classname=\"bincompat.diff\" name=\"{}\"/>",
                xml_attr(&entry.relative_path)
            );
        } else {
            for reg in &entry.diff.regressions {
                let (rule_id, msg) = regression_summary(reg);
                let name = format!("{} [{rule_id}]", entry.relative_path);
                let _ = writeln!(
                    out,
                    "    <testcase classname=\"bincompat.diff\" name=\"{}\">",
                    xml_attr(&name)
                );
                let _ = writeln!(
                    out,
                    "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                    xml_attr(rule_id),
                    xml_attr(&msg),
                    xml_text(&format!("{}: [{rule_id}] {msg}", entry.relative_path))
                );
                out.push_str("    </testcase>\n");
            }
        }
    }
    for rel in &report.added {
        let name = format!("added: {rel}");
        let _ = writeln!(
            out,
            "    <testcase classname=\"bincompat.diff.inventory\" name=\"{}\">",
            xml_attr(&name)
        );
        out.push_str("      <skipped message=\"added binary (no baseline counterpart)\"/>\n");
        out.push_str("    </testcase>\n");
    }
    for rel in &report.removed {
        let name = format!("removed: {rel}");
        let _ = writeln!(
            out,
            "    <testcase classname=\"bincompat.diff.inventory\" name=\"{}\">",
            xml_attr(&name)
        );
        out.push_str("      <skipped message=\"removed binary (no candidate counterpart)\"/>\n");
        out.push_str("    </testcase>\n");
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

/// Appends a single strict RFC 4180 CSV field to `out`, quoting with `"` and
/// doubling interior quotes whenever `field` contains `,`, `"`, `\r`, or `\n`.
pub(crate) fn push_csv_field(out: &mut String, field: &str) {
    let needs_quotes = field
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b',' | b'"' | b'\r' | b'\n'));
    if !needs_quotes {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

const SCAN_CHECK_CSV_HEADER: &str =
    "path,arch,kind,soname,max_glibc,max_glibcxx,status,errors,warnings,diagnostics\n";

fn csv_binary_kind(analysis: &BinaryAnalysis) -> &str {
    if !analysis.is_dynamic {
        if analysis.hardening.pie == PieStatus::Pie {
            "static-pie"
        } else if analysis.elf_type == "ET_REL" {
            "relocatable"
        } else {
            "static"
        }
    } else {
        match analysis.hardening.pie {
            PieStatus::Dso => "dso",
            PieStatus::Pie => "pie",
            PieStatus::NoPie => "no-pie",
            PieStatus::NotApplicable => analysis.elf_type.as_str(),
        }
    }
}

fn push_scan_csv_row(out: &mut String, path_label: &str, analysis: &BinaryAnalysis) {
    let max_glibc = analysis
        .max_versions
        .get("GLIBC")
        .map(ToString::to_string)
        .unwrap_or_default();
    let max_glibcxx = analysis
        .max_versions
        .get("GLIBCXX")
        .map(ToString::to_string)
        .unwrap_or_default();
    let warnings = usize::from(analysis.has_textrel) + usize::from(analysis.rpath.is_some());

    let mut diag = String::with_capacity(96);
    let _ = write!(
        diag,
        "pie={}; relro={}; nx={}; canary={}",
        analysis.hardening.pie.as_str(),
        analysis.hardening.relro.as_str(),
        analysis.hardening.nx.as_str(),
        if analysis.hardening.stack_canary {
            "yes"
        } else {
            "no"
        }
    );
    if analysis.has_dt_relr {
        diag.push_str("; dt_relr=yes");
    }
    if analysis.has_textrel {
        diag.push_str("; textrel=yes");
    }
    if let Some(rpath) = analysis.rpath.as_deref() {
        diag.push_str("; rpath=");
        diag.push_str(rpath);
    }

    push_csv_field(out, path_label);
    out.push(',');
    push_csv_field(out, &analysis.machine);
    out.push(',');
    push_csv_field(out, csv_binary_kind(analysis));
    out.push(',');
    push_csv_field(out, analysis.soname.as_deref().unwrap_or(""));
    out.push(',');
    push_csv_field(out, &max_glibc);
    out.push(',');
    push_csv_field(out, &max_glibcxx);
    let _ = write!(out, ",ok,0,{warnings},");
    push_csv_field(out, &diag);
    out.push('\n');
}

fn render_scan_csv(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(SCAN_CHECK_CSV_HEADER);
    push_scan_csv_row(&mut out, path_label, analysis);
    out
}

fn render_batch_scan_csv(entries: &[BatchScanEntry]) -> String {
    let mut out = String::with_capacity(128 + entries.len().saturating_mul(160));
    out.push_str(SCAN_CHECK_CSV_HEADER);
    for entry in entries {
        push_scan_csv_row(&mut out, &entry.path, &entry.analysis);
    }
    out
}

fn write_batch_scan_csv<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchScanEntry],
) -> std::io::Result<()> {
    writer.write_all(SCAN_CHECK_CSV_HEADER.as_bytes())?;
    let mut buf = String::with_capacity(4096);
    for entry in entries {
        push_scan_csv_row(&mut buf, &entry.path, &entry.analysis);
        if buf.len() >= 16_384 {
            writer.write_all(buf.as_bytes())?;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        writer.write_all(buf.as_bytes())?;
    }
    Ok(())
}

fn push_check_csv_row(
    out: &mut String,
    path_label: &str,
    analysis: &BinaryAnalysis,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) {
    let max_glibc = analysis
        .max_versions
        .get("GLIBC")
        .map(ToString::to_string)
        .unwrap_or_default();
    let max_glibcxx = analysis
        .max_versions
        .get("GLIBCXX")
        .map(ToString::to_string)
        .unwrap_or_default();
    let status = if eval.passed { "pass" } else { "fail" };
    let errors = eval.violations.len();
    let warnings = eval.suppressed_symbols.len();

    let mut diag = String::new();
    for (idx, violation) in eval.violations.iter().enumerate() {
        if idx > 0 {
            diag.push_str("; ");
        }
        let (rule_id, summary) = violation_summary_with_limit(violation, symbol_limit);
        let _ = write!(diag, "[{rule_id}] {summary}");
    }
    if !eval.suppressed_symbols.is_empty() {
        if !diag.is_empty() {
            diag.push_str("; ");
        }
        diag.push_str("suppressed: ");
        for (idx, sym) in eval.suppressed_symbols.iter().enumerate() {
            if idx > 0 {
                diag.push_str(", ");
            }
            diag.push_str(sym);
        }
    }

    push_csv_field(out, path_label);
    out.push(',');
    push_csv_field(out, &analysis.machine);
    out.push(',');
    push_csv_field(out, csv_binary_kind(analysis));
    out.push(',');
    push_csv_field(out, analysis.soname.as_deref().unwrap_or(""));
    out.push(',');
    push_csv_field(out, &max_glibc);
    out.push(',');
    push_csv_field(out, &max_glibcxx);
    let _ = write!(out, ",{status},{errors},{warnings},");
    push_csv_field(out, &diag);
    out.push('\n');
}

fn push_tree_missing_csv_row(out: &mut String, missing_lib: &str, fail_on_missing: bool) {
    push_csv_field(out, missing_lib);
    out.push_str(",,missing,");
    push_csv_field(out, missing_lib);
    if fail_on_missing {
        out.push_str(",,,fail,1,0,missing transitive DT_NEEDED library\n");
    } else {
        out.push_str(",,,warn,0,1,missing transitive DT_NEEDED library\n");
    }
}

fn render_check_csv(
    path_label: &str,
    analysis: &BinaryAnalysis,
    eval: &PolicyEvaluation,
    symbol_limit: usize,
) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(SCAN_CHECK_CSV_HEADER);
    push_check_csv_row(&mut out, path_label, analysis, eval, symbol_limit);
    out
}

fn render_batch_check_csv(
    entries: &[BatchCheckEntry],
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> String {
    let mut out =
        String::with_capacity(128 + (entries.len() + tree_ctx.missing.len()).saturating_mul(160));
    out.push_str(SCAN_CHECK_CSV_HEADER);
    for entry in entries {
        push_check_csv_row(
            &mut out,
            &entry.path,
            &entry.analysis,
            &entry.evaluation,
            symbol_limit,
        );
    }
    for missing in tree_ctx.missing {
        push_tree_missing_csv_row(&mut out, missing, tree_ctx.fail_on_missing);
    }
    out
}

fn write_batch_check_csv<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchCheckEntry],
    symbol_limit: usize,
    tree_ctx: TreeCheckCtx<'_>,
) -> std::io::Result<()> {
    writer.write_all(SCAN_CHECK_CSV_HEADER.as_bytes())?;
    let mut buf = String::with_capacity(4096);
    for entry in entries {
        push_check_csv_row(
            &mut buf,
            &entry.path,
            &entry.analysis,
            &entry.evaluation,
            symbol_limit,
        );
        if buf.len() >= 16_384 {
            writer.write_all(buf.as_bytes())?;
            buf.clear();
        }
    }
    for missing in tree_ctx.missing {
        push_tree_missing_csv_row(&mut buf, missing, tree_ctx.fail_on_missing);
        if buf.len() >= 16_384 {
            writer.write_all(buf.as_bytes())?;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        writer.write_all(buf.as_bytes())?;
    }
    Ok(())
}

const DIFF_CSV_HEADER: &str = "path,baseline,candidate,status,change_kind,rule_id,subject,detail\n";
const TARGETS_CSV_HEADER: &str = "id,display_name,libc,glibc,glibcxx,supports_dt_relr,aliases\n";

fn render_targets_csv() -> String {
    let mut out = String::with_capacity(1024);
    out.push_str(TARGETS_CSV_HEADER);
    for d in DISTRO_BASELINES {
        push_csv_field(&mut out, d.id);
        out.push(',');
        push_csv_field(&mut out, d.display_name);
        out.push_str(",glibc,");
        push_csv_field(&mut out, d.glibc);
        out.push(',');
        push_csv_field(&mut out, d.glibcxx);
        out.push(',');
        out.push_str(if d.supports_dt_relr { "true" } else { "false" });
        out.push(',');
        push_csv_field(&mut out, &target_aliases(d.id).join(";"));
        out.push('\n');
    }
    push_csv_field(&mut out, "alpine");
    out.push(',');
    push_csv_field(&mut out, "Alpine Linux (musl)");
    out.push_str(",musl,,,true,");
    push_csv_field(&mut out, &target_aliases("alpine").join(";"));
    out.push('\n');
    out
}

fn diff_regression_subject(reg: &DiffRegression) -> String {
    match reg {
        DiffRegression::AddedNeeded { library } => library.clone(),
        DiffRegression::VersionBumped {
            family, raw_tag, ..
        } => format!("{family}:{raw_tag}"),
        DiffRegression::AddedAbiTag { tag, .. } => tag.clone(),
        DiffRegression::AddedRpath { kind, value } => format!("{kind}:{value}"),
        DiffRegression::HardeningRegressed { control, .. } => control.clone(),
        DiffRegression::InterpreterChanged { candidate, .. } => {
            candidate.as_deref().unwrap_or("none").to_string()
        }
        DiffRegression::X86IsaNoteBumped { after, .. } => format!("x86-64-v{after}"),
        DiffRegression::RemovedExportedSymbol { symbol } => symbol.clone(),
        DiffRegression::ExportedVersionDefChanged { version, .. } => version.clone(),
        DiffRegression::IncompatibleExportChange { symbol, .. } => symbol.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn push_diff_csv_row(
    out: &mut String,
    path: &str,
    baseline: &str,
    candidate: &str,
    status: &str,
    change_kind: &str,
    rule_id: &str,
    subject: &str,
    detail: &str,
) {
    push_csv_field(out, path);
    out.push(',');
    push_csv_field(out, baseline);
    out.push(',');
    push_csv_field(out, candidate);
    out.push(',');
    push_csv_field(out, status);
    out.push(',');
    push_csv_field(out, change_kind);
    out.push(',');
    push_csv_field(out, rule_id);
    out.push(',');
    push_csv_field(out, subject);
    out.push(',');
    push_csv_field(out, detail);
    out.push('\n');
}

fn push_binary_diff_csv_rows(
    out: &mut String,
    path: &str,
    baseline: &str,
    candidate: &str,
    diff: &BinaryDiff,
) {
    let status = if diff.passed { "pass" } else { "fail" };
    let mut rows: Vec<(u8, &str, &str, String, String)> = Vec::new();

    for reg in &diff.regressions {
        let (rule_id, detail) = regression_summary(reg);
        let subject = diff_regression_subject(reg);
        rows.push((0, "regression", rule_id, subject, detail));
    }

    for lib in &diff.improvements.removed_needed {
        rows.push((
            1,
            "improvement",
            "",
            lib.clone(),
            format!("removed DT_NEEDED library: {lib}"),
        ));
    }
    for (family, old_ver, new_ver) in &diff.improvements.lowered_versions {
        let after = new_ver
            .as_ref()
            .map_or_else(|| "none".to_string(), ToString::to_string);
        rows.push((
            1,
            "improvement",
            "",
            family.clone(),
            format!("{family} floor lowered ({old_ver} -> {after})"),
        ));
    }
    for (lib, tag) in &diff.improvements.removed_abi_tags {
        rows.push((
            1,
            "improvement",
            "",
            tag.clone(),
            format!("removed ABI tag {tag} ({lib})"),
        ));
    }
    for (kind, value) in &diff.improvements.removed_rpath {
        rows.push((
            1,
            "improvement",
            "",
            format!("{kind}:{value}"),
            format!("removed {kind}: {value}"),
        ));
    }
    for (control, before, after) in &diff.improvements.hardening_improved {
        rows.push((
            1,
            "improvement",
            "",
            control.clone(),
            format!("hardening {control} improved ({before} -> {after})"),
        ));
    }
    if let Some((before, after)) = diff.improvements.lowered_x86_isa_note {
        let next = after.map_or_else(|| "none".to_string(), |lvl| format!("x86-64-v{lvl}"));
        rows.push((
            1,
            "improvement",
            "",
            format!("x86-64-v{before}"),
            format!("GNU_PROPERTY_X86_ISA_1_NEEDED level lowered (x86-64-v{before} -> {next})"),
        ));
    }
    for sym in &diff.improvements.added_exports {
        rows.push((
            1,
            "improvement",
            "",
            sym.clone(),
            format!("added exported symbol: {sym}"),
        ));
    }
    for vd in &diff.improvements.added_verdefs {
        rows.push((
            1,
            "improvement",
            "",
            vd.clone(),
            format!("added exported version definition: {vd}"),
        ));
    }

    if rows.is_empty() {
        push_diff_csv_row(
            out,
            path,
            baseline,
            candidate,
            status,
            "unchanged",
            "",
            "",
            "no regressions or improvements",
        );
        return;
    }

    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.2.cmp(b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });

    for (_, change_kind, rule_id, subject, detail) in rows {
        push_diff_csv_row(
            out,
            path,
            baseline,
            candidate,
            status,
            change_kind,
            rule_id,
            &subject,
            &detail,
        );
    }
}

fn render_diff_csv(baseline_label: &str, candidate_label: &str, diff: &BinaryDiff) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(DIFF_CSV_HEADER);
    push_binary_diff_csv_rows(
        &mut out,
        candidate_label,
        baseline_label,
        candidate_label,
        diff,
    );
    out
}

fn render_batch_diff_csv(report: &BatchDiffReport) -> String {
    let mut out = String::with_capacity(
        128 + (report.entries.len() + report.added.len() + report.removed.len())
            .saturating_mul(160),
    );
    out.push_str(DIFF_CSV_HEADER);
    for entry in &report.entries {
        push_binary_diff_csv_rows(
            &mut out,
            &entry.relative_path,
            &entry.baseline_path,
            &entry.candidate_path,
            &entry.diff,
        );
    }
    for rel in &report.added {
        push_diff_csv_row(
            &mut out,
            rel,
            "",
            rel,
            "pass",
            "added_binary",
            "",
            rel,
            "binary added in candidate",
        );
    }
    for rel in &report.removed {
        push_diff_csv_row(
            &mut out,
            rel,
            rel,
            "",
            "pass",
            "removed_binary",
            "",
            rel,
            "binary removed from candidate",
        );
    }
    out
}

const FLEET_SUMMARY_TOP_LIMIT: usize = 20;
const FLEET_SUMMARY_CSV_HEADER: &str = "section,key,count\n";

/// Mode of a fleet-wide ABI summary (`scan` vs `check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetSummaryMode {
    Scan,
    Check,
}

impl FleetSummaryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Check => "check",
        }
    }
}

/// One labeled histogram bucket sorted descending by `count`, then ascending by `key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryCountBucket {
    pub key: String,
    pub count: usize,
}

/// Fleet-wide ABI, hardening, and policy summary produced by
/// `bincompat scan --summary` and `bincompat check --summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSummary {
    pub mode: FleetSummaryMode,
    pub tree_mode: bool,
    pub total_binaries: usize,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub total_violations: usize,
    pub suppressed_symbols: usize,
    pub missing_libraries: Vec<String>,
    pub fail_on_missing: bool,
    pub skipped_non_elf: usize,
    pub excluded: usize,
    pub by_arch: Vec<SummaryCountBucket>,
    pub by_kind: Vec<SummaryCountBucket>,
    pub glibc_histogram: Vec<SummaryCountBucket>,
    pub glibcxx_histogram: Vec<SummaryCountBucket>,
    pub rule_counts: Vec<SummaryCountBucket>,
    pub top_offending_symbols: Vec<SummaryCountBucket>,
    pub top_offending_binaries: Vec<SummaryCountBucket>,
}

fn sorted_buckets(map: BTreeMap<String, usize>, limit: Option<usize>) -> Vec<SummaryCountBucket> {
    let mut out: Vec<SummaryCountBucket> = map
        .into_iter()
        .map(|(key, count)| SummaryCountBucket { key, count })
        .collect();
    out.sort_by(|a, b| {
        Reverse(a.count)
            .cmp(&Reverse(b.count))
            .then_with(|| a.key.cmp(&b.key))
    });
    if let Some(max_items) = limit {
        out.truncate(max_items);
    }
    out
}

fn violation_rule_id(violation: &Violation) -> &'static str {
    match violation {
        Violation::VersionExceeded { .. } => "BC001",
        Violation::ForbiddenAbiTag { .. } => "BC002",
        Violation::ForbiddenRpath { .. } => "BC003",
        Violation::MissingPie { .. } => "BC004",
        Violation::InsufficientRelro { .. } => "BC005",
        Violation::MissingNx { .. } => "BC006",
        Violation::MissingStackCanary => "BC007",
        Violation::IncompatibleLibc { .. } => "BC008",
        Violation::ForbiddenNeeded { .. } => "BC009",
        Violation::DisallowedNeeded { .. } => "BC010",
        Violation::MissingFortify => "BC011",
        Violation::ForbiddenTextrel => "BC012",
        Violation::MissingCet => "BC013",
        Violation::MissingBti => "BC014",
        Violation::MissingPac => "BC015",
        Violation::X86IsaNoteExceeded { .. } => "BC016",
        Violation::RemovedExportedSymbol { .. } => "BC201",
        Violation::ExportedVersionDefChanged { .. } => "BC202",
        Violation::IncompatibleExportChange { .. } => "BC203",
    }
}

fn record_analysis_histograms(
    analysis: &BinaryAnalysis,
    arch_counts: &mut BTreeMap<String, usize>,
    kind_counts: &mut BTreeMap<String, usize>,
    glibc_counts: &mut BTreeMap<String, usize>,
    glibcxx_counts: &mut BTreeMap<String, usize>,
) {
    *arch_counts.entry(analysis.machine.clone()).or_insert(0) += 1;
    *kind_counts
        .entry(csv_binary_kind(analysis).to_string())
        .or_insert(0) += 1;
    let glibc_key = analysis
        .max_versions
        .get("GLIBC")
        .map(ToString::to_string)
        .unwrap_or_else(|| "(none)".to_string());
    *glibc_counts.entry(glibc_key).or_insert(0) += 1;
    let glibcxx_key = analysis
        .max_versions
        .get("GLIBCXX")
        .map(ToString::to_string)
        .unwrap_or_else(|| "(none)".to_string());
    *glibcxx_counts.entry(glibcxx_key).or_insert(0) += 1;
}

/// Aggregates a single-file or multi-binary `bincompat scan` sweep into a [`FleetSummary`].
pub fn summarize_scan(
    entries: &[BatchScanEntry],
    skipped_non_elf: usize,
    excluded: usize,
) -> FleetSummary {
    let mut arch_counts = BTreeMap::new();
    let mut kind_counts = BTreeMap::new();
    let mut glibc_counts = BTreeMap::new();
    let mut glibcxx_counts = BTreeMap::new();
    let mut passed = 0usize;
    let mut warned = 0usize;

    for entry in entries {
        record_analysis_histograms(
            &entry.analysis,
            &mut arch_counts,
            &mut kind_counts,
            &mut glibc_counts,
            &mut glibcxx_counts,
        );
        if entry.analysis.has_textrel || entry.analysis.rpath.is_some() {
            warned += 1;
        } else {
            passed += 1;
        }
    }

    FleetSummary {
        mode: FleetSummaryMode::Scan,
        tree_mode: false,
        total_binaries: entries.len(),
        passed,
        warned,
        failed: 0,
        total_violations: 0,
        suppressed_symbols: 0,
        missing_libraries: Vec::new(),
        fail_on_missing: false,
        skipped_non_elf,
        excluded,
        by_arch: sorted_buckets(arch_counts, None),
        by_kind: sorted_buckets(kind_counts, None),
        glibc_histogram: sorted_buckets(glibc_counts, None),
        glibcxx_histogram: sorted_buckets(glibcxx_counts, None),
        rule_counts: Vec::new(),
        top_offending_symbols: Vec::new(),
        top_offending_binaries: Vec::new(),
    }
}

fn summarize_check_inner(
    entries: &[BatchCheckEntry],
    tree_mode: bool,
    missing_libraries: Vec<String>,
    fail_on_missing: bool,
    skipped_non_elf: usize,
    excluded: usize,
) -> FleetSummary {
    let mut arch_counts = BTreeMap::new();
    let mut kind_counts = BTreeMap::new();
    let mut glibc_counts = BTreeMap::new();
    let mut glibcxx_counts = BTreeMap::new();
    let mut rule_counts = BTreeMap::new();
    let mut symbol_counts = BTreeMap::new();
    let mut binary_counts = BTreeMap::new();
    let mut passed = 0usize;
    let mut warned = 0usize;
    let mut failed = 0usize;
    let mut total_violations = 0usize;
    let mut suppressed_symbols = 0usize;

    for entry in entries {
        record_analysis_histograms(
            &entry.analysis,
            &mut arch_counts,
            &mut kind_counts,
            &mut glibc_counts,
            &mut glibcxx_counts,
        );
        suppressed_symbols += entry.evaluation.suppressed_symbols.len();
        if !entry.evaluation.passed {
            failed += 1;
        } else if !entry.evaluation.suppressed_symbols.is_empty() {
            warned += 1;
        } else {
            passed += 1;
        }

        let vcount = entry.evaluation.violations.len();
        total_violations += vcount;
        if vcount > 0 {
            *binary_counts.entry(entry.path.clone()).or_insert(0) += vcount;
        }

        for violation in &entry.evaluation.violations {
            let rule_id = violation_rule_id(violation);
            *rule_counts.entry(rule_id.to_string()).or_insert(0) += 1;
            match violation {
                Violation::VersionExceeded {
                    raw_tag, symbols, ..
                } => {
                    for sym in symbols {
                        let key = format!("{}@{raw_tag}", sym.name);
                        *symbol_counts.entry(key).or_insert(0) += 1;
                    }
                }
                Violation::ForbiddenAbiTag { tag, symbols, .. } => {
                    if symbols.is_empty() {
                        *symbol_counts.entry(tag.clone()).or_insert(0) += 1;
                    } else {
                        for sym in symbols {
                            let key = format!("{}@{tag}", sym.name);
                            *symbol_counts.entry(key).or_insert(0) += 1;
                        }
                    }
                }
                Violation::RemovedExportedSymbol { symbol }
                | Violation::IncompatibleExportChange { symbol, .. } => {
                    *symbol_counts.entry(symbol.clone()).or_insert(0) += 1;
                }
                _ => {}
            }
        }
    }

    FleetSummary {
        mode: FleetSummaryMode::Check,
        tree_mode,
        total_binaries: entries.len(),
        passed,
        warned,
        failed,
        total_violations,
        suppressed_symbols,
        missing_libraries,
        fail_on_missing,
        skipped_non_elf,
        excluded,
        by_arch: sorted_buckets(arch_counts, None),
        by_kind: sorted_buckets(kind_counts, None),
        glibc_histogram: sorted_buckets(glibc_counts, None),
        glibcxx_histogram: sorted_buckets(glibcxx_counts, None),
        rule_counts: sorted_buckets(rule_counts, None),
        top_offending_symbols: sorted_buckets(symbol_counts, Some(FLEET_SUMMARY_TOP_LIMIT)),
        top_offending_binaries: sorted_buckets(binary_counts, Some(FLEET_SUMMARY_TOP_LIMIT)),
    }
}

/// Aggregates a single-file or multi-binary `bincompat check` sweep into a [`FleetSummary`].
pub fn summarize_check(
    entries: &[BatchCheckEntry],
    skipped_non_elf: usize,
    excluded: usize,
) -> FleetSummary {
    summarize_check_inner(entries, false, Vec::new(), false, skipped_non_elf, excluded)
}

/// Aggregates a `bincompat check --tree` closure into a [`FleetSummary`].
pub fn summarize_tree_check(
    report: &TreeCheckReport,
    skipped_non_elf: usize,
    excluded: usize,
) -> FleetSummary {
    summarize_check_inner(
        &report.entries,
        true,
        report.missing_libraries.clone(),
        report.fail_on_missing,
        skipped_non_elf,
        excluded,
    )
}

/// Renders a fleet-wide `scan --summary` or `check --summary` report in `text`,
/// `json`, `markdown`, or strict RFC 4180 `csv` format.
pub fn render_fleet_summary(format: OutputFormat, summary: &FleetSummary) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_fleet_summary_text(summary)),
        OutputFormat::Json => Ok(render_fleet_summary_json(summary)),
        OutputFormat::Markdown => Ok(render_fleet_summary_markdown(summary)),
        OutputFormat::Csv => Ok(render_fleet_summary_csv(summary)),
        other => Err(BincompatError::InvalidArgument(format!(
            "{} --summary does not support --format {} (expected text, json, markdown, or csv)",
            summary.mode.as_str(),
            other.as_str()
        ))),
    }
}

fn format_buckets_inline(buckets: &[SummaryCountBucket]) -> String {
    if buckets.is_empty() {
        return "(none)".to_string();
    }
    buckets
        .iter()
        .map(|b| format!("{}: {}", b.key, b.count))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_text_histogram(
    out: &mut String,
    title: &str,
    col_header: &str,
    buckets: &[SummaryCountBucket],
) {
    let _ = writeln!(out, "\n{title}:");
    if buckets.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    let key_width = buckets
        .iter()
        .map(|b| b.key.chars().count())
        .max()
        .unwrap_or(col_header.len())
        .max(col_header.len());
    let _ = writeln!(out, "  {:<key_width$}  {:>8}", col_header, "COUNT");
    for bucket in buckets {
        let _ = writeln!(out, "  {:<key_width$}  {:>8}", bucket.key, bucket.count);
    }
}

fn render_fleet_summary_text(summary: &FleetSummary) -> String {
    let mut out = String::with_capacity(1024);
    let mode_label = match (summary.mode, summary.tree_mode) {
        (FleetSummaryMode::Scan, _) => "scan --summary",
        (FleetSummaryMode::Check, true) => "check --tree --summary",
        (FleetSummaryMode::Check, false) => "check --summary",
    };
    let _ = writeln!(
        out,
        "bincompat {mode_label}: {} binary/binaries (pass: {}, warn: {}, fail: {})",
        summary.total_binaries, summary.passed, summary.warned, summary.failed
    );
    if summary.mode == FleetSummaryMode::Check {
        let _ = writeln!(
            out,
            "  Violations: {} | Suppressed symbols: {}",
            summary.total_violations, summary.suppressed_symbols
        );
    }
    if summary.tree_mode && !summary.missing_libraries.is_empty() {
        let _ = writeln!(
            out,
            "  Missing transitive libraries ({}{}): {}",
            summary.missing_libraries.len(),
            if summary.fail_on_missing {
                ", fail-on-missing"
            } else {
                ""
            },
            summary.missing_libraries.join(", ")
        );
    }
    if summary.skipped_non_elf > 0 || summary.excluded > 0 {
        let _ = writeln!(
            out,
            "  Skipped non-ELF: {} | Excluded: {}",
            summary.skipped_non_elf, summary.excluded
        );
    }
    let _ = writeln!(
        out,
        "  Architectures: {}",
        format_buckets_inline(&summary.by_arch)
    );
    let _ = writeln!(
        out,
        "  ELF kinds:     {}",
        format_buckets_inline(&summary.by_kind)
    );

    write_text_histogram(
        &mut out,
        "Max GLIBC Histogram",
        "GLIBC",
        &summary.glibc_histogram,
    );
    write_text_histogram(
        &mut out,
        "Max GLIBCXX Histogram",
        "GLIBCXX",
        &summary.glibcxx_histogram,
    );

    if summary.mode == FleetSummaryMode::Check {
        write_text_histogram(&mut out, "Rule Violations", "RULE", &summary.rule_counts);
        write_text_histogram(
            &mut out,
            "Top Offending Symbols",
            "SYMBOL",
            &summary.top_offending_symbols,
        );
        write_text_histogram(
            &mut out,
            "Top Offending Binaries/DSOs",
            "BINARY",
            &summary.top_offending_binaries,
        );
    }
    out
}

fn push_buckets_json(out: &mut String, buckets: &[SummaryCountBucket]) {
    if buckets.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, bucket) in buckets.iter().enumerate() {
        out.push_str("    {\"key\": ");
        push_json_str(out, &bucket.key);
        let _ = write!(out, ", \"count\": {}}}", bucket.count);
        if idx + 1 < buckets.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]");
}

fn render_fleet_summary_json(summary: &FleetSummary) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": ");
    push_json_str(&mut out, summary.mode.as_str());
    let _ = writeln!(
        out,
        ",\n  \"summary_mode\": true,\n  \"tree_mode\": {},",
        summary.tree_mode
    );
    let _ = writeln!(
        out,
        "  \"totals\": {{\"total_binaries\": {}, \"passed\": {}, \"warned\": {}, \"failed\": {}, \"total_violations\": {}, \"suppressed_symbols\": {}, \"missing_libraries\": {}, \"fail_on_missing\": {}, \"skipped_non_elf\": {}, \"excluded\": {}}},",
        summary.total_binaries,
        summary.passed,
        summary.warned,
        summary.failed,
        summary.total_violations,
        summary.suppressed_symbols,
        summary.missing_libraries.len(),
        summary.fail_on_missing,
        summary.skipped_non_elf,
        summary.excluded,
    );
    out.push_str("  \"missing_libraries\": [");
    for (idx, lib) in summary.missing_libraries.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, lib);
    }
    out.push_str("],\n  \"by_arch\": ");
    push_buckets_json(&mut out, &summary.by_arch);
    out.push_str(",\n  \"by_kind\": ");
    push_buckets_json(&mut out, &summary.by_kind);
    out.push_str(",\n  \"glibc_histogram\": ");
    push_buckets_json(&mut out, &summary.glibc_histogram);
    out.push_str(",\n  \"glibcxx_histogram\": ");
    push_buckets_json(&mut out, &summary.glibcxx_histogram);
    out.push_str(",\n  \"rule_counts\": ");
    push_buckets_json(&mut out, &summary.rule_counts);
    out.push_str(",\n  \"top_offending_symbols\": ");
    push_buckets_json(&mut out, &summary.top_offending_symbols);
    out.push_str(",\n  \"top_offending_binaries\": ");
    push_buckets_json(&mut out, &summary.top_offending_binaries);
    out.push_str("\n}\n");
    out
}

fn write_md_bucket_table(
    out: &mut String,
    heading: &str,
    col: &str,
    buckets: &[SummaryCountBucket],
) {
    let _ = writeln!(out, "\n## {heading}\n");
    if buckets.is_empty() {
        out.push_str("None.\n");
        return;
    }
    let _ = writeln!(out, "| {col} | Count |");
    out.push_str("| :--- | ---: |\n");
    for bucket in buckets {
        let _ = writeln!(out, "| `{}` | {} |", md_escape(&bucket.key), bucket.count);
    }
}

fn render_fleet_summary_markdown(summary: &FleetSummary) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "# bincompat {} summary\n", summary.mode.as_str());
    let _ = writeln!(
        out,
        "- **Binaries scanned**: {} (pass: {}, warn: {}, fail: {})",
        summary.total_binaries, summary.passed, summary.warned, summary.failed
    );
    if summary.mode == FleetSummaryMode::Check {
        let _ = writeln!(
            out,
            "- **Violations**: {} (suppressed symbols: {})",
            summary.total_violations, summary.suppressed_symbols
        );
    }
    if summary.tree_mode && !summary.missing_libraries.is_empty() {
        let escaped: Vec<String> = summary
            .missing_libraries
            .iter()
            .map(|m| format!("`{}`", md_escape(m)))
            .collect();
        let _ = writeln!(
            out,
            "- **Missing transitive libraries ({})**: {}",
            summary.missing_libraries.len(),
            escaped.join(", ")
        );
    }
    if summary.skipped_non_elf > 0 || summary.excluded > 0 {
        let _ = writeln!(
            out,
            "- **Discovery skips**: {} non-ELF skipped, {} excluded",
            summary.skipped_non_elf, summary.excluded
        );
    }
    let _ = writeln!(
        out,
        "- **Architectures**: {}",
        md_escape(&format_buckets_inline(&summary.by_arch))
    );
    let _ = writeln!(
        out,
        "- **ELF kinds**: {}",
        md_escape(&format_buckets_inline(&summary.by_kind))
    );

    write_md_bucket_table(
        &mut out,
        "Max GLIBC Histogram",
        "GLIBC",
        &summary.glibc_histogram,
    );
    write_md_bucket_table(
        &mut out,
        "Max GLIBCXX Histogram",
        "GLIBCXX",
        &summary.glibcxx_histogram,
    );
    if summary.mode == FleetSummaryMode::Check {
        write_md_bucket_table(&mut out, "Rule Violations", "Rule", &summary.rule_counts);
        write_md_bucket_table(
            &mut out,
            "Top Offending Symbols",
            "Symbol",
            &summary.top_offending_symbols,
        );
        write_md_bucket_table(
            &mut out,
            "Top Offending Binaries/DSOs",
            "Binary",
            &summary.top_offending_binaries,
        );
    }
    out
}

fn push_summary_csv_row(out: &mut String, section: &str, key: &str, count: usize) {
    push_csv_field(out, section);
    out.push(',');
    push_csv_field(out, key);
    let _ = writeln!(out, ",{count}");
}

fn render_fleet_summary_csv(summary: &FleetSummary) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(FLEET_SUMMARY_CSV_HEADER);
    push_summary_csv_row(&mut out, "totals", "total_binaries", summary.total_binaries);
    push_summary_csv_row(&mut out, "totals", "passed", summary.passed);
    push_summary_csv_row(&mut out, "totals", "warned", summary.warned);
    push_summary_csv_row(&mut out, "totals", "failed", summary.failed);
    if summary.mode == FleetSummaryMode::Check {
        push_summary_csv_row(&mut out, "totals", "violations", summary.total_violations);
        push_summary_csv_row(
            &mut out,
            "totals",
            "suppressed_symbols",
            summary.suppressed_symbols,
        );
        if summary.tree_mode {
            push_summary_csv_row(
                &mut out,
                "totals",
                "missing_libraries",
                summary.missing_libraries.len(),
            );
        }
    }
    for b in &summary.by_arch {
        push_summary_csv_row(&mut out, "arch", &b.key, b.count);
    }
    for b in &summary.by_kind {
        push_summary_csv_row(&mut out, "kind", &b.key, b.count);
    }
    for b in &summary.glibc_histogram {
        push_summary_csv_row(&mut out, "glibc", &b.key, b.count);
    }
    for b in &summary.glibcxx_histogram {
        push_summary_csv_row(&mut out, "glibcxx", &b.key, b.count);
    }
    for b in &summary.rule_counts {
        push_summary_csv_row(&mut out, "rule", &b.key, b.count);
    }
    for b in &summary.top_offending_symbols {
        push_summary_csv_row(&mut out, "offending_symbol", &b.key, b.count);
    }
    for b in &summary.top_offending_binaries {
        push_summary_csv_row(&mut out, "offending_binary", &b.key, b.count);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_rfc4180_csv_fields_with_commas_quotes_and_newlines() {
        let mut out = String::new();
        push_csv_field(&mut out, "plain.so");
        assert_eq!(out, "plain.so");

        out.clear();
        push_csv_field(&mut out, "dir, \"v1\"\nnext\r/app");
        assert_eq!(out, "\"dir, \"\"v1\"\"\nnext\r/app\"");
    }

    #[test]
    fn escapes_rfc8259_json_control_and_quote_chars() {
        assert_eq!(
            json_str("a\"b\\c\n\r\t\u{0001}"),
            "\"a\\\"b\\\\c\\n\\r\\t\\u0001\""
        );
    }

    #[test]
    fn parses_output_formats() {
        assert_eq!(OutputFormat::parse("text").unwrap(), OutputFormat::Text);
        assert_eq!(OutputFormat::parse("JSON").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse("md").unwrap(), OutputFormat::Markdown);
        assert_eq!(
            OutputFormat::parse("markdown").unwrap(),
            OutputFormat::Markdown
        );
        assert_eq!(OutputFormat::parse("sarif").unwrap(), OutputFormat::Sarif);
        assert_eq!(OutputFormat::parse("github").unwrap(), OutputFormat::Github);
        assert_eq!(OutputFormat::parse("GITHUB").unwrap(), OutputFormat::Github);
        assert_eq!(OutputFormat::parse("html").unwrap(), OutputFormat::Html);
        assert_eq!(OutputFormat::parse("HTML").unwrap(), OutputFormat::Html);
        assert_eq!(OutputFormat::parse("junit").unwrap(), OutputFormat::Junit);
        assert_eq!(
            OutputFormat::parse("JUNIT-XML").unwrap(),
            OutputFormat::Junit
        );
        assert_eq!(OutputFormat::parse("csv").unwrap(), OutputFormat::Csv);
        assert_eq!(OutputFormat::parse("CSV").unwrap(), OutputFormat::Csv);
        assert_eq!(OutputFormat::Csv.as_str(), "csv");
        assert_eq!(OutputFormat::parse("dot").unwrap(), OutputFormat::Dot);
        assert_eq!(OutputFormat::parse("GRAPHVIZ").unwrap(), OutputFormat::Dot);
        assert_eq!(OutputFormat::Dot.as_str(), "dot");
        assert_eq!(
            OutputFormat::parse("cyclonedx").unwrap(),
            OutputFormat::CycloneDx
        );
        assert_eq!(OutputFormat::parse("CDX").unwrap(), OutputFormat::CycloneDx);
        assert_eq!(
            OutputFormat::parse("sbom").unwrap(),
            OutputFormat::CycloneDx
        );
        assert_eq!(OutputFormat::CycloneDx.as_str(), "cyclonedx");
        assert_eq!(OutputFormat::parse("toml").unwrap(), OutputFormat::Toml);
        assert_eq!(OutputFormat::parse("TOML").unwrap(), OutputFormat::Toml);
        assert_eq!(OutputFormat::Toml.as_str(), "toml");
        assert!(OutputFormat::parse("yaml").is_err());
    }

    #[test]
    fn escapes_xml10_entities_and_strips_illegal_control_chars() {
        assert_eq!(
            xml_attr("a&b<c>d\"e'f\n\r\t\u{0000}\u{0007}\u{000b}\u{001f}"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f&#10;&#13;&#9;"
        );
        assert_eq!(
            xml_text("ok <tag> & \"q\" 's'\n\u{0000}\u{0008}"),
            "ok &lt;tag&gt; &amp; &quot;q&quot; &apos;s&apos;\n"
        );
    }

    #[test]
    fn escapes_markdown_table_cells_and_fences_backtick_code_spans() {
        assert_eq!(md_escape("a\\b|c`d\r\ne\rf\ng"), "a\\\\b\\|c\\`d e f g");
        assert_eq!(md_code("build/app"), "`build/app`");
        assert_eq!(md_code("foo`bar"), "``foo`bar``");
        assert_eq!(md_code("`app`"), "`` `app` ``");
        assert_eq!(md_code("a``b"), "```a``b```");
        assert_eq!(md_code("dir|`x`\r\napp"), "``dir\\|`x` app``");
    }

    #[test]
    fn normalizes_sarif_uris_for_windows_dot_prefix_and_rfc3986() {
        assert_eq!(normalize_sarif_uri("./build/app.elf"), "build/app.elf");
        assert_eq!(normalize_sarif_uri("././dist/app.elf"), "dist/app.elf");
        assert_eq!(
            normalize_sarif_uri(".\\build\\Release\\my app [v1]#2?x=1&y=2%3.elf"),
            "build/Release/my%20app%20%5Bv1%5D%232%3Fx%3D1%26y%3D2%253.elf"
        );
        assert_eq!(
            normalize_sarif_uri("C:\\Users\\dev\\app.elf"),
            "C%3A/Users/dev/app.elf"
        );
        assert_eq!(
            normalize_sarif_uri("unreserved-09._~/bin"),
            "unreserved-09._~/bin"
        );
    }

    #[test]
    fn sarif_rule_indices_match_driver_rules_for_check_and_diff() {
        for rules in [CHECK_SARIF_RULES, DIFF_SARIF_RULES] {
            let items: Vec<(&'static str, String)> = rules
                .iter()
                .map(|rule| (rule.id, format!("msg for {}", rule.id)))
                .collect();
            let sarif = render_sarif_envelope("./build/my app.elf", rules, &items, None, &[]);
            assert!(sarif.contains("\"uri\": \"build/my%20app.elf\""));
            assert!(sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
            for (idx, rule) in rules.iter().enumerate() {
                let expected = format!("\"ruleId\": \"{}\", \"ruleIndex\": {idx}", rule.id);
                assert!(
                    sarif.contains(&expected),
                    "missing {expected} in SARIF:\n{sarif}"
                );
            }
        }
    }

    #[test]
    fn escapes_github_actions_properties_and_data() {
        assert_eq!(
            github_escape_property("a%b:c,d\re\nf"),
            "a%25b%3Ac%2Cd%0De%0Af"
        );
        assert_eq!(
            github_escape_data("100% ok: a, b\r\nline2"),
            "100%25 ok: a, b%0D%0Aline2"
        );
    }
}

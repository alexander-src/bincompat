use std::fmt::Write;

use crate::elf::{BinaryAnalysis, ExportedSymbol, VersionDefinition};
use crate::error::{BincompatError, Result};
use crate::html::{render_batch_exports_html, render_exports_html, HtmlTheme};
use crate::report::{endian_label, OutputFormat};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");

/// Options controlling `bincompat exports` output rendering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportReportOptions<'a> {
    /// Optional `*`/`?` glob matching either bare symbol name or qualified `name@@VER`/`name@VER`.
    pub filter: Option<&'a str>,
    /// HTML theme mode (`auto`, `dark`, or `light`).
    pub theme: HtmlTheme,
}

/// One analyzed binary entry for batch `bincompat exports` rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchExportEntry {
    pub path: String,
    pub analysis: BinaryAnalysis,
}

/// Returns true when `sym` matches a `*`/`?` wildcard filter against either its
/// bare symbol name or its GNU version-qualified name (`foo@@VER` / `foo@VER`).
pub fn export_symbol_matches_glob(pattern: &str, sym: &ExportedSymbol) -> bool {
    wildcard_match(pattern, &sym.name) || wildcard_match(pattern, &sym.qualified_name())
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Renders single-binary `bincompat exports` output in `text`, `json`, or `html` format.
pub fn render_exports(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    options: ExportReportOptions<'_>,
) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_exports_text(path_label, analysis, options.filter)),
        OutputFormat::Json => Ok(render_exports_json(path_label, analysis, options.filter)),
        OutputFormat::Html => Ok(render_exports_html(path_label, analysis, options)),
        other => Err(BincompatError::InvalidArgument(format!(
            "exports does not support --format {} (expected text, json, or html)",
            format_name(other)
        ))),
    }
}

/// Renders multi-binary / directory `bincompat exports` output in `text`, `json`, or `html` format.
pub fn render_batch_exports(
    format: OutputFormat,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    options: ExportReportOptions<'_>,
) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_batch_exports_text(
            entries,
            skipped_non_elf,
            excluded,
            options.filter,
        )),
        OutputFormat::Json => Ok(render_batch_exports_json(
            entries,
            skipped_non_elf,
            excluded,
            options.filter,
        )),
        OutputFormat::Html => Ok(render_batch_exports_html(
            entries,
            skipped_non_elf,
            excluded,
            options,
        )),
        other => Err(BincompatError::InvalidArgument(format!(
            "exports does not support --format {} (expected text, json, or html)",
            format_name(other)
        ))),
    }
}

fn format_name(format: OutputFormat) -> &'static str {
    match format {
        OutputFormat::Text => "text",
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "markdown",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Github => "github",
        OutputFormat::Html => "html",
        OutputFormat::Junit => "junit",
    }
}

fn filtered_exports<'a>(
    analysis: &'a BinaryAnalysis,
    filter: Option<&str>,
) -> Vec<&'a ExportedSymbol> {
    analysis
        .exported_symbols
        .iter()
        .filter(|sym| filter.map_or(true, |pat| export_symbol_matches_glob(pat, sym)))
        .collect()
}

fn write_exports_body_text(
    out: &mut String,
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
) {
    let syms = filtered_exports(analysis, filter);
    let non_base_verdefs = analysis.verdefs.iter().filter(|vd| !vd.is_base).count();

    let _ = writeln!(out, "Binary:  {path_label}");
    let _ = writeln!(
        out,
        "ELF:     {} ({}, {})",
        analysis.elf_type,
        analysis.machine,
        endian_label(analysis.endianness)
    );
    let _ = writeln!(
        out,
        "SONAME:  {}",
        analysis.soname.as_deref().unwrap_or("(none)")
    );
    if let Some(pat) = filter {
        let _ = writeln!(
            out,
            "Exports: {} matching '{}' ({} total exported, {} version definitions)",
            syms.len(),
            pat,
            analysis.exported_symbols.len(),
            non_base_verdefs
        );
    } else {
        let _ = writeln!(
            out,
            "Exports: {} exported symbol(s), {} version definition(s)",
            syms.len(),
            non_base_verdefs
        );
    }

    if !analysis.verdefs.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Version Definitions (DT_VERDEF):");
        for vd in &analysis.verdefs {
            let mut tags = Vec::new();
            if vd.is_base {
                tags.push("BASE");
            }
            if vd.is_weak {
                tags.push("WEAK");
            }
            let flag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            if vd.parents.is_empty() {
                let _ = writeln!(out, "  [{:>2}] {}{flag_str}", vd.index, vd.name);
            } else {
                let _ = writeln!(
                    out,
                    "  [{:>2}] {} -> {}{flag_str}",
                    vd.index,
                    vd.name,
                    vd.parents.join(", ")
                );
            }
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Exported Symbols:");
    if syms.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        let name_width = syms
            .iter()
            .map(|s| s.qualified_name().len())
            .max()
            .unwrap_or(12)
            .max(6);
        let _ = writeln!(
            out,
            "  {:<name_width$}  {:<8}  {:<6}  {:<9}  SIZE",
            "SYMBOL", "TYPE", "BIND", "VIS"
        );
        for sym in syms {
            let _ = writeln!(
                out,
                "  {:<name_width$}  {:<8}  {:<6}  {:<9}  {}",
                sym.qualified_name(),
                sym.sym_type.to_string(),
                sym.binding.as_str(),
                sym.visibility.as_str(),
                sym.size
            );
        }
    }
}

fn render_exports_text(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
) -> String {
    let mut out = String::with_capacity(2048);
    write_exports_body_text(&mut out, path_label, analysis, filter);
    out
}

fn render_batch_exports_text(
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> String {
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| filtered_exports(&e.analysis, filter).len())
        .sum();
    let mut out = String::with_capacity(entries.len() * 512 + 256);
    let _ = writeln!(
        out,
        "bincompat exports: {} binary/binaries scanned ({} exported symbol(s), {} version definition(s), skipped {} non-ELF{})",
        entries.len(),
        total_exports,
        total_verdefs,
        skipped_non_elf,
        if excluded > 0 {
            format!(", excluded {excluded}")
        } else {
            String::new()
        }
    );
    for entry in entries {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", "=".repeat(64));
        write_exports_body_text(&mut out, &entry.path, &entry.analysis, filter);
    }
    out
}

fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt_json_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_verdefs_json(out: &mut String, indent: &str, verdefs: &[VersionDefinition]) {
    if verdefs.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, vd) in verdefs.iter().enumerate() {
        let _ = write!(out, "{indent}  {{\"index\": {}, \"name\": ", vd.index);
        push_json_str(out, &vd.name);
        out.push_str(", \"parents\": [");
        for (pi, parent) in vd.parents.iter().enumerate() {
            if pi > 0 {
                out.push_str(", ");
            }
            push_json_str(out, parent);
        }
        let _ = write!(
            out,
            "], \"is_base\": {}, \"is_weak\": {}, \"hash\": {}}}",
            vd.is_base, vd.is_weak, vd.hash
        );
        if i + 1 < verdefs.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(indent);
    out.push(']');
}

fn push_exported_symbols_json(out: &mut String, indent: &str, syms: &[&ExportedSymbol]) {
    if syms.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, sym) in syms.iter().enumerate() {
        out.push_str(indent);
        out.push_str("  {\"name\": ");
        push_json_str(out, &sym.name);
        out.push_str(", \"qualified_name\": ");
        push_json_str(out, &sym.qualified_name());
        out.push_str(", \"version\": ");
        push_opt_json_str(out, sym.version.as_deref());
        let _ = write!(
            out,
            ", \"is_default_version\": {}, \"type\": ",
            sym.is_default_version
        );
        push_json_str(out, &sym.sym_type.to_string());
        out.push_str(", \"binding\": ");
        push_json_str(out, sym.binding.as_str());
        out.push_str(", \"visibility\": ");
        push_json_str(out, sym.visibility.as_str());
        let _ = write!(out, ", \"size\": {}}}", sym.size);
        if i + 1 < syms.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(indent);
    out.push(']');
}

fn push_export_entry_fields_json(
    out: &mut String,
    indent: &str,
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
) {
    let syms = filtered_exports(analysis, filter);
    let non_base_verdefs = analysis.verdefs.iter().filter(|v| !v.is_base).count();

    out.push_str(indent);
    out.push_str("\"path\": ");
    push_json_str(out, path_label);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"elf_type\": ");
    push_json_str(out, &analysis.elf_type);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"machine\": ");
    push_json_str(out, &analysis.machine);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"endianness\": ");
    push_json_str(out, endian_label(analysis.endianness));
    out.push_str(",\n");

    let _ = writeln!(out, "{indent}\"is_dynamic\": {},", analysis.is_dynamic);

    out.push_str(indent);
    out.push_str("\"soname\": ");
    push_opt_json_str(out, analysis.soname.as_deref());
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"hardening\": {\"pie\": ");
    push_json_str(out, analysis.hardening.pie.as_str());
    out.push_str(", \"relro\": ");
    push_json_str(out, analysis.hardening.relro.as_str());
    out.push_str(", \"nx\": ");
    push_json_str(out, analysis.hardening.nx.as_str());
    let _ = writeln!(
        out,
        ", \"stack_canary\": {}}},",
        analysis.hardening.stack_canary
    );

    out.push_str(indent);
    out.push_str("\"verdefs\": ");
    push_verdefs_json(out, indent, &analysis.verdefs);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"exported_symbols\": ");
    push_exported_symbols_json(out, indent, &syms);
    out.push_str(",\n");

    let _ = writeln!(
        out,
        "{indent}\"export_summary\": {{\"verdef_count\": {non_base_verdefs}, \"exported_count\": {}, \"total_exported_count\": {}}}",
        syms.len(),
        analysis.exported_symbols.len()
    );
}

fn render_exports_json(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"exports\",\n  \"filter\": ");
    push_opt_json_str(&mut out, filter);
    out.push_str(",\n");
    push_export_entry_fields_json(&mut out, "  ", path_label, analysis, filter);
    out.push_str("}\n");
    out
}

fn render_batch_exports_json(
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> String {
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| filtered_exports(&e.analysis, filter).len())
        .sum();
    let mut out = String::with_capacity(entries.len() * 512 + 1024);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"exports\",\n  \"filter\": ");
    push_opt_json_str(&mut out, filter);
    let _ = writeln!(
        out,
        ",\n  \"summary\": {{\"scanned\": {}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}, \"total_verdefs\": {total_verdefs}, \"total_exported_symbols\": {total_exports}}},",
        entries.len()
    );
    if entries.is_empty() {
        out.push_str("  \"results\": []\n}\n");
        return out;
    }
    out.push_str("  \"results\": [\n");
    for (i, entry) in entries.iter().enumerate() {
        out.push_str("    {\n");
        push_export_entry_fields_json(&mut out, "      ", &entry.path, &entry.analysis, filter);
        out.push_str("    }");
        if i + 1 < entries.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{SymbolBinding, SymbolType, SymbolVisibility};

    #[test]
    fn wildcard_filter_matches_bare_and_qualified_symbol_names() {
        let sym = ExportedSymbol {
            name: "foo_init".to_string(),
            version: Some("LIBFOO_1.0".to_string()),
            is_default_version: true,
            binding: SymbolBinding::Global,
            sym_type: SymbolType::Func,
            visibility: SymbolVisibility::Default,
            size: 64,
        };
        assert!(export_symbol_matches_glob("foo_*", &sym));
        assert!(export_symbol_matches_glob("foo_????", &sym));
        assert!(export_symbol_matches_glob("*@@LIBFOO_1.0", &sym));
        assert!(export_symbol_matches_glob("foo_*@*1.0", &sym));
        assert!(!export_symbol_matches_glob("bar_*", &sym));
        assert!(!export_symbol_matches_glob("*@@LIBFOO_2.0", &sym));
    }
}

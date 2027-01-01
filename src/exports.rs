use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io::Write as IoWrite;
use std::thread;

use crate::elf::{
    BinaryAnalysis, ExportedSymbol, PieStatus, SymbolBinding, SymbolType, SymbolVisibility,
    VersionDefinition,
};
use crate::error::{BincompatError, Result};
use crate::html::{render_batch_exports_html, render_exports_html, HtmlTheme};
use crate::report::{
    endian_label, md_code, md_escape, push_csv_field, push_json_str, push_json_str_body,
    OutputFormat,
};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const PARALLEL_FORMAT_THRESHOLD: usize = 16;
const PARALLEL_WINDOW_ENTRIES: usize = 64;
const TEXT_SEPARATOR: &str = "================================================================\n";
const SPACES_64: &str = "                                                                ";
const EXPORTS_CSV_HEADER: &str =
    "path,soname,symbol,version,visibility,symbol_type,default_version,weak\n";
const EXPORTS_SUMMARY_CSV_HEADER: &str =
    "version,symbol_count,binary_count,default_count,compat_count,weak_count\n";
const UNVERSIONED_BUCKET: &str = "(unversioned)";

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

/// Pre-formatted single-binary output chunk produced during parallel batch
/// `bincompat exports` execution so parsed `BinaryAnalysis` trees can be
/// dropped immediately after formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedExportChunk {
    pub rendered: String,
    pub non_base_verdefs: usize,
    pub filtered_exports: usize,
}

enum CompiledGlob {
    Ascii(Vec<u8>),
    Unicode(Vec<char>),
}

impl CompiledGlob {
    fn new(pattern: &str) -> Self {
        if pattern.is_ascii() {
            Self::Ascii(pattern.as_bytes().to_vec())
        } else {
            Self::Unicode(pattern.chars().collect())
        }
    }

    fn matches_str(&self, text: &str) -> bool {
        match self {
            Self::Ascii(pat) if text.is_ascii() => wildcard_match_slice(pat, text.as_bytes()),
            Self::Ascii(pat) => {
                let p: Vec<char> = pat.iter().map(|&b| char::from(b)).collect();
                let t: Vec<char> = text.chars().collect();
                wildcard_match_slice(&p, &t)
            }
            Self::Unicode(pat) => {
                let t: Vec<char> = text.chars().collect();
                wildcard_match_slice(pat, &t)
            }
        }
    }

    fn matches_symbol(&self, sym: &ExportedSymbol) -> bool {
        if self.matches_str(&sym.name) {
            return true;
        }
        let Some(ver) = &sym.version else {
            return false;
        };
        let sep = if sym.is_default_version { "@@" } else { "@" };
        match self {
            Self::Ascii(pat) if sym.name.is_ascii() && ver.is_ascii() => {
                let mut stack_buf = [0u8; 256];
                let total = sym.name.len() + sep.len() + ver.len();
                if total <= stack_buf.len() {
                    let n = sym.name.len();
                    let s = sep.len();
                    stack_buf[..n].copy_from_slice(sym.name.as_bytes());
                    stack_buf[n..n + s].copy_from_slice(sep.as_bytes());
                    stack_buf[n + s..total].copy_from_slice(ver.as_bytes());
                    wildcard_match_slice(pat, &stack_buf[..total])
                } else {
                    let q = sym.qualified_name();
                    wildcard_match_slice(pat, q.as_bytes())
                }
            }
            _ => self.matches_str(&sym.qualified_name()),
        }
    }
}

trait WildcardUnit: Copy + PartialEq {
    fn is_star(self) -> bool;
    fn is_qmark(self) -> bool;
}

impl WildcardUnit for u8 {
    #[inline]
    fn is_star(self) -> bool {
        self == b'*'
    }
    #[inline]
    fn is_qmark(self) -> bool {
        self == b'?'
    }
}

impl WildcardUnit for char {
    #[inline]
    fn is_star(self) -> bool {
        self == '*'
    }
    #[inline]
    fn is_qmark(self) -> bool {
        self == '?'
    }
}

fn wildcard_match_slice<T: WildcardUnit>(p: &[T], t: &[T]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi].is_qmark() || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi].is_star() {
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
    while pi < p.len() && p[pi].is_star() {
        pi += 1;
    }
    pi == p.len()
}

/// Returns true when `sym` matches a `*`/`?` wildcard filter against either its
/// bare symbol name or its GNU version-qualified name (`foo@@VER` / `foo@VER`).
pub fn export_symbol_matches_glob(pattern: &str, sym: &ExportedSymbol) -> bool {
    let compiled = CompiledGlob::new(pattern);
    compiled.matches_symbol(sym)
}

/// Renders single-binary `bincompat exports` output in `text`, `json`, `markdown`, `html`, or `csv` format.
pub fn render_exports(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    options: ExportReportOptions<'_>,
) -> Result<String> {
    let compiled = options.filter.map(CompiledGlob::new);
    match format {
        OutputFormat::Text => Ok(render_exports_text(
            path_label,
            analysis,
            options.filter,
            compiled.as_ref(),
        )),
        OutputFormat::Json => Ok(render_exports_json(
            path_label,
            analysis,
            options.filter,
            compiled.as_ref(),
        )),
        OutputFormat::Markdown => Ok(render_exports_markdown(
            path_label,
            analysis,
            options.filter,
            compiled.as_ref(),
        )),
        OutputFormat::Html => Ok(render_exports_html(path_label, analysis, options)),
        OutputFormat::Csv => Ok(render_exports_csv(path_label, analysis, compiled.as_ref())),
        other => Err(BincompatError::InvalidArgument(format!(
            "exports does not support --format {} (expected text, json, markdown, html, or csv)",
            format_name(other)
        ))),
    }
}

/// Renders multi-binary / directory `bincompat exports` output in `text`, `json`, `markdown`, `html`, or `csv` format.
pub fn render_batch_exports(
    format: OutputFormat,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    options: ExportReportOptions<'_>,
) -> Result<String> {
    match format {
        OutputFormat::Text => {
            let mut out = Vec::new();
            write_batch_exports_text(&mut out, entries, skipped_non_elf, excluded, options.filter)
                .map_err(|e| BincompatError::InvalidArgument(e.to_string()))?;
            Ok(String::from_utf8(out).expect("rendered text exports must be valid UTF-8"))
        }
        OutputFormat::Json => {
            let mut out = Vec::new();
            write_batch_exports_json(&mut out, entries, skipped_non_elf, excluded, options.filter)
                .map_err(|e| BincompatError::InvalidArgument(e.to_string()))?;
            Ok(String::from_utf8(out).expect("rendered json exports must be valid UTF-8"))
        }
        OutputFormat::Markdown => {
            let mut out = Vec::new();
            write_batch_exports_markdown(
                &mut out,
                entries,
                skipped_non_elf,
                excluded,
                options.filter,
            )
            .map_err(|e| BincompatError::InvalidArgument(e.to_string()))?;
            Ok(String::from_utf8(out).expect("rendered markdown exports must be valid UTF-8"))
        }
        OutputFormat::Html => Ok(render_batch_exports_html(
            entries,
            skipped_non_elf,
            excluded,
            options,
        )),
        OutputFormat::Csv => {
            let mut out = Vec::new();
            write_batch_exports_csv(&mut out, entries, options.filter)
                .map_err(|e| BincompatError::InvalidArgument(e.to_string()))?;
            Ok(String::from_utf8(out).expect("rendered csv exports must be valid UTF-8"))
        }
        other => Err(BincompatError::InvalidArgument(format!(
            "exports does not support --format {} (expected text, json, markdown, html, or csv)",
            format_name(other)
        ))),
    }
}

/// Streams multi-binary `bincompat exports` output directly to `writer` using
/// bounded parallel formatting windows for `text`, `json`, `markdown`, and `csv` outputs.
pub fn write_batch_exports<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    options: ExportReportOptions<'_>,
) -> std::io::Result<()> {
    match format {
        OutputFormat::Text => {
            write_batch_exports_text(writer, entries, skipped_non_elf, excluded, options.filter)
        }
        OutputFormat::Json => {
            write_batch_exports_json(writer, entries, skipped_non_elf, excluded, options.filter)
        }
        OutputFormat::Markdown => {
            write_batch_exports_markdown(writer, entries, skipped_non_elf, excluded, options.filter)
        }
        OutputFormat::Html => {
            let rendered = render_batch_exports_html(entries, skipped_non_elf, excluded, options);
            writer.write_all(rendered.as_bytes())
        }
        OutputFormat::Csv => write_batch_exports_csv(writer, entries, options.filter),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "exports does not support --format {} (expected text, json, markdown, html, or csv)",
                format_name(other)
            ),
        )),
    }
}

/// Formats one binary's `text`, `json`, `markdown`, or `csv` batch entry into a self-contained
/// [`FormattedExportChunk`] so batch CLI execution can drop the parsed
/// [`BinaryAnalysis`] immediately on each worker thread.
pub fn format_export_chunk(
    format: OutputFormat,
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
) -> Result<FormattedExportChunk> {
    let compiled = filter.map(CompiledGlob::new);
    let non_base_verdefs = analysis.verdefs.iter().filter(|v| !v.is_base).count();
    let filtered = collect_filtered_indices(analysis, compiled.as_ref());
    let filtered_exports = filtered.len();
    match format {
        OutputFormat::Text => {
            let mut rendered = String::with_capacity(
                estimate_text_body_capacity(analysis, &filtered) + TEXT_SEPARATOR.len() + 2,
            );
            rendered.push('\n');
            rendered.push_str(TEXT_SEPARATOR);
            write_exports_body_text_indexed(&mut rendered, path_label, analysis, filter, &filtered);
            Ok(FormattedExportChunk {
                rendered,
                non_base_verdefs,
                filtered_exports,
            })
        }
        OutputFormat::Json => {
            let mut rendered =
                String::with_capacity(estimate_json_entry_capacity(analysis, &filtered) + 16);
            rendered.push_str("    {\n");
            push_export_entry_fields_json_indexed(
                &mut rendered,
                "      ",
                path_label,
                analysis,
                &filtered,
            );
            rendered.push_str("    }");
            Ok(FormattedExportChunk {
                rendered,
                non_base_verdefs,
                filtered_exports,
            })
        }
        OutputFormat::Markdown => {
            let mut rendered =
                String::with_capacity(estimate_text_body_capacity(analysis, &filtered) + 128);
            rendered.push('\n');
            write_exports_body_markdown_indexed(
                &mut rendered,
                true,
                path_label,
                analysis,
                filter,
                &filtered,
            );
            Ok(FormattedExportChunk {
                rendered,
                non_base_verdefs,
                filtered_exports,
            })
        }
        OutputFormat::Csv => {
            let mut rendered = String::with_capacity(filtered_exports.saturating_mul(96));
            push_exports_csv_rows_indexed(&mut rendered, path_label, analysis, &filtered);
            Ok(FormattedExportChunk {
                rendered,
                non_base_verdefs,
                filtered_exports,
            })
        }
        other => Err(BincompatError::InvalidArgument(format!(
            "format_export_chunk only supports text, json, markdown, or csv (got {})",
            format_name(other)
        ))),
    }
}

/// Streams pre-formatted [`FormattedExportChunk`] entries to `writer` with the
/// matching batch `text`, `json`, `markdown`, or `csv` envelope.
pub fn write_formatted_export_chunks<W: IoWrite + ?Sized>(
    writer: &mut W,
    format: OutputFormat,
    chunks: &[FormattedExportChunk],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> std::io::Result<()> {
    let total_verdefs: usize = chunks.iter().map(|c| c.non_base_verdefs).sum();
    let total_exports: usize = chunks.iter().map(|c| c.filtered_exports).sum();
    match format {
        OutputFormat::Text => {
            let mut header = String::with_capacity(192);
            write_batch_exports_text_header(
                &mut header,
                chunks.len(),
                total_exports,
                total_verdefs,
                skipped_non_elf,
                excluded,
            );
            writer.write_all(header.as_bytes())?;
            for chunk in chunks {
                writer.write_all(chunk.rendered.as_bytes())?;
            }
            Ok(())
        }
        OutputFormat::Json => {
            let mut header = String::with_capacity(256);
            write_batch_exports_json_header(
                &mut header,
                chunks.len(),
                total_exports,
                total_verdefs,
                skipped_non_elf,
                excluded,
                filter,
            );
            if chunks.is_empty() {
                header.push_str("  \"results\": []\n}\n");
                return writer.write_all(header.as_bytes());
            }
            header.push_str("  \"results\": [\n");
            writer.write_all(header.as_bytes())?;
            for (i, chunk) in chunks.iter().enumerate() {
                writer.write_all(chunk.rendered.as_bytes())?;
                if i + 1 < chunks.len() {
                    writer.write_all(b",\n")?;
                } else {
                    writer.write_all(b"\n")?;
                }
            }
            writer.write_all(b"  ]\n}\n")
        }
        OutputFormat::Markdown => {
            let mut header = String::with_capacity(256);
            write_batch_exports_markdown_header(
                &mut header,
                chunks.len(),
                total_exports,
                total_verdefs,
                skipped_non_elf,
                excluded,
                filter,
            );
            writer.write_all(header.as_bytes())?;
            for chunk in chunks {
                writer.write_all(chunk.rendered.as_bytes())?;
            }
            Ok(())
        }
        OutputFormat::Csv => {
            writer.write_all(EXPORTS_CSV_HEADER.as_bytes())?;
            for chunk in chunks {
                if !chunk.rendered.is_empty() {
                    writer.write_all(chunk.rendered.as_bytes())?;
                }
            }
            Ok(())
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "write_formatted_export_chunks only supports text, json, markdown, or csv (got {})",
                format_name(other)
            ),
        )),
    }
}

fn format_name(format: OutputFormat) -> &'static str {
    format.as_str()
}

enum FilteredSyms<'a> {
    All(&'a [ExportedSymbol]),
    Subset(Vec<&'a ExportedSymbol>),
}

impl<'a> FilteredSyms<'a> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::All(s) => s.len(),
            Self::Subset(v) => v.len(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn max_qualified_len(&self) -> usize {
        match self {
            Self::All(slice) => slice
                .iter()
                .map(ExportedSymbol::qualified_name_len)
                .max()
                .unwrap_or(12)
                .max(6),
            Self::Subset(vec) => vec
                .iter()
                .map(|s| s.qualified_name_len())
                .max()
                .unwrap_or(12)
                .max(6),
        }
    }
}

fn collect_filtered_indices<'a>(
    analysis: &'a BinaryAnalysis,
    filter: Option<&CompiledGlob>,
) -> FilteredSyms<'a> {
    match filter {
        None => FilteredSyms::All(&analysis.exported_symbols),
        Some(glob) => FilteredSyms::Subset(
            analysis
                .exported_symbols
                .iter()
                .filter(|sym| glob.matches_symbol(sym))
                .collect(),
        ),
    }
}

fn count_filtered_exports(analysis: &BinaryAnalysis, filter: Option<&CompiledGlob>) -> usize {
    match filter {
        None => analysis.exported_symbols.len(),
        Some(glob) => analysis
            .exported_symbols
            .iter()
            .filter(|sym| glob.matches_symbol(sym))
            .count(),
    }
}

fn estimate_text_body_capacity(analysis: &BinaryAnalysis, syms: &FilteredSyms<'_>) -> usize {
    let header_est = 256 + analysis.verdefs.len().saturating_mul(56);
    if syms.is_empty() {
        return header_est + 32;
    }
    let name_width = syms.max_qualified_len();
    header_est + name_width + 48 + syms.len().saturating_mul(name_width + 38)
}

fn estimate_json_entry_capacity(analysis: &BinaryAnalysis, syms: &FilteredSyms<'_>) -> usize {
    let base = 384 + analysis.verdefs.len().saturating_mul(96);
    let sym_bytes: usize = match syms {
        FilteredSyms::All(slice) => slice
            .iter()
            .map(|s| {
                148 + s.name.len().saturating_mul(2)
                    + s.version
                        .as_ref()
                        .map_or(4, |v| v.len().saturating_mul(2) + 4)
            })
            .sum(),
        FilteredSyms::Subset(vec) => vec
            .iter()
            .map(|s| {
                148 + s.name.len().saturating_mul(2)
                    + s.version
                        .as_ref()
                        .map_or(4, |v| v.len().saturating_mul(2) + 4)
            })
            .sum(),
    };
    base + sym_bytes
}

#[inline]
fn push_spaces(out: &mut String, mut count: usize) {
    while count >= SPACES_64.len() {
        out.push_str(SPACES_64);
        count -= SPACES_64.len();
    }
    if count > 0 {
        out.push_str(&SPACES_64[..count]);
    }
}

#[inline]
fn push_u64(out: &mut String, mut val: u64) {
    if val == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_exported_symbol_text_row(out: &mut String, sym: &ExportedSymbol, name_width: usize) {
    out.push_str("  ");
    out.push_str(&sym.name);
    let char_len = match &sym.version {
        Some(ver) => {
            let sep = if sym.is_default_version { "@@" } else { "@" };
            out.push_str(sep);
            out.push_str(ver);
            if sym.name.is_ascii() && ver.is_ascii() {
                sym.name.len() + sep.len() + ver.len()
            } else {
                sym.name.chars().count() + sep.len() + ver.chars().count()
            }
        }
        None => {
            if sym.name.is_ascii() {
                sym.name.len()
            } else {
                sym.name.chars().count()
            }
        }
    };
    if name_width > char_len {
        push_spaces(out, name_width - char_len);
    }
    match sym.sym_type {
        SymbolType::Notype => out.push_str("  NOTYPE  "),
        SymbolType::Object => out.push_str("  OBJECT  "),
        SymbolType::Func => out.push_str("  FUNC    "),
        SymbolType::Section => out.push_str("  SECTION "),
        SymbolType::File => out.push_str("  FILE    "),
        SymbolType::Common => out.push_str("  COMMON  "),
        SymbolType::Tls => out.push_str("  TLS     "),
        SymbolType::Ifunc => out.push_str("  IFUNC   "),
        SymbolType::Other(n) => {
            out.push_str("  ");
            let _ = write!(out, "{:<8}", SymbolType::Other(n));
        }
    }
    match sym.binding {
        SymbolBinding::Global => out.push_str("  GLOBAL  "),
        SymbolBinding::Weak => out.push_str("  WEAK    "),
        SymbolBinding::Unique => out.push_str("  UNIQUE  "),
    }
    match sym.visibility {
        SymbolVisibility::Default => out.push_str("DEFAULT    "),
        SymbolVisibility::Protected => out.push_str("PROTECTED  "),
    }
    push_u64(out, sym.size);
    out.push('\n');
}

fn write_exports_body_text_indexed(
    out: &mut String,
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
    syms: &FilteredSyms<'_>,
) {
    let non_base_verdefs = analysis.verdefs.iter().filter(|vd| !vd.is_base).count();

    out.push_str("Binary:  ");
    out.push_str(path_label);
    out.push('\n');
    let _ = writeln!(
        out,
        "ELF:     {} ({}, {})",
        analysis.elf_type,
        analysis.machine,
        endian_label(analysis.endianness)
    );
    out.push_str("SONAME:  ");
    out.push_str(analysis.soname.as_deref().unwrap_or("(none)"));
    out.push('\n');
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
        out.push_str("\nVersion Definitions (DT_VERDEF):\n");
        for vd in &analysis.verdefs {
            let flag_str = match (vd.is_base, vd.is_weak) {
                (true, true) => " [BASE, WEAK]",
                (true, false) => " [BASE]",
                (false, true) => " [WEAK]",
                (false, false) => "",
            };
            if vd.parents.is_empty() {
                let _ = writeln!(out, "  [{:>2}] {}{flag_str}", vd.index, vd.name);
            } else {
                let _ = write!(out, "  [{:>2}] {} -> ", vd.index, vd.name);
                for (pi, p) in vd.parents.iter().enumerate() {
                    if pi > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(p);
                }
                out.push_str(flag_str);
                out.push('\n');
            }
        }
    }

    out.push_str("\nExported Symbols:\n");
    if syms.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let name_width = syms.max_qualified_len();
        out.push_str("  SYMBOL");
        push_spaces(out, name_width - 6);
        out.push_str("  TYPE      BIND    VIS        SIZE\n");
        match syms {
            FilteredSyms::All(slice) => {
                for sym in *slice {
                    push_exported_symbol_text_row(out, sym, name_width);
                }
            }
            FilteredSyms::Subset(vec) => {
                for sym in vec {
                    push_exported_symbol_text_row(out, sym, name_width);
                }
            }
        }
    }
}

fn render_exports_text(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
    compiled: Option<&CompiledGlob>,
) -> String {
    let syms = collect_filtered_indices(analysis, compiled);
    let mut out = String::with_capacity(estimate_text_body_capacity(analysis, &syms));
    write_exports_body_text_indexed(&mut out, path_label, analysis, filter, &syms);
    out
}

fn push_exported_symbol_markdown_row(out: &mut String, sym: &ExportedSymbol) {
    let qname = sym.qualified_name();
    let _ = write!(out, "| {} | ", md_code(&qname));
    match sym.sym_type {
        SymbolType::Notype => out.push_str("NOTYPE"),
        SymbolType::Object => out.push_str("OBJECT"),
        SymbolType::Func => out.push_str("FUNC"),
        SymbolType::Section => out.push_str("SECTION"),
        SymbolType::File => out.push_str("FILE"),
        SymbolType::Common => out.push_str("COMMON"),
        SymbolType::Tls => out.push_str("TLS"),
        SymbolType::Ifunc => out.push_str("IFUNC"),
        SymbolType::Other(n) => {
            let _ = write!(out, "{}", SymbolType::Other(n));
        }
    }
    out.push_str(" | ");
    out.push_str(match sym.binding {
        SymbolBinding::Global => "GLOBAL",
        SymbolBinding::Weak => "WEAK",
        SymbolBinding::Unique => "UNIQUE",
    });
    out.push_str(" | ");
    out.push_str(sym.visibility.as_str());
    out.push_str(" | ");
    push_u64(out, sym.size);
    out.push_str(" |\n");
}

fn write_exports_body_markdown_indexed(
    out: &mut String,
    is_batch_entry: bool,
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
    syms: &FilteredSyms<'_>,
) {
    let non_base_verdefs = analysis.verdefs.iter().filter(|vd| !vd.is_base).count();
    if is_batch_entry {
        let _ = writeln!(out, "## {}\n", md_code(path_label));
    } else {
        out.push_str("# bincompat exports\n\n");
        let _ = writeln!(out, "- **Binary**: {}", md_code(path_label));
    }
    let _ = writeln!(
        out,
        "- **ELF**: `{}` (`{}`, `{}`)",
        md_escape(&analysis.elf_type),
        md_escape(&analysis.machine),
        endian_label(analysis.endianness)
    );
    match analysis.soname.as_deref() {
        Some(soname) => {
            let _ = writeln!(out, "- **SONAME**: {}", md_code(soname));
        }
        None => {
            out.push_str("- **SONAME**: (none)\n");
        }
    }
    if let Some(pat) = filter {
        let _ = writeln!(
            out,
            "- **Exports**: {} matching {} ({} total exported, {} version definitions)",
            syms.len(),
            md_code(pat),
            analysis.exported_symbols.len(),
            non_base_verdefs
        );
    } else {
        let _ = writeln!(
            out,
            "- **Exports**: {} exported symbol(s), {} version definition(s)",
            syms.len(),
            non_base_verdefs
        );
    }

    if !analysis.verdefs.is_empty() {
        out.push_str("\n### Version Definitions (`DT_VERDEF`)\n\n");
        out.push_str("| Index | Name | Parents | Flags |\n");
        out.push_str("| ---: | :--- | :--- | :--- |\n");
        for vd in &analysis.verdefs {
            let parents = if vd.parents.is_empty() {
                "-".to_string()
            } else {
                vd.parents
                    .iter()
                    .map(|p| md_code(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let flags = match (vd.is_base, vd.is_weak) {
                (true, true) => "BASE, WEAK",
                (true, false) => "BASE",
                (false, true) => "WEAK",
                (false, false) => "-",
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                vd.index,
                md_code(&vd.name),
                parents,
                flags
            );
        }
    }

    out.push_str("\n### Exported Symbols\n\n");
    if syms.is_empty() {
        out.push_str("No exported symbols matched.\n");
        return;
    }
    out.push_str("| Symbol | Type | Binding | Visibility | Size |\n");
    out.push_str("| :--- | :--- | :--- | :--- | ---: |\n");
    match syms {
        FilteredSyms::All(slice) => {
            for sym in *slice {
                push_exported_symbol_markdown_row(out, sym);
            }
        }
        FilteredSyms::Subset(vec) => {
            for sym in vec {
                push_exported_symbol_markdown_row(out, sym);
            }
        }
    }
}

fn render_exports_markdown(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
    compiled: Option<&CompiledGlob>,
) -> String {
    let syms = collect_filtered_indices(analysis, compiled);
    let mut out = String::with_capacity(estimate_text_body_capacity(analysis, &syms) + 128);
    write_exports_body_markdown_indexed(&mut out, false, path_label, analysis, filter, &syms);
    out
}

fn write_batch_exports_markdown_header(
    out: &mut String,
    scanned: usize,
    total_exports: usize,
    total_verdefs: usize,
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) {
    out.push_str("# bincompat exports\n\n");
    let _ = writeln!(out, "- **Binaries scanned**: {scanned}");
    let _ = writeln!(out, "- **Exported symbols**: {total_exports}");
    let _ = writeln!(
        out,
        "- **Version definitions (`DT_VERDEF`)**: {total_verdefs}"
    );
    if let Some(pat) = filter {
        let _ = writeln!(out, "- **Filter**: {}", md_code(pat));
    }
    if skipped_non_elf > 0 || excluded > 0 {
        let _ = writeln!(
            out,
            "- **Discovery skips**: {skipped_non_elf} non-ELF skipped, {excluded} excluded"
        );
    }
}

fn write_batch_exports_markdown<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> std::io::Result<()> {
    let compiled = filter.map(CompiledGlob::new);
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| count_filtered_exports(&e.analysis, compiled.as_ref()))
        .sum();
    let mut header = String::with_capacity(256);
    write_batch_exports_markdown_header(
        &mut header,
        entries.len(),
        total_exports,
        total_verdefs,
        skipped_non_elf,
        excluded,
        filter,
    );
    writer.write_all(header.as_bytes())?;

    let workers = format_worker_count(entries.len());
    let compiled_ref = compiled.as_ref();
    if workers <= 1 {
        let mut buf = String::with_capacity(4096);
        for entry in entries {
            buf.clear();
            let syms = collect_filtered_indices(&entry.analysis, compiled_ref);
            buf.push('\n');
            write_exports_body_markdown_indexed(
                &mut buf,
                true,
                &entry.path,
                &entry.analysis,
                filter,
                &syms,
            );
            writer.write_all(buf.as_bytes())?;
        }
        return Ok(());
    }

    for window in entries.chunks(PARALLEL_WINDOW_ENTRIES) {
        let chunk_size = window.len().div_ceil(workers);
        let parts: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for slice in window.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut local = String::with_capacity(slice.len().saturating_mul(2048));
                    for entry in slice {
                        let syms = collect_filtered_indices(&entry.analysis, compiled_ref);
                        local.push('\n');
                        write_exports_body_markdown_indexed(
                            &mut local,
                            true,
                            &entry.path,
                            &entry.analysis,
                            filter,
                            &syms,
                        );
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("exports markdown worker panicked"))
                .collect()
        });
        for part in parts {
            writer.write_all(part.as_bytes())?;
        }
    }
    Ok(())
}

fn write_batch_exports_text_header(
    out: &mut String,
    scanned: usize,
    total_exports: usize,
    total_verdefs: usize,
    skipped_non_elf: usize,
    excluded: usize,
) {
    let _ = write!(
        out,
        "bincompat exports: {scanned} binary/binaries scanned ({total_exports} exported symbol(s), {total_verdefs} version definition(s), skipped {skipped_non_elf} non-ELF"
    );
    if excluded > 0 {
        let _ = write!(out, ", excluded {excluded}");
    }
    out.push_str(")\n");
}

fn format_worker_count(total: usize) -> usize {
    if total < PARALLEL_FORMAT_THRESHOLD {
        return 1;
    }
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(total)
}

fn write_batch_exports_text<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> std::io::Result<()> {
    let compiled = filter.map(CompiledGlob::new);
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| count_filtered_exports(&e.analysis, compiled.as_ref()))
        .sum();
    let mut header = String::with_capacity(192);
    write_batch_exports_text_header(
        &mut header,
        entries.len(),
        total_exports,
        total_verdefs,
        skipped_non_elf,
        excluded,
    );
    writer.write_all(header.as_bytes())?;

    let workers = format_worker_count(entries.len());
    if workers <= 1 {
        let mut buf = String::with_capacity(4096);
        for entry in entries {
            buf.clear();
            let syms = collect_filtered_indices(&entry.analysis, compiled.as_ref());
            buf.push('\n');
            buf.push_str(TEXT_SEPARATOR);
            write_exports_body_text_indexed(&mut buf, &entry.path, &entry.analysis, filter, &syms);
            writer.write_all(buf.as_bytes())?;
        }
        return Ok(());
    }

    let compiled_ref = compiled.as_ref();
    for window in entries.chunks(PARALLEL_WINDOW_ENTRIES) {
        let chunk_size = window.len().div_ceil(workers);
        let parts: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for slice in window.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut local = String::with_capacity(slice.len().saturating_mul(2048));
                    for entry in slice {
                        let syms = collect_filtered_indices(&entry.analysis, compiled_ref);
                        local.push('\n');
                        local.push_str(TEXT_SEPARATOR);
                        write_exports_body_text_indexed(
                            &mut local,
                            &entry.path,
                            &entry.analysis,
                            filter,
                            &syms,
                        );
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("exports text worker panicked"))
                .collect()
        });
        for part in parts {
            writer.write_all(part.as_bytes())?;
        }
    }
    Ok(())
}

#[inline]
fn push_opt_json_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

#[inline]
fn push_json_qualified_name(out: &mut String, sym: &ExportedSymbol) {
    out.push('"');
    push_json_str_body(out, &sym.name);
    if let Some(ver) = &sym.version {
        out.push_str(if sym.is_default_version { "@@" } else { "@" });
        push_json_str_body(out, ver);
    }
    out.push('"');
}

fn push_verdefs_json(out: &mut String, indent: &str, verdefs: &[VersionDefinition]) {
    if verdefs.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, vd) in verdefs.iter().enumerate() {
        out.push_str(indent);
        out.push_str("  {\"index\": ");
        push_u64(out, u64::from(vd.index));
        out.push_str(", \"name\": ");
        push_json_str(out, &vd.name);
        out.push_str(", \"parents\": [");
        for (pi, parent) in vd.parents.iter().enumerate() {
            if pi > 0 {
                out.push_str(", ");
            }
            push_json_str(out, parent);
        }
        out.push_str(if vd.is_base {
            "], \"is_base\": true"
        } else {
            "], \"is_base\": false"
        });
        out.push_str(if vd.is_weak {
            ", \"is_weak\": true, \"hash\": "
        } else {
            ", \"is_weak\": false, \"hash\": "
        });
        push_u64(out, u64::from(vd.hash));
        out.push('}');
        if i + 1 < verdefs.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(indent);
    out.push(']');
}

#[inline]
fn push_exported_symbol_json_row(
    out: &mut String,
    indent: &str,
    sym: &ExportedSymbol,
    comma: bool,
) {
    out.push_str(indent);
    out.push_str("  {\"name\": ");
    push_json_str(out, &sym.name);
    out.push_str(", \"qualified_name\": ");
    push_json_qualified_name(out, sym);
    out.push_str(", \"version\": ");
    push_opt_json_str(out, sym.version.as_deref());
    out.push_str(if sym.is_default_version {
        ", \"is_default_version\": true, \"type\": "
    } else {
        ", \"is_default_version\": false, \"type\": "
    });
    match sym.sym_type {
        SymbolType::Notype => out.push_str("\"NOTYPE\""),
        SymbolType::Object => out.push_str("\"OBJECT\""),
        SymbolType::Func => out.push_str("\"FUNC\""),
        SymbolType::Section => out.push_str("\"SECTION\""),
        SymbolType::File => out.push_str("\"FILE\""),
        SymbolType::Common => out.push_str("\"COMMON\""),
        SymbolType::Tls => out.push_str("\"TLS\""),
        SymbolType::Ifunc => out.push_str("\"IFUNC\""),
        SymbolType::Other(n) => {
            out.push_str("\"OTHER(");
            push_u64(out, u64::from(n));
            out.push_str(")\"");
        }
    }
    out.push_str(match sym.binding {
        SymbolBinding::Global => ", \"binding\": \"GLOBAL\"",
        SymbolBinding::Weak => ", \"binding\": \"WEAK\"",
        SymbolBinding::Unique => ", \"binding\": \"UNIQUE\"",
    });
    out.push_str(match sym.visibility {
        SymbolVisibility::Default => ", \"visibility\": \"DEFAULT\", \"size\": ",
        SymbolVisibility::Protected => ", \"visibility\": \"PROTECTED\", \"size\": ",
    });
    push_u64(out, sym.size);
    if comma {
        out.push_str("},\n");
    } else {
        out.push_str("}\n");
    }
}

fn push_exported_symbols_json(out: &mut String, indent: &str, syms: &FilteredSyms<'_>) {
    if syms.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    match syms {
        FilteredSyms::All(slice) => {
            let last = slice.len() - 1;
            for (i, sym) in slice.iter().enumerate() {
                push_exported_symbol_json_row(out, indent, sym, i < last);
            }
        }
        FilteredSyms::Subset(vec) => {
            let last = vec.len() - 1;
            for (i, sym) in vec.iter().enumerate() {
                push_exported_symbol_json_row(out, indent, sym, i < last);
            }
        }
    }
    out.push_str(indent);
    out.push(']');
}

fn push_export_entry_fields_json_indexed(
    out: &mut String,
    indent: &str,
    path_label: &str,
    analysis: &BinaryAnalysis,
    syms: &FilteredSyms<'_>,
) {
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

    out.push_str(indent);
    out.push_str(if analysis.is_dynamic {
        "\"is_dynamic\": true,\n"
    } else {
        "\"is_dynamic\": false,\n"
    });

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
    out.push_str(if analysis.hardening.stack_canary {
        ", \"stack_canary\": true},\n"
    } else {
        ", \"stack_canary\": false},\n"
    });

    out.push_str(indent);
    out.push_str("\"verdefs\": ");
    push_verdefs_json(out, indent, &analysis.verdefs);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"exported_symbols\": ");
    push_exported_symbols_json(out, indent, syms);
    out.push_str(",\n");

    out.push_str(indent);
    out.push_str("\"export_summary\": {\"verdef_count\": ");
    push_u64(out, non_base_verdefs as u64);
    out.push_str(", \"exported_count\": ");
    push_u64(out, syms.len() as u64);
    out.push_str(", \"total_exported_count\": ");
    push_u64(out, analysis.exported_symbols.len() as u64);
    out.push_str("}\n");
}

fn render_exports_json(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&str>,
    compiled: Option<&CompiledGlob>,
) -> String {
    let syms = collect_filtered_indices(analysis, compiled);
    let mut out = String::with_capacity(estimate_json_entry_capacity(analysis, &syms) + 256);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"exports\",\n  \"filter\": ");
    push_opt_json_str(&mut out, filter);
    out.push_str(",\n");
    push_export_entry_fields_json_indexed(&mut out, "  ", path_label, analysis, &syms);
    out.push_str("}\n");
    out
}

fn write_batch_exports_json_header(
    out: &mut String,
    scanned: usize,
    total_exports: usize,
    total_verdefs: usize,
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) {
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(out, VERSION_STR);
    out.push_str(",\n  \"command\": \"exports\",\n  \"filter\": ");
    push_opt_json_str(out, filter);
    let _ = writeln!(
        out,
        ",\n  \"summary\": {{\"scanned\": {scanned}, \"skipped_non_elf\": {skipped_non_elf}, \"excluded\": {excluded}, \"total_verdefs\": {total_verdefs}, \"total_exported_symbols\": {total_exports}}},",
    );
}

fn push_batch_exports_json_entry(
    out: &mut String,
    entry: &BatchExportEntry,
    compiled: Option<&CompiledGlob>,
    comma: bool,
) {
    let syms = collect_filtered_indices(&entry.analysis, compiled);
    out.push_str("    {\n");
    push_export_entry_fields_json_indexed(out, "      ", &entry.path, &entry.analysis, &syms);
    if comma {
        out.push_str("    },\n");
    } else {
        out.push_str("    }\n");
    }
}

fn write_batch_exports_json<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> std::io::Result<()> {
    let compiled = filter.map(CompiledGlob::new);
    let total_verdefs: usize = entries
        .iter()
        .map(|e| e.analysis.verdefs.iter().filter(|v| !v.is_base).count())
        .sum();
    let total_exports: usize = entries
        .iter()
        .map(|e| count_filtered_exports(&e.analysis, compiled.as_ref()))
        .sum();
    let mut header = String::with_capacity(256);
    write_batch_exports_json_header(
        &mut header,
        entries.len(),
        total_exports,
        total_verdefs,
        skipped_non_elf,
        excluded,
        filter,
    );
    if entries.is_empty() {
        header.push_str("  \"results\": []\n}\n");
        return writer.write_all(header.as_bytes());
    }
    header.push_str("  \"results\": [\n");
    writer.write_all(header.as_bytes())?;

    let total = entries.len();
    let workers = format_worker_count(total);
    let compiled_ref = compiled.as_ref();
    if workers <= 1 {
        let mut buf = String::with_capacity(4096);
        for (i, entry) in entries.iter().enumerate() {
            buf.clear();
            push_batch_exports_json_entry(&mut buf, entry, compiled_ref, i + 1 < total);
            writer.write_all(buf.as_bytes())?;
        }
    } else {
        for (win_idx, window) in entries.chunks(PARALLEL_WINDOW_ENTRIES).enumerate() {
            let base = win_idx * PARALLEL_WINDOW_ENTRIES;
            let chunk_size = window.len().div_ceil(workers);
            let parts: Vec<String> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for (c_idx, slice) in window.chunks(chunk_size).enumerate() {
                    let start = base + c_idx * chunk_size;
                    handles.push(scope.spawn(move || {
                        let mut local = String::with_capacity(slice.len().saturating_mul(2048));
                        for (j, entry) in slice.iter().enumerate() {
                            push_batch_exports_json_entry(
                                &mut local,
                                entry,
                                compiled_ref,
                                start + j + 1 < total,
                            );
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("exports json worker panicked"))
                    .collect()
            });
            for part in parts {
                writer.write_all(part.as_bytes())?;
            }
        }
    }
    writer.write_all(b"  ]\n}\n")
}

#[inline]
fn push_exported_symbol_csv_row(out: &mut String, prefix: &str, sym: &ExportedSymbol) {
    out.push_str(prefix);
    push_csv_field(out, &sym.name);
    out.push(',');
    push_csv_field(out, sym.version.as_deref().unwrap_or(""));
    out.push(',');
    out.push_str(sym.visibility.as_str());
    out.push(',');
    match sym.sym_type {
        SymbolType::Notype => out.push_str("NOTYPE"),
        SymbolType::Object => out.push_str("OBJECT"),
        SymbolType::Func => out.push_str("FUNC"),
        SymbolType::Section => out.push_str("SECTION"),
        SymbolType::File => out.push_str("FILE"),
        SymbolType::Common => out.push_str("COMMON"),
        SymbolType::Tls => out.push_str("TLS"),
        SymbolType::Ifunc => out.push_str("IFUNC"),
        SymbolType::Other(n) => {
            out.push_str("OTHER(");
            push_u64(out, u64::from(n));
            out.push(')');
        }
    }
    out.push_str(if sym.is_default_version {
        ",true,"
    } else {
        ",false,"
    });
    out.push_str(if sym.binding == SymbolBinding::Weak {
        "true\n"
    } else {
        "false\n"
    });
}

fn push_exports_csv_rows_indexed(
    out: &mut String,
    path_label: &str,
    analysis: &BinaryAnalysis,
    syms: &FilteredSyms<'_>,
) {
    if syms.is_empty() {
        return;
    }
    let soname = analysis.soname.as_deref().unwrap_or("");
    let mut prefix = String::with_capacity(path_label.len() + soname.len() + 8);
    push_csv_field(&mut prefix, path_label);
    prefix.push(',');
    push_csv_field(&mut prefix, soname);
    prefix.push(',');
    match syms {
        FilteredSyms::All(slice) => {
            for sym in *slice {
                push_exported_symbol_csv_row(out, &prefix, sym);
            }
        }
        FilteredSyms::Subset(vec) => {
            for sym in vec {
                push_exported_symbol_csv_row(out, &prefix, sym);
            }
        }
    }
}

fn render_exports_csv(
    path_label: &str,
    analysis: &BinaryAnalysis,
    filter: Option<&CompiledGlob>,
) -> String {
    let syms = collect_filtered_indices(analysis, filter);
    let mut out = String::with_capacity(EXPORTS_CSV_HEADER.len() + syms.len().saturating_mul(96));
    out.push_str(EXPORTS_CSV_HEADER);
    push_exports_csv_rows_indexed(&mut out, path_label, analysis, &syms);
    out
}

fn write_batch_exports_csv<W: IoWrite + ?Sized>(
    writer: &mut W,
    entries: &[BatchExportEntry],
    filter: Option<&str>,
) -> std::io::Result<()> {
    let compiled = filter.map(CompiledGlob::new);
    writer.write_all(EXPORTS_CSV_HEADER.as_bytes())?;
    let workers = format_worker_count(entries.len());
    let compiled_ref = compiled.as_ref();
    if workers <= 1 {
        let mut buf = String::with_capacity(4096);
        for entry in entries {
            buf.clear();
            let syms = collect_filtered_indices(&entry.analysis, compiled_ref);
            push_exports_csv_rows_indexed(&mut buf, &entry.path, &entry.analysis, &syms);
            if !buf.is_empty() {
                writer.write_all(buf.as_bytes())?;
            }
        }
        return Ok(());
    }

    for window in entries.chunks(PARALLEL_WINDOW_ENTRIES) {
        let chunk_size = window.len().div_ceil(workers);
        let parts: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for slice in window.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut local = String::with_capacity(slice.len().saturating_mul(1024));
                    for entry in slice {
                        let syms = collect_filtered_indices(&entry.analysis, compiled_ref);
                        push_exports_csv_rows_indexed(
                            &mut local,
                            &entry.path,
                            &entry.analysis,
                            &syms,
                        );
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("exports csv worker panicked"))
                .collect()
        });
        for part in parts {
            if !part.is_empty() {
                writer.write_all(part.as_bytes())?;
            }
        }
    }
    Ok(())
}

/// Per-version-tag export counts aggregated by `bincompat exports --summary`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportVersionSummary {
    /// Version tag name (or `"(unversioned)"` for unversioned global exports).
    pub version: String,
    /// Number of exported symbols under this version tag.
    pub symbol_count: usize,
    /// Number of distinct binaries exporting at least one symbol under this tag.
    pub binary_count: usize,
    /// Number of default-version (`@@VER`) symbols under this tag.
    pub default_count: usize,
    /// Number of hidden compatibility (`@VER`) symbols under this tag.
    pub compat_count: usize,
    /// Number of weak (`STB_WEAK`) symbols under this tag.
    pub weak_count: usize,
}

/// Aggregated exported ABI inventory produced by `bincompat exports --summary`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportsSummary {
    pub total_binaries: usize,
    pub dso_count: usize,
    pub binaries_with_exports: usize,
    pub binaries_with_verdefs: usize,
    pub total_exports: usize,
    pub versioned_exports: usize,
    pub unversioned_exports: usize,
    pub total_verdefs: usize,
    pub skipped_non_elf: usize,
    pub excluded: usize,
    pub filter: Option<String>,
    pub by_type: BTreeMap<String, usize>,
    pub by_binding: BTreeMap<String, usize>,
    pub by_visibility: BTreeMap<String, usize>,
    pub by_version: Vec<ExportVersionSummary>,
}

/// Streaming, mergeable accumulator for [`ExportsSummary`] so batch workers can
/// fold per-binary export counts and release [`BinaryAnalysis`] memory immediately.
#[derive(Debug, Clone, Default)]
pub struct ExportsSummaryAccumulator {
    total_binaries: usize,
    dso_count: usize,
    binaries_with_exports: usize,
    binaries_with_verdefs: usize,
    total_exports: usize,
    versioned_exports: usize,
    unversioned_exports: usize,
    total_verdefs: usize,
    filter: Option<String>,
    by_type: BTreeMap<String, usize>,
    by_binding: BTreeMap<String, usize>,
    by_visibility: BTreeMap<String, usize>,
    by_version: BTreeMap<String, ExportVersionSummary>,
}

impl ExportsSummaryAccumulator {
    /// Creates an empty summary accumulator with an optional symbol glob filter.
    pub fn new(filter: Option<&str>) -> Self {
        Self {
            filter: filter.map(ToString::to_string),
            ..Self::default()
        }
    }

    /// Folds one analyzed ELF64 binary into this accumulator.
    pub fn add_analysis(&mut self, analysis: &BinaryAnalysis) {
        let compiled = self.filter.as_deref().map(CompiledGlob::new);
        self.add_analysis_compiled(analysis, compiled.as_ref());
    }

    fn add_analysis_compiled(
        &mut self,
        analysis: &BinaryAnalysis,
        compiled: Option<&CompiledGlob>,
    ) {
        self.total_binaries += 1;
        if analysis.hardening.pie == PieStatus::Dso || analysis.soname.is_some() {
            self.dso_count += 1;
        }
        let non_base_verdefs = analysis.verdefs.iter().filter(|vd| !vd.is_base).count();
        self.total_verdefs += non_base_verdefs;
        if non_base_verdefs > 0 {
            self.binaries_with_verdefs += 1;
        }

        let mut matched_any = false;
        let mut seen_versions_in_binary: BTreeSet<String> = BTreeSet::new();

        for sym in &analysis.exported_symbols {
            if let Some(glob) = compiled {
                if !glob.matches_symbol(sym) {
                    continue;
                }
            }
            matched_any = true;
            self.total_exports += 1;

            let type_key = sym.sym_type.to_string();
            *self.by_type.entry(type_key).or_insert(0) += 1;
            *self
                .by_binding
                .entry(sym.binding.as_str().to_string())
                .or_insert(0) += 1;
            *self
                .by_visibility
                .entry(sym.visibility.as_str().to_string())
                .or_insert(0) += 1;

            let is_weak = sym.binding == SymbolBinding::Weak;
            let version_key = match sym.version.as_deref() {
                Some(ver) => {
                    self.versioned_exports += 1;
                    ver
                }
                None => {
                    self.unversioned_exports += 1;
                    UNVERSIONED_BUCKET
                }
            };
            let bucket = self
                .by_version
                .entry(version_key.to_string())
                .or_insert_with(|| ExportVersionSummary {
                    version: version_key.to_string(),
                    ..ExportVersionSummary::default()
                });
            bucket.symbol_count += 1;
            if sym.version.is_some() {
                if sym.is_default_version {
                    bucket.default_count += 1;
                } else {
                    bucket.compat_count += 1;
                }
            }
            if is_weak {
                bucket.weak_count += 1;
            }
            if seen_versions_in_binary.insert(version_key.to_string()) {
                bucket.binary_count += 1;
            }
        }

        if matched_any {
            self.binaries_with_exports += 1;
        }
    }

    /// Merges another partial accumulator into `self`.
    pub fn merge(&mut self, other: Self) {
        self.total_binaries += other.total_binaries;
        self.dso_count += other.dso_count;
        self.binaries_with_exports += other.binaries_with_exports;
        self.binaries_with_verdefs += other.binaries_with_verdefs;
        self.total_exports += other.total_exports;
        self.versioned_exports += other.versioned_exports;
        self.unversioned_exports += other.unversioned_exports;
        self.total_verdefs += other.total_verdefs;
        for (k, v) in other.by_type {
            *self.by_type.entry(k).or_insert(0) += v;
        }
        for (k, v) in other.by_binding {
            *self.by_binding.entry(k).or_insert(0) += v;
        }
        for (k, v) in other.by_visibility {
            *self.by_visibility.entry(k).or_insert(0) += v;
        }
        for (k, v) in other.by_version {
            let entry = self
                .by_version
                .entry(k)
                .or_insert_with(|| ExportVersionSummary {
                    version: v.version,
                    ..ExportVersionSummary::default()
                });
            entry.symbol_count += v.symbol_count;
            entry.binary_count += v.binary_count;
            entry.default_count += v.default_count;
            entry.compat_count += v.compat_count;
            entry.weak_count += v.weak_count;
        }
    }

    /// Finalizes the accumulator into a deterministically ordered [`ExportsSummary`].
    pub fn finish(self, skipped_non_elf: usize, excluded: usize) -> ExportsSummary {
        let mut by_version: Vec<ExportVersionSummary> = self.by_version.into_values().collect();
        by_version.sort_by(|a, b| {
            Reverse(a.symbol_count)
                .cmp(&Reverse(b.symbol_count))
                .then_with(|| a.version.cmp(&b.version))
        });
        ExportsSummary {
            total_binaries: self.total_binaries,
            dso_count: self.dso_count,
            binaries_with_exports: self.binaries_with_exports,
            binaries_with_verdefs: self.binaries_with_verdefs,
            total_exports: self.total_exports,
            versioned_exports: self.versioned_exports,
            unversioned_exports: self.unversioned_exports,
            total_verdefs: self.total_verdefs,
            skipped_non_elf,
            excluded,
            filter: self.filter,
            by_type: self.by_type,
            by_binding: self.by_binding,
            by_visibility: self.by_visibility,
            by_version,
        }
    }
}

/// Aggregates exported ABI inventory across `entries` into an [`ExportsSummary`].
pub fn summarize_exports(
    entries: &[BatchExportEntry],
    skipped_non_elf: usize,
    excluded: usize,
    filter: Option<&str>,
) -> ExportsSummary {
    let compiled = filter.map(CompiledGlob::new);
    let mut acc = ExportsSummaryAccumulator::new(filter);
    for entry in entries {
        acc.add_analysis_compiled(&entry.analysis, compiled.as_ref());
    }
    acc.finish(skipped_non_elf, excluded)
}

/// Renders `bincompat exports --summary` in `text`, `json`, `markdown`, or `csv` format.
pub fn render_exports_summary(format: OutputFormat, summary: &ExportsSummary) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_exports_summary_text(summary)),
        OutputFormat::Json => Ok(render_exports_summary_json(summary)),
        OutputFormat::Markdown => Ok(render_exports_summary_markdown(summary)),
        OutputFormat::Csv => Ok(render_exports_summary_csv(summary)),
        other => Err(BincompatError::InvalidArgument(format!(
            "exports --summary does not support --format {} (expected text, json, markdown, or csv)",
            format_name(other)
        ))),
    }
}

fn format_counts_inline(map: &BTreeMap<String, usize>) -> String {
    if map.is_empty() {
        return "(none)".to_string();
    }
    let mut items: Vec<(&String, usize)> = map.iter().map(|(k, &v)| (k, v)).collect();
    items.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(b.0)));
    items
        .into_iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_exports_summary_text(summary: &ExportsSummary) -> String {
    let mut out = String::with_capacity(512 + summary.by_version.len().saturating_mul(64));
    let _ = writeln!(
        out,
        "bincompat exports --summary: {} binary/binaries ({} DSOs), {} exported symbol(s), {} version definition(s)",
        summary.total_binaries, summary.dso_count, summary.total_exports, summary.total_verdefs
    );
    let _ = writeln!(
        out,
        "  Binaries with exports: {} | Binaries with DT_VERDEF: {}",
        summary.binaries_with_exports, summary.binaries_with_verdefs
    );
    let _ = writeln!(
        out,
        "  Versioned exports: {} | Unversioned exports: {}",
        summary.versioned_exports, summary.unversioned_exports
    );
    if let Some(pat) = summary.filter.as_deref() {
        let _ = writeln!(out, "  Filter: '{pat}'");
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
        "  By type:       {}",
        format_counts_inline(&summary.by_type)
    );
    let _ = writeln!(
        out,
        "  By binding:    {}",
        format_counts_inline(&summary.by_binding)
    );
    let _ = writeln!(
        out,
        "  By visibility: {}",
        format_counts_inline(&summary.by_visibility)
    );

    out.push_str("\nExported Symbols by Version Tag:\n");
    if summary.by_version.is_empty() {
        out.push_str("  (none)\n");
        return out;
    }

    let ver_width = summary
        .by_version
        .iter()
        .map(|v| v.version.chars().count())
        .max()
        .unwrap_or(7)
        .max(13);
    let _ = writeln!(
        out,
        "  {:<ver_width$}  {:>9}  {:>8}  {:>8}  {:>8}  {:>8}",
        "VERSION", "SYMBOLS", "BINARIES", "DEFAULT", "COMPAT", "WEAK"
    );
    for row in &summary.by_version {
        let _ = writeln!(
            out,
            "  {:<ver_width$}  {:>9}  {:>8}  {:>8}  {:>8}  {:>8}",
            row.version,
            row.symbol_count,
            row.binary_count,
            row.default_count,
            row.compat_count,
            row.weak_count
        );
    }
    out
}

fn push_usize_map_json(out: &mut String, map: &BTreeMap<String, usize>) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push('{');
    for (idx, (k, &v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, k);
        out.push_str(": ");
        push_u64(out, v as u64);
    }
    out.push('}');
}

fn render_exports_summary_json(summary: &ExportsSummary) -> String {
    let mut out = String::with_capacity(512 + summary.by_version.len().saturating_mul(128));
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"exports\",\n  \"summary_mode\": true,\n  \"filter\": ");
    push_opt_json_str(&mut out, summary.filter.as_deref());
    let _ = writeln!(
        out,
        ",\n  \"totals\": {{\"total_binaries\": {}, \"dso_count\": {}, \"binaries_with_exports\": {}, \"binaries_with_verdefs\": {}, \"total_exports\": {}, \"versioned_exports\": {}, \"unversioned_exports\": {}, \"total_verdefs\": {}, \"skipped_non_elf\": {}, \"excluded\": {}}},",
        summary.total_binaries,
        summary.dso_count,
        summary.binaries_with_exports,
        summary.binaries_with_verdefs,
        summary.total_exports,
        summary.versioned_exports,
        summary.unversioned_exports,
        summary.total_verdefs,
        summary.skipped_non_elf,
        summary.excluded,
    );
    out.push_str("  \"by_type\": ");
    push_usize_map_json(&mut out, &summary.by_type);
    out.push_str(",\n  \"by_binding\": ");
    push_usize_map_json(&mut out, &summary.by_binding);
    out.push_str(",\n  \"by_visibility\": ");
    push_usize_map_json(&mut out, &summary.by_visibility);
    if summary.by_version.is_empty() {
        out.push_str(",\n  \"by_version\": []\n}\n");
        return out;
    }
    out.push_str(",\n  \"by_version\": [\n");
    for (idx, row) in summary.by_version.iter().enumerate() {
        out.push_str("    {\"version\": ");
        push_json_str(&mut out, &row.version);
        let _ = write!(
            out,
            ", \"symbol_count\": {}, \"binary_count\": {}, \"default_count\": {}, \"compat_count\": {}, \"weak_count\": {}}}",
            row.symbol_count,
            row.binary_count,
            row.default_count,
            row.compat_count,
            row.weak_count
        );
        if idx + 1 < summary.by_version.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

fn render_exports_summary_markdown(summary: &ExportsSummary) -> String {
    let mut out = String::with_capacity(512 + summary.by_version.len().saturating_mul(64));
    out.push_str("# bincompat exports summary\n\n");
    let _ = writeln!(
        out,
        "- **Binaries scanned**: {} ({} DSOs, {} with exports, {} with `DT_VERDEF`)",
        summary.total_binaries,
        summary.dso_count,
        summary.binaries_with_exports,
        summary.binaries_with_verdefs
    );
    let _ = writeln!(
        out,
        "- **Exported symbols**: {} total ({} versioned, {} unversioned)",
        summary.total_exports, summary.versioned_exports, summary.unversioned_exports
    );
    let _ = writeln!(
        out,
        "- **Version definitions (`DT_VERDEF`)**: {}",
        summary.total_verdefs
    );
    if let Some(pat) = summary.filter.as_deref() {
        let _ = writeln!(out, "- **Filter**: `{}`", md_escape(pat));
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
        "- **By type**: {}",
        md_escape(&format_counts_inline(&summary.by_type))
    );
    let _ = writeln!(
        out,
        "- **By binding**: {}",
        md_escape(&format_counts_inline(&summary.by_binding))
    );
    let _ = writeln!(
        out,
        "- **By visibility**: {}",
        md_escape(&format_counts_inline(&summary.by_visibility))
    );

    out.push_str("\n## Exported Symbols by Version Tag\n\n");
    if summary.by_version.is_empty() {
        out.push_str("No exported symbols matched.\n");
        return out;
    }
    out.push_str("| Version | Symbols | Binaries | Default | Compat | Weak |\n");
    out.push_str("| :--- | ---: | ---: | ---: | ---: | ---: |\n");
    for row in &summary.by_version {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} |",
            md_escape(&row.version),
            row.symbol_count,
            row.binary_count,
            row.default_count,
            row.compat_count,
            row.weak_count
        );
    }
    out
}

fn render_exports_summary_csv(summary: &ExportsSummary) -> String {
    let mut out = String::with_capacity(
        EXPORTS_SUMMARY_CSV_HEADER.len() + summary.by_version.len().saturating_mul(48),
    );
    out.push_str(EXPORTS_SUMMARY_CSV_HEADER);
    for row in &summary.by_version {
        push_csv_field(&mut out, &row.version);
        let _ = writeln!(
            out,
            ",{},{},{},{},{}",
            row.symbol_count, row.binary_count, row.default_count, row.compat_count, row.weak_count
        );
    }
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

    #[test]
    fn summary_accumulator_merges_counts_and_renders_all_four_formats() {
        let analysis = BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86-64".to_string(),
            endianness: crate::elf::Endianness::Little,
            is_dynamic: true,
            interpreter: None,
            soname: Some("libalpha.so.1".to_string()),
            needed: Vec::new(),
            rpath: None,
            runpath: None,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: false,
            has_textrel: false,
            hardening: crate::elf::HardeningReport {
                pie: PieStatus::Dso,
                relro: crate::elf::RelroStatus::Full,
                nx: crate::elf::NxStatus::Enabled,
                stack_canary: true,
            },
            gnu_properties: crate::elf::GnuProperties::default(),
            fortified_symbols: Vec::new(),
            dynsym_count: 4,
            requirements: Vec::new(),
            max_versions: BTreeMap::new(),
            abi_tags: Vec::new(),
            verdefs: vec![
                VersionDefinition {
                    index: 1,
                    name: "libalpha.so.1".to_string(),
                    parents: Vec::new(),
                    is_base: true,
                    is_weak: false,
                    hash: 0,
                },
                VersionDefinition {
                    index: 2,
                    name: "ALPHA_1.0".to_string(),
                    parents: Vec::new(),
                    is_base: false,
                    is_weak: false,
                    hash: 1,
                },
            ],
            exported_symbols: vec![
                ExportedSymbol {
                    name: "alpha_init".to_string(),
                    version: Some("ALPHA_1.0".to_string()),
                    is_default_version: true,
                    binding: SymbolBinding::Global,
                    sym_type: SymbolType::Func,
                    visibility: SymbolVisibility::Default,
                    size: 32,
                },
                ExportedSymbol {
                    name: "alpha_legacy".to_string(),
                    version: Some("ALPHA_1.0".to_string()),
                    is_default_version: false,
                    binding: SymbolBinding::Weak,
                    sym_type: SymbolType::Func,
                    visibility: SymbolVisibility::Protected,
                    size: 16,
                },
                ExportedSymbol {
                    name: "alpha_global".to_string(),
                    version: None,
                    is_default_version: false,
                    binding: SymbolBinding::Global,
                    sym_type: SymbolType::Object,
                    visibility: SymbolVisibility::Default,
                    size: 8,
                },
            ],
        };

        let mut a = ExportsSummaryAccumulator::new(None);
        a.add_analysis(&analysis);
        let mut b = ExportsSummaryAccumulator::new(None);
        b.add_analysis(&analysis);
        a.merge(b);
        let summary = a.finish(1, 2);

        assert_eq!(summary.total_binaries, 2);
        assert_eq!(summary.dso_count, 2);
        assert_eq!(summary.total_exports, 6);
        assert_eq!(summary.versioned_exports, 4);
        assert_eq!(summary.unversioned_exports, 2);
        assert_eq!(summary.total_verdefs, 2);
        assert_eq!(summary.by_version.len(), 2);
        assert_eq!(summary.by_version[0].version, "ALPHA_1.0");
        assert_eq!(summary.by_version[0].symbol_count, 4);
        assert_eq!(summary.by_version[0].binary_count, 2);
        assert_eq!(summary.by_version[0].default_count, 2);
        assert_eq!(summary.by_version[0].compat_count, 2);
        assert_eq!(summary.by_version[0].weak_count, 2);
        assert_eq!(summary.by_version[1].version, "(unversioned)");
        assert_eq!(summary.by_version[1].symbol_count, 2);

        for fmt in [
            OutputFormat::Text,
            OutputFormat::Json,
            OutputFormat::Markdown,
            OutputFormat::Csv,
        ] {
            let rendered = render_exports_summary(fmt, &summary).unwrap();
            assert!(rendered.contains("ALPHA_1.0"));
            assert!(rendered.contains("(unversioned)"));
        }
        assert!(render_exports_summary(OutputFormat::Html, &summary).is_err());
    }
}

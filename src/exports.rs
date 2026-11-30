use std::fmt::Write;
use std::io::Write as IoWrite;
use std::thread;

use crate::elf::{
    BinaryAnalysis, ExportedSymbol, SymbolBinding, SymbolType, SymbolVisibility, VersionDefinition,
};
use crate::error::{BincompatError, Result};
use crate::html::{render_batch_exports_html, render_exports_html, HtmlTheme};
use crate::report::{endian_label, push_json_str, push_json_str_body, OutputFormat};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const PARALLEL_FORMAT_THRESHOLD: usize = 16;
const PARALLEL_WINDOW_ENTRIES: usize = 64;
const TEXT_SEPARATOR: &str = "================================================================\n";
const SPACES_64: &str = "                                                                ";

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

/// Renders single-binary `bincompat exports` output in `text`, `json`, or `html` format.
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

/// Streams multi-binary `bincompat exports` output directly to `writer` using
/// bounded parallel formatting windows for `text` and `json` outputs.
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
        OutputFormat::Html => {
            let rendered = render_batch_exports_html(entries, skipped_non_elf, excluded, options);
            writer.write_all(rendered.as_bytes())
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "exports does not support --format {} (expected text, json, or html)",
                format_name(other)
            ),
        )),
    }
}

/// Formats one binary's `text` or `json` batch entry into a self-contained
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
        other => Err(BincompatError::InvalidArgument(format!(
            "format_export_chunk only supports text or json (got {})",
            format_name(other)
        ))),
    }
}

/// Streams pre-formatted [`FormattedExportChunk`] entries to `writer` with the
/// matching batch `text` or `json` summary envelope.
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
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "write_formatted_export_chunks only supports text or json (got {})",
                format_name(other)
            ),
        )),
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

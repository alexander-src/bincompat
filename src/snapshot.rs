use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

use crate::elf::{
    AbiTagRequirement, AttributedSymbol, BinaryAnalysis, Endianness, ExportedSymbol, GnuProperties,
    HardeningReport, NxStatus, PieStatus, RelroStatus, SymbolBinding, SymbolType, SymbolVisibility,
    VersionDefinition, VersionRequirement,
};
use crate::error::{BincompatError, Result};
use crate::version::{Version, VersionTag};

const MAX_JSON_DEPTH: usize = 64;
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// A single binary record reconstructed from a `bincompat scan --format json` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub path: String,
    pub analysis: BinaryAnalysis,
}

/// Whether a loaded JSON snapshot contains full `scan`/`check` analysis data
/// or only `bincompat exports --format json` data (`verdefs` and `exported_symbols`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Full,
    ExportsOnly,
}

/// Parsed `bincompat scan --format json` snapshot representing either a single
/// ELF64 binary or a multi-binary batch scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanSnapshot {
    Single {
        path: String,
        analysis: Box<BinaryAnalysis>,
    },
    Batch {
        entries: Vec<SnapshotEntry>,
        skipped_non_elf: usize,
        excluded: usize,
    },
}

/// Returns true when `path` appears to be a JSON snapshot rather than an ELF binary.
///
/// Files starting with the 4-byte ELF magic (`\x7fELF`) always return `false`.
/// Files with a `.json` extension (case-insensitive) or whose first non-whitespace
/// byte (after an optional UTF-8 BOM) is `{` or `[` return `true`.
pub fn is_json_snapshot_file(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(BincompatError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    let slice = &buf[..n];
    if slice.len() >= 4 && slice[..4] == ELF_MAGIC {
        return Ok(false);
    }
    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if is_json_ext {
        return Ok(true);
    }
    let trimmed = strip_bom_and_ws_bytes(slice);
    Ok(matches!(trimmed.first(), Some(b'{' | b'[')))
}

fn strip_bom_and_ws_bytes(mut bytes: &[u8]) -> &[u8] {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        bytes = &bytes[3..];
    }
    while let Some(&b) = bytes.first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

/// Reads and parses a `bincompat scan --format json` (or `exports --format json`) snapshot file from disk.
pub fn load_scan_snapshot(path: &Path) -> Result<ScanSnapshot> {
    load_scan_snapshot_with_kind(path).map(|(snap, _)| snap)
}

/// Reads and parses a JSON snapshot file from disk, also reporting whether it is
/// a full `scan`/`check` snapshot or an `exports`-only snapshot.
pub fn load_scan_snapshot_with_kind(path: &Path) -> Result<(ScanSnapshot, SnapshotKind)> {
    let raw = fs::read_to_string(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_scan_snapshot_with_kind(&raw).map_err(|err| match err {
        BincompatError::InvalidArgument(msg) => BincompatError::InvalidArgument(format!(
            "invalid JSON snapshot '{}': {msg}",
            path.display()
        )),
        other => other,
    })
}

/// Parses a `bincompat scan --format json` snapshot string (single binary,
/// batch scan object with `"results"`, or bare JSON array of binary objects).
pub fn parse_scan_snapshot(input: &str) -> Result<ScanSnapshot> {
    parse_scan_snapshot_with_kind(input).map(|(snap, _)| snap)
}

/// Parses a JSON snapshot string and also reports whether it came from `bincompat exports`.
pub fn parse_scan_snapshot_with_kind(input: &str) -> Result<(ScanSnapshot, SnapshotKind)> {
    let cleaned = input.strip_prefix('\u{feff}').unwrap_or(input);
    let value = parse_json(cleaned)?;
    match value {
        JsonValue::Array(items) => {
            let mut entries = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let obj = item.as_object().ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "snapshot array entry [{idx}] must be a JSON object"
                    ))
                })?;
                let (path, analysis) = decode_analysis_object(obj, &format!("results[{idx}]"))?;
                entries.push(SnapshotEntry { path, analysis });
            }
            Ok((
                ScanSnapshot::Batch {
                    entries,
                    skipped_non_elf: 0,
                    excluded: 0,
                },
                SnapshotKind::Full,
            ))
        }
        JsonValue::Object(ref fields) => {
            let mut kind = SnapshotKind::Full;
            if let Some(cmd) = get_opt_str(fields, "command")? {
                if cmd == "diff" || cmd == "targets" || cmd == "explain" || cmd == "tree" {
                    return Err(BincompatError::InvalidArgument(format!(
                        "JSON document has command '{cmd}', expected a 'scan', 'check', or 'exports' snapshot"
                    )));
                }
                if cmd == "exports" {
                    kind = SnapshotKind::ExportsOnly;
                }
            }
            if let Some(results_val) = obj_get(fields, "results") {
                let items = results_val.as_array().ok_or_else(|| {
                    BincompatError::InvalidArgument(
                        "snapshot field 'results' must be a JSON array".to_string(),
                    )
                })?;
                let mut entries = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let obj = item.as_object().ok_or_else(|| {
                        BincompatError::InvalidArgument(format!(
                            "snapshot 'results[{idx}]' must be a JSON object"
                        ))
                    })?;
                    let (path, analysis) = decode_analysis_object(obj, &format!("results[{idx}]"))?;
                    entries.push(SnapshotEntry { path, analysis });
                }
                let (skipped_non_elf, excluded) = if let Some(summary) =
                    obj_get(fields, "summary").and_then(JsonValue::as_object)
                {
                    (
                        get_opt_usize(summary, "skipped_non_elf")?.unwrap_or(0),
                        get_opt_usize(summary, "excluded")?.unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
                Ok((
                    ScanSnapshot::Batch {
                        entries,
                        skipped_non_elf,
                        excluded,
                    },
                    kind,
                ))
            } else {
                let (path, analysis) = decode_analysis_object(fields, "root")?;
                Ok((
                    ScanSnapshot::Single {
                        path,
                        analysis: Box::new(analysis),
                    },
                    kind,
                ))
            }
        }
        _ => Err(BincompatError::InvalidArgument(
            "JSON snapshot must be a top-level object or array".to_string(),
        )),
    }
}

fn decode_analysis_object(
    fields: &[(String, JsonValue)],
    ctx: &str,
) -> Result<(String, BinaryAnalysis)> {
    const RECOGNIZED_KEYS: &[&str] = &[
        "elf_type",
        "machine",
        "is_dynamic",
        "needed",
        "hardening",
        "max_versions",
        "requirements",
        "abi_tags",
        "interpreter",
        "rpath",
        "runpath",
        "gnu_properties",
        "verdefs",
        "exported_symbols",
    ];
    let has_any = RECOGNIZED_KEYS.iter().any(|k| obj_get(fields, k).is_some());
    if !has_any {
        return Err(BincompatError::InvalidArgument(format!(
            "{ctx}: missing bincompat analysis fields (expected keys such as 'elf_type', 'needed', 'hardening', or 'max_versions')"
        )));
    }

    let path = get_opt_str(fields, "path")?.unwrap_or_default();
    let elf_type = get_opt_str(fields, "elf_type")?.unwrap_or_else(|| "ET_DYN".to_string());
    let machine = get_opt_str(fields, "machine")?.unwrap_or_else(|| "x86-64".to_string());
    let endianness = match get_opt_str(fields, "endianness")?.as_deref() {
        Some(raw) if raw.eq_ignore_ascii_case("ELF64-BE") || raw.eq_ignore_ascii_case("big") => {
            Endianness::Big
        }
        _ => Endianness::Little,
    };
    let interpreter = get_opt_str(fields, "interpreter")?;
    let soname = get_opt_str(fields, "soname")?;
    let rpath = get_opt_str(fields, "rpath")?;
    let runpath = get_opt_str(fields, "runpath")?;
    let needed = get_opt_str_array(fields, "needed", ctx)?;
    let has_dt_relr = get_opt_bool(fields, "has_dt_relr")?.unwrap_or(false);
    let has_textrel = get_opt_bool(fields, "has_textrel")?.unwrap_or(false);
    let mut fortified_symbols = get_opt_str_array(fields, "fortified_symbols", ctx)?;
    if fortified_symbols.is_empty() && get_opt_bool(fields, "has_fortify_symbols")?.unwrap_or(false)
    {
        fortified_symbols.push("__fortified_chk".to_string());
    }

    let hardening = if let Some(h_val) = obj_get(fields, "hardening") {
        let h_obj = h_val.as_object().ok_or_else(|| {
            BincompatError::InvalidArgument(format!("{ctx}: 'hardening' must be a JSON object"))
        })?;
        let pie = match get_opt_str(h_obj, "pie")?.as_deref() {
            Some("pie") => PieStatus::Pie,
            Some("dso") => PieStatus::Dso,
            Some("no-pie") => PieStatus::NoPie,
            Some("n/a") | None => PieStatus::NotApplicable,
            Some(other) => {
                return Err(BincompatError::InvalidArgument(format!(
                    "{ctx}: unknown hardening.pie value '{other}'"
                )));
            }
        };
        let relro = match get_opt_str(h_obj, "relro")?.as_deref() {
            Some("full") => RelroStatus::Full,
            Some("partial") => RelroStatus::Partial,
            Some("none") | None => RelroStatus::None,
            Some(other) => {
                return Err(BincompatError::InvalidArgument(format!(
                    "{ctx}: unknown hardening.relro value '{other}'"
                )));
            }
        };
        let nx = match get_opt_str(h_obj, "nx")?.as_deref() {
            Some("enabled") => NxStatus::Enabled,
            Some("disabled") => NxStatus::Disabled,
            Some("missing") | None => NxStatus::Missing,
            Some(other) => {
                return Err(BincompatError::InvalidArgument(format!(
                    "{ctx}: unknown hardening.nx value '{other}'"
                )));
            }
        };
        let stack_canary = get_opt_bool(h_obj, "stack_canary")?.unwrap_or(false);
        HardeningReport {
            pie,
            relro,
            nx,
            stack_canary,
        }
    } else {
        HardeningReport {
            pie: PieStatus::NotApplicable,
            relro: RelroStatus::None,
            nx: NxStatus::Missing,
            stack_canary: false,
        }
    };

    let gnu_properties = if let Some(g_val) = obj_get(fields, "gnu_properties") {
        let g_obj = g_val.as_object().ok_or_else(|| {
            BincompatError::InvalidArgument(format!(
                "{ctx}: 'gnu_properties' must be a JSON object"
            ))
        })?;
        let cet_ibt = get_opt_bool(g_obj, "cet_ibt")?.unwrap_or(false);
        let cet_shstk = get_opt_bool(g_obj, "cet_shstk")?.unwrap_or(false);
        let aarch64_bti = get_opt_bool(g_obj, "aarch64_bti")?.unwrap_or(false);
        let aarch64_pac = get_opt_bool(g_obj, "aarch64_pac")?.unwrap_or(false);
        let mut x86_isa_needed = get_opt_u32(g_obj, "x86_isa_needed")?;
        if x86_isa_needed.is_none() {
            if let Some(level) = get_opt_u32(g_obj, "x86_isa_level")? {
                if (1..=4).contains(&level) {
                    x86_isa_needed = Some(1u32 << (level - 1));
                }
            }
        }
        GnuProperties {
            cet_ibt,
            cet_shstk,
            aarch64_bti,
            aarch64_pac,
            x86_isa_needed,
        }
    } else {
        GnuProperties::default()
    };

    let mut requirements = Vec::new();
    if let Some(reqs_val) = obj_get(fields, "requirements") {
        let reqs_arr = reqs_val.as_array().ok_or_else(|| {
            BincompatError::InvalidArgument(format!("{ctx}: 'requirements' must be a JSON array"))
        })?;
        for (ri, req_val) in reqs_arr.iter().enumerate() {
            let req_obj = req_val.as_object().ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: requirements[{ri}] must be a JSON object"
                ))
            })?;
            let library = get_opt_str(req_obj, "library")?.unwrap_or_default();
            let raw_tag = get_opt_str(req_obj, "raw_tag")?.ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: requirements[{ri}] missing string field 'raw_tag'"
                ))
            })?;
            let parsed = VersionTag::parse(&raw_tag);
            let mut symbols = Vec::new();
            if let Some(syms_val) = obj_get(req_obj, "symbols") {
                let syms_arr = syms_val.as_array().ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "{ctx}: requirements[{ri}].symbols must be a JSON array"
                    ))
                })?;
                for sym_val in syms_arr {
                    match sym_val {
                        JsonValue::Str(name) => {
                            symbols.push(AttributedSymbol {
                                name: name.clone(),
                                is_weak: false,
                                is_hidden: false,
                            });
                        }
                        JsonValue::Object(sym_obj) => {
                            let name = get_opt_str(sym_obj, "name")?.ok_or_else(|| {
                                BincompatError::InvalidArgument(format!(
                                    "{ctx}: requirements[{ri}].symbols entry missing 'name'"
                                ))
                            })?;
                            let is_weak = get_opt_bool(sym_obj, "weak")?.unwrap_or(false);
                            let is_hidden = get_opt_bool(sym_obj, "hidden")?.unwrap_or(false);
                            symbols.push(AttributedSymbol {
                                name,
                                is_weak,
                                is_hidden,
                            });
                        }
                        _ => {
                            return Err(BincompatError::InvalidArgument(format!(
                                "{ctx}: requirements[{ri}].symbols entries must be objects or strings"
                            )));
                        }
                    }
                }
            }
            symbols.sort_unstable();
            symbols.dedup();
            requirements.push(VersionRequirement {
                library,
                raw_tag,
                parsed,
                version_index: 0,
                symbols,
            });
        }
    }

    let mut max_versions: BTreeMap<String, Version> = BTreeMap::new();
    if let Some(mv_val) = obj_get(fields, "max_versions") {
        let mv_obj = mv_val.as_object().ok_or_else(|| {
            BincompatError::InvalidArgument(format!("{ctx}: 'max_versions' must be a JSON object"))
        })?;
        for (family, ver_val) in mv_obj {
            let ver_str = ver_val.as_str().ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: max_versions.{family} must be a string"
                ))
            })?;
            let parsed_ver = Version::parse(ver_str).ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: invalid version '{ver_str}' for max_versions.{family}"
                ))
            })?;
            max_versions.insert(family.clone(), parsed_ver);
        }
    }

    // Ensure max_versions and requirements stay consistent even for hand-authored snapshots.
    for req in &requirements {
        if let VersionTag::Versioned { family, version } = &req.parsed {
            if let Some(cur) = max_versions.get_mut(family.as_str()) {
                if version > cur {
                    *cur = version.clone();
                }
            } else {
                max_versions.insert(family.clone(), version.clone());
            }
        }
    }
    for (family, version) in &max_versions {
        let has_req = requirements.iter().any(|req| match &req.parsed {
            VersionTag::Versioned {
                family: rf,
                version: rv,
            } => rf == family && rv >= version,
            VersionTag::AbiTag { .. } => false,
        });
        if !has_req {
            let raw_tag = format!("{family}_{version}");
            requirements.push(VersionRequirement {
                library: String::new(),
                raw_tag,
                parsed: VersionTag::Versioned {
                    family: family.clone(),
                    version: version.clone(),
                },
                version_index: 0,
                symbols: Vec::new(),
            });
        }
    }

    let mut abi_tags: Vec<AbiTagRequirement> = Vec::new();
    if let Some(tags_val) = obj_get(fields, "abi_tags") {
        let tags_arr = tags_val.as_array().ok_or_else(|| {
            BincompatError::InvalidArgument(format!("{ctx}: 'abi_tags' must be a JSON array"))
        })?;
        for (ti, tag_val) in tags_arr.iter().enumerate() {
            let tag_obj = tag_val.as_object().ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: abi_tags[{ti}] must be a JSON object"
                ))
            })?;
            let library = get_opt_str(tag_obj, "library")?.unwrap_or_default();
            let tag = get_opt_str(tag_obj, "tag")?.ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: abi_tags[{ti}] missing string field 'tag'"
                ))
            })?;
            let symbol_count = get_opt_usize(tag_obj, "symbol_count")?.unwrap_or(0);
            abi_tags.push(AbiTagRequirement {
                library,
                tag,
                symbol_count,
            });
        }
    }
    // Keep abi_tags and requirements aligned for both baseline and candidate diff roles.
    for req in &requirements {
        if let VersionTag::AbiTag { raw } = &req.parsed {
            if !abi_tags
                .iter()
                .any(|t| t.library == req.library && t.tag == *raw)
            {
                abi_tags.push(AbiTagRequirement {
                    library: req.library.clone(),
                    tag: raw.clone(),
                    symbol_count: req.symbols.len(),
                });
            }
        }
    }
    for tag in &abi_tags {
        let has_req = requirements.iter().any(|r| match &r.parsed {
            VersionTag::AbiTag { raw } => r.library == tag.library && raw == &tag.tag,
            VersionTag::Versioned { .. } => false,
        });
        if !has_req {
            requirements.push(VersionRequirement {
                library: tag.library.clone(),
                raw_tag: tag.tag.clone(),
                parsed: VersionTag::AbiTag {
                    raw: tag.tag.clone(),
                },
                version_index: 0,
                symbols: Vec::new(),
            });
        }
    }
    abi_tags.sort_unstable();
    abi_tags.dedup();

    let mut verdefs: Vec<VersionDefinition> = Vec::new();
    if let Some(vds_val) = obj_get(fields, "verdefs") {
        let vds_arr = vds_val.as_array().ok_or_else(|| {
            BincompatError::InvalidArgument(format!("{ctx}: 'verdefs' must be a JSON array"))
        })?;
        for (vi, vd_val) in vds_arr.iter().enumerate() {
            let vd_obj = vd_val.as_object().ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: verdefs[{vi}] must be a JSON object"
                ))
            })?;
            let index = get_opt_u32(vd_obj, "index")?
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let name = get_opt_str(vd_obj, "name")?.ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: verdefs[{vi}] missing string field 'name'"
                ))
            })?;
            let parents = get_opt_str_array(vd_obj, "parents", ctx)?;
            let is_base = get_opt_bool(vd_obj, "is_base")?.unwrap_or(false);
            let is_weak = get_opt_bool(vd_obj, "is_weak")?.unwrap_or(false);
            let hash = get_opt_u32(vd_obj, "hash")?.unwrap_or(0);
            verdefs.push(VersionDefinition {
                index,
                name,
                parents,
                is_base,
                is_weak,
                hash,
            });
        }
    }
    verdefs.sort_unstable();

    let mut exported_symbols: Vec<ExportedSymbol> = Vec::new();
    if let Some(syms_val) = obj_get(fields, "exported_symbols") {
        let syms_arr = syms_val.as_array().ok_or_else(|| {
            BincompatError::InvalidArgument(format!(
                "{ctx}: 'exported_symbols' must be a JSON array"
            ))
        })?;
        for (si, sym_val) in syms_arr.iter().enumerate() {
            let sym_obj = sym_val.as_object().ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: exported_symbols[{si}] must be a JSON object"
                ))
            })?;
            let name = get_opt_str(sym_obj, "name")?.ok_or_else(|| {
                BincompatError::InvalidArgument(format!(
                    "{ctx}: exported_symbols[{si}] missing string field 'name'"
                ))
            })?;
            let version = get_opt_str(sym_obj, "version")?;
            let is_default_version = get_opt_bool(sym_obj, "is_default_version")?.unwrap_or(true);
            let binding = match get_opt_str(sym_obj, "binding")? {
                Some(raw) => SymbolBinding::parse(&raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "{ctx}: exported_symbols[{si}] unknown binding '{raw}'"
                    ))
                })?,
                None => SymbolBinding::Global,
            };
            let sym_type = match get_opt_str(sym_obj, "type")? {
                Some(raw) => SymbolType::parse(&raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "{ctx}: exported_symbols[{si}] unknown symbol type '{raw}'"
                    ))
                })?,
                None => SymbolType::Func,
            };
            let visibility = match get_opt_str(sym_obj, "visibility")? {
                Some(raw) => SymbolVisibility::parse(&raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "{ctx}: exported_symbols[{si}] unknown visibility '{raw}'"
                    ))
                })?,
                None => SymbolVisibility::Default,
            };
            let size = get_opt_u64(sym_obj, "size")?.unwrap_or(0);
            exported_symbols.push(ExportedSymbol {
                name,
                version,
                is_default_version,
                binding,
                sym_type,
                visibility,
                size,
            });
        }
    }
    exported_symbols.sort_unstable();
    exported_symbols.dedup();

    let is_dynamic = get_opt_bool(fields, "is_dynamic")?.unwrap_or_else(|| {
        !needed.is_empty()
            || interpreter.is_some()
            || !requirements.is_empty()
            || !verdefs.is_empty()
            || !exported_symbols.is_empty()
            || has_dt_relr
            || has_textrel
    });

    Ok((
        path,
        BinaryAnalysis {
            elf_type,
            machine,
            endianness,
            is_dynamic,
            interpreter,
            soname,
            needed,
            rpath,
            runpath,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr,
            has_textrel,
            hardening,
            gnu_properties,
            fortified_symbols,
            dynsym_count: 0,
            requirements,
            max_versions,
            abi_tags,
            verdefs,
            exported_symbols,
        },
    ))
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn obj_get<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_opt_str(fields: &[(String, JsonValue)], key: &str) -> Result<Option<String>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "field '{key}' must be a string or null"
        ))),
    }
}

fn get_opt_bool(fields: &[(String, JsonValue)], key: &str) -> Result<Option<bool>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "field '{key}' must be a boolean"
        ))),
    }
}

fn get_opt_u32(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u32>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(raw)) => raw.parse::<u32>().map(Some).map_err(|_| {
            BincompatError::InvalidArgument(format!("field '{key}' must be an unsigned integer"))
        }),
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "field '{key}' must be an unsigned integer or null"
        ))),
    }
}

fn get_opt_u64(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u64>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(raw)) => raw.parse::<u64>().map(Some).map_err(|_| {
            BincompatError::InvalidArgument(format!("field '{key}' must be an unsigned integer"))
        }),
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "field '{key}' must be an unsigned integer or null"
        ))),
    }
}

fn get_opt_usize(fields: &[(String, JsonValue)], key: &str) -> Result<Option<usize>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(raw)) => raw.parse::<usize>().map(Some).map_err(|_| {
            BincompatError::InvalidArgument(format!("field '{key}' must be a non-negative integer"))
        }),
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "field '{key}' must be a non-negative integer"
        ))),
    }
}

fn get_opt_str_array(fields: &[(String, JsonValue)], key: &str, ctx: &str) -> Result<Vec<String>> {
    match obj_get(fields, key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    BincompatError::InvalidArgument(format!("{ctx}: '{key}[{i}]' must be a string"))
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(BincompatError::InvalidArgument(format!(
            "{ctx}: field '{key}' must be an array of strings"
        ))),
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_json(input: &str) -> Result<JsonValue> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(BincompatError::InvalidArgument(format!(
            "unexpected trailing JSON content at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| {
            BincompatError::InvalidArgument("unexpected end of JSON input".to_string())
        })?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(BincompatError::InvalidArgument(format!(
                "unexpected byte 0x{other:02x} at byte {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(BincompatError::InvalidArgument(format!(
                "invalid JSON literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(BincompatError::InvalidArgument(
                "JSON nesting depth exceeds maximum allowed limit".to_string(),
            ));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut fields = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BincompatError::InvalidArgument(format!(
                    "expected JSON object key string at byte {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(BincompatError::InvalidArgument(format!(
                    "expected ':' after JSON key at byte {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => {
                    return Err(BincompatError::InvalidArgument(format!(
                        "expected ',' or '}}' in JSON object at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(BincompatError::InvalidArgument(
                "JSON nesting depth exceeds maximum allowed limit".to_string(),
            ));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(BincompatError::InvalidArgument(format!(
                        "expected ',' or ']' in JSON array at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let tail =
                        std::str::from_utf8(&self.bytes[chunk_start..self.pos]).map_err(|_| {
                            BincompatError::InvalidArgument("invalid UTF-8 in JSON string".into())
                        })?;
                    out.push_str(tail);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let chunk =
                        std::str::from_utf8(&self.bytes[chunk_start..self.pos]).map_err(|_| {
                            BincompatError::InvalidArgument("invalid UTF-8 in JSON string".into())
                        })?;
                    out.push_str(chunk);
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        BincompatError::InvalidArgument("unterminated JSON escape".to_string())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(BincompatError::InvalidArgument(
                                        "unpaired high UTF-16 surrogate in JSON string".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(BincompatError::InvalidArgument(
                                        "invalid low UTF-16 surrogate in JSON string".to_string(),
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    BincompatError::InvalidArgument(
                                        "invalid Unicode scalar in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(BincompatError::InvalidArgument(
                                    "unexpected low UTF-16 surrogate in JSON string".to_string(),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    BincompatError::InvalidArgument(
                                        "invalid Unicode escape in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(BincompatError::InvalidArgument(format!(
                                "invalid JSON escape sequence at byte {}",
                                self.pos - 1
                            )));
                        }
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1f => {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.pos
                    )));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(BincompatError::InvalidArgument(
            "unterminated JSON string".to_string(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
            BincompatError::InvalidArgument("truncated \\uXXXX escape in JSON string".to_string())
        })?;
        self.pos += 4;
        let mut val = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(BincompatError::InvalidArgument(
                        "invalid hex digit in \\uXXXX escape".to_string(),
                    ));
                }
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(BincompatError::InvalidArgument(format!(
                    "invalid JSON number at byte {start}"
                )));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BincompatError::InvalidArgument(format!(
                    "invalid JSON fractional number at byte {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BincompatError::InvalidArgument(format!(
                    "invalid JSON exponent at byte {start}"
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .to_string();
        Ok(JsonValue::Number(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{render_batch_scan, render_scan, BatchScanEntry, OutputFormat};

    fn sample_analysis() -> BinaryAnalysis {
        let mut max_versions = BTreeMap::new();
        max_versions.insert("GLIBC".to_string(), Version::parse("2.34").unwrap());
        BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86-64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: true,
            interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            soname: Some("libdemo.so.1".to_string()),
            needed: vec!["libc.so.6".to_string(), "libm.so.6".to_string()],
            rpath: None,
            runpath: Some("$ORIGIN/lib".to_string()),
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: true,
            has_textrel: false,
            hardening: HardeningReport {
                pie: PieStatus::Pie,
                relro: RelroStatus::Full,
                nx: NxStatus::Enabled,
                stack_canary: true,
            },
            gnu_properties: GnuProperties {
                cet_ibt: true,
                cet_shstk: true,
                aarch64_bti: false,
                aarch64_pac: false,
                x86_isa_needed: Some(0x3),
            },
            fortified_symbols: vec!["__memcpy_chk".to_string()],
            dynsym_count: 0,
            requirements: vec![
                VersionRequirement {
                    library: "libc.so.6".to_string(),
                    raw_tag: "GLIBC_2.34".to_string(),
                    parsed: VersionTag::parse("GLIBC_2.34"),
                    version_index: 0,
                    symbols: vec![AttributedSymbol {
                        name: "pthread_create".to_string(),
                        is_weak: false,
                        is_hidden: true,
                    }],
                },
                VersionRequirement {
                    library: "libc.so.6".to_string(),
                    raw_tag: "GLIBC_ABI_DT_RELR".to_string(),
                    parsed: VersionTag::parse("GLIBC_ABI_DT_RELR"),
                    version_index: 0,
                    symbols: Vec::new(),
                },
            ],
            max_versions,
            abi_tags: vec![AbiTagRequirement {
                library: "libc.so.6".to_string(),
                tag: "GLIBC_ABI_DT_RELR".to_string(),
                symbol_count: 0,
            }],
            verdefs: vec![VersionDefinition {
                index: 2,
                name: "LIBDEMO_1.0".to_string(),
                parents: Vec::new(),
                is_base: false,
                is_weak: false,
                hash: 0x1234,
            }],
            exported_symbols: vec![ExportedSymbol {
                name: "demo_init".to_string(),
                version: Some("LIBDEMO_1.0".to_string()),
                is_default_version: true,
                binding: SymbolBinding::Global,
                sym_type: SymbolType::Func,
                visibility: SymbolVisibility::Default,
                size: 48,
            }],
        }
    }

    #[test]
    fn round_trips_single_and_batch_scan_json_snapshots() {
        let analysis = sample_analysis();
        let single_json = render_scan(OutputFormat::Json, "/app/bin/demo", &analysis);
        let parsed_single = parse_scan_snapshot(&single_json).unwrap();
        match parsed_single {
            ScanSnapshot::Single { path, analysis: rt } => {
                assert_eq!(path, "/app/bin/demo");
                assert_eq!(*rt, analysis);
            }
            ScanSnapshot::Batch { .. } => panic!("expected Single snapshot"),
        }

        let batch_json = render_batch_scan(
            OutputFormat::Json,
            &[
                BatchScanEntry {
                    path: "dist/a.elf".to_string(),
                    analysis: analysis.clone(),
                },
                BatchScanEntry {
                    path: "dist/sub/b.elf".to_string(),
                    analysis: analysis.clone(),
                },
            ],
            3,
        );
        let parsed_batch = parse_scan_snapshot(&batch_json).unwrap();
        match parsed_batch {
            ScanSnapshot::Batch {
                entries,
                skipped_non_elf,
                excluded,
            } => {
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0].path, "dist/a.elf");
                assert_eq!(entries[1].path, "dist/sub/b.elf");
                assert_eq!(entries[0].analysis, analysis);
                assert_eq!(skipped_non_elf, 3);
                assert_eq!(excluded, 0);
            }
            ScanSnapshot::Single { .. } => panic!("expected Batch snapshot"),
        }
    }

    #[test]
    fn parses_bare_array_minimal_snapshot_and_unicode_escapes() {
        let minimal = r#"[{"path": "dir/app\u0020\uD83D\uDE80", "elf_type": "ET_DYN", "max_versions": {"GLIBC": "2.28"}, "abi_tags": [{"library": "libc.so.6", "tag": "GLIBC_ABI_DT_RELR"}], "gnu_properties": {"x86_isa_level": 2}}]"#;
        let parsed = parse_scan_snapshot(minimal).unwrap();
        match parsed {
            ScanSnapshot::Batch { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].path, "dir/app \u{1F680}");
                assert_eq!(entries[0].analysis.gnu_properties.x86_isa_level(), Some(2));
                assert_eq!(
                    entries[0].analysis.max_versions.get("GLIBC"),
                    Some(&Version::parse("2.28").unwrap())
                );
                assert_eq!(entries[0].analysis.abi_tags.len(), 1);
                assert_eq!(entries[0].analysis.requirements.len(), 2);
            }
            _ => panic!("expected Batch snapshot"),
        }
    }

    #[test]
    fn rejects_invalid_json_deep_nesting_and_non_scan_documents() {
        assert!(parse_scan_snapshot("").is_err());
        assert!(parse_scan_snapshot("{}").is_err());
        assert!(parse_scan_snapshot("{\"command\": \"diff\", \"passed\": true}").is_err());
        assert!(parse_scan_snapshot("{\"elf_type\": \"ET_DYN\"} trailing").is_err());
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_scan_snapshot(&deep).is_err());
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::distro::{is_musl_target_spec, lookup_distro, supported_target_ids};
use crate::elf::RelroStatus;
use crate::error::{BincompatError, Result};
use crate::policy::Policy;
use crate::version::Version;

/// Policy rules loaded from a TOML-subset `bincompat.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    pub target: Option<String>,
    pub max_glibc: Option<Version>,
    pub max_glibcxx: Option<Version>,
    pub max_cxxabi: Option<Version>,
    pub max_versions: BTreeMap<String, Version>,
    pub forbid_abi_tags: Vec<String>,
    pub forbid_needed: Vec<String>,
    pub allow_needed: Vec<String>,
    pub ignore_weak_symbols: Option<bool>,
    pub allow_symbols: Vec<String>,
    pub exclude: Vec<String>,
    pub forbid_rpath: Option<bool>,
    pub forbid_textrel: Option<bool>,
    pub require_pie: Option<bool>,
    /// `Some(None)` represents `require_relro = "none"`; `Some(Some(level))` represents
    /// `"partial"` or `"full"`.
    pub require_relro: Option<Option<RelroStatus>>,
    pub require_nx: Option<bool>,
    pub require_canary: Option<bool>,
    pub require_fortify: Option<bool>,
    pub require_cet: Option<bool>,
    pub require_bti: Option<bool>,
    pub require_pac: Option<bool>,
    pub max_x86_isa: Option<u8>,
    pub require_hardening: Option<bool>,
    pub exports_baseline: Option<String>,
}

impl PolicyConfig {
    /// Resolves `exports_baseline` relative to the config file's parent directory
    /// (falling back to CWD if only a CWD-relative path exists).
    pub fn resolve_exports_baseline_path(&self, config_path: &Path) -> Option<PathBuf> {
        let raw = self.exports_baseline.as_deref()?;
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            return Some(path);
        }
        if let Some(parent) = config_path.parent() {
            if !parent.as_os_str().is_empty() {
                let candidate = parent.join(&path);
                if candidate.exists() || !path.exists() {
                    return Some(candidate);
                }
            }
        }
        Some(path)
    }
    /// Applies this config onto `policy`.
    ///
    /// When `apply_target` is true and `self.target` is set, the distro baseline is
    /// applied first so explicit version ceilings in this config override baseline
    /// defaults deterministically.
    pub fn apply_to_policy(&self, policy: &mut Policy, apply_target: bool) -> Result<()> {
        if apply_target {
            if let Some(target) = &self.target {
                policy.apply_distro_target(target)?;
            }
        }
        if self.require_hardening == Some(true) {
            policy.enable_standard_hardening();
        }
        if let Some(v) = self.forbid_rpath {
            policy.forbid_rpath = v;
        }
        if let Some(v) = self.forbid_textrel {
            policy.forbid_textrel = v;
        }
        if let Some(v) = self.require_pie {
            policy.require_pie = v;
        }
        if let Some(v) = self.require_relro {
            policy.min_relro = v;
        }
        if let Some(v) = self.require_nx {
            policy.require_nx = v;
        }
        if let Some(v) = self.require_canary {
            policy.require_canary = v;
        }
        if let Some(v) = self.require_fortify {
            policy.require_fortify = v;
        }
        if let Some(v) = self.require_cet {
            policy.require_cet = v;
        }
        if let Some(v) = self.require_bti {
            policy.require_bti = v;
        }
        if let Some(v) = self.require_pac {
            policy.require_pac = v;
        }
        if let Some(v) = self.max_x86_isa {
            policy.max_x86_isa = Some(v);
        }
        for tag in &self.forbid_abi_tags {
            policy.forbid_abi_tags.insert(tag.clone());
        }
        for lib in &self.forbid_needed {
            policy.forbid_needed.insert(lib.clone());
        }
        for lib in &self.allow_needed {
            policy.allow_needed.insert(lib.clone());
        }
        if let Some(v) = self.ignore_weak_symbols {
            policy.ignore_weak_symbols = v;
        }
        for sym in &self.allow_symbols {
            policy.allow_symbols.insert(sym.clone());
        }
        for (family, version) in &self.max_versions {
            policy.set_max_version(family.clone(), version.clone());
        }
        if let Some(v) = &self.max_glibc {
            policy.set_max_version("GLIBC", v.clone());
        }
        if let Some(v) = &self.max_glibcxx {
            policy.set_max_version("GLIBCXX", v.clone());
        }
        if let Some(v) = &self.max_cxxabi {
            policy.set_max_version("CXXABI", v.clone());
        }
        Ok(())
    }
}

/// Reads and parses a TOML-subset policy configuration file from disk.
pub fn load_policy_config(path: &Path) -> Result<PolicyConfig> {
    let raw = fs::read_to_string(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_policy_config(&raw).map_err(|err| match err {
        BincompatError::InvalidArgument(msg) => {
            BincompatError::InvalidArgument(format!("config '{}': {msg}", path.display()))
        }
        other => other,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    MaxVersions,
}

/// Parses a zero-dependency TOML-subset policy configuration string.
pub fn parse_policy_config(input: &str) -> Result<PolicyConfig> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let lines: Vec<&str> = input.lines().collect();
    let mut cfg = PolicyConfig::default();
    let mut section = Section::Root;
    let mut seen_root_keys: BTreeSet<String> = BTreeSet::new();
    let mut seen_max_version_keys: BTreeSet<String> = BTreeSet::new();

    let mut idx = 0usize;
    while idx < lines.len() {
        let line_no = idx + 1;
        let cleaned = strip_comment(lines[idx]).trim();
        idx += 1;

        if cleaned.is_empty() {
            continue;
        }

        if cleaned.starts_with('[') {
            if !cleaned.ends_with(']') {
                return Err(config_err(line_no, "unterminated table header"));
            }
            let table_name = cleaned[1..cleaned.len() - 1].trim();
            match table_name {
                "max_versions" => section = Section::MaxVersions,
                other => {
                    return Err(config_err(
                        line_no,
                        &format!("unknown table '[{other}]' (only [max_versions] is supported)"),
                    ));
                }
            }
            continue;
        }

        let (raw_key, raw_val) = split_key_value(cleaned, line_no)?;
        let key = parse_key(raw_key, line_no)?;
        let val_trimmed = raw_val.trim();
        if val_trimmed.is_empty() {
            return Err(config_err(
                line_no,
                &format!("missing value for key '{key}'"),
            ));
        }

        match section {
            Section::MaxVersions => {
                if !seen_max_version_keys.insert(key.clone()) {
                    return Err(config_err(
                        line_no,
                        &format!("duplicate key '{key}' in [max_versions]"),
                    ));
                }
                let ver_str = parse_string_value(val_trimmed, &key, line_no)?;
                let ver = Version::parse(&ver_str).ok_or_else(|| {
                    config_err(
                        line_no,
                        &format!("invalid dotted version '{ver_str}' for [max_versions].{key}"),
                    )
                })?;
                cfg.max_versions.insert(key, ver);
            }
            Section::Root => {
                if !seen_root_keys.insert(key.clone()) {
                    return Err(config_err(line_no, &format!("duplicate key '{key}'")));
                }
                match key.as_str() {
                    "target" => {
                        let target = parse_string_value(val_trimmed, "target", line_no)?;
                        if lookup_distro(&target).is_none() && !is_musl_target_spec(&target) {
                            return Err(config_err(
                                line_no,
                                &format!(
                                    "unknown target '{target}' (supported: {})",
                                    supported_target_ids().join(", ")
                                ),
                            ));
                        }
                        cfg.target = Some(target);
                    }
                    "max_glibc" => {
                        cfg.max_glibc =
                            Some(parse_version_value(val_trimmed, "max_glibc", line_no)?);
                    }
                    "max_glibcxx" => {
                        cfg.max_glibcxx =
                            Some(parse_version_value(val_trimmed, "max_glibcxx", line_no)?);
                    }
                    "max_cxxabi" => {
                        cfg.max_cxxabi =
                            Some(parse_version_value(val_trimmed, "max_cxxabi", line_no)?);
                    }
                    "forbid_rpath" => {
                        cfg.forbid_rpath =
                            Some(parse_bool_value(val_trimmed, "forbid_rpath", line_no)?);
                    }
                    "forbid_textrel" => {
                        cfg.forbid_textrel =
                            Some(parse_bool_value(val_trimmed, "forbid_textrel", line_no)?);
                    }
                    "require_pie" => {
                        cfg.require_pie =
                            Some(parse_bool_value(val_trimmed, "require_pie", line_no)?);
                    }
                    "require_relro" => {
                        let spec = parse_string_value(val_trimmed, "require_relro", line_no)?;
                        let parsed = match spec.to_ascii_lowercase().as_str() {
                            "none" => None,
                            "partial" => Some(RelroStatus::Partial),
                            "full" => Some(RelroStatus::Full),
                            _ => {
                                return Err(config_err(
                                    line_no,
                                    &format!(
                                        "expected 'none', 'partial', or 'full' for 'require_relro', got '{spec}'"
                                    ),
                                ));
                            }
                        };
                        cfg.require_relro = Some(parsed);
                    }
                    "require_nx" => {
                        cfg.require_nx =
                            Some(parse_bool_value(val_trimmed, "require_nx", line_no)?);
                    }
                    "require_canary" => {
                        cfg.require_canary =
                            Some(parse_bool_value(val_trimmed, "require_canary", line_no)?);
                    }
                    "require_fortify" => {
                        cfg.require_fortify =
                            Some(parse_bool_value(val_trimmed, "require_fortify", line_no)?);
                    }
                    "require_cet" => {
                        cfg.require_cet =
                            Some(parse_bool_value(val_trimmed, "require_cet", line_no)?);
                    }
                    "require_bti" => {
                        cfg.require_bti =
                            Some(parse_bool_value(val_trimmed, "require_bti", line_no)?);
                    }
                    "require_pac" => {
                        cfg.require_pac =
                            Some(parse_bool_value(val_trimmed, "require_pac", line_no)?);
                    }
                    "max_x86_isa" => {
                        let spec = parse_string_value(val_trimmed, "max_x86_isa", line_no)?;
                        let level = Policy::parse_x86_isa_level(&spec).map_err(|_| {
                            config_err(
                                line_no,
                                &format!(
                                    "expected 'v1', 'v2', 'v3', or 'v4' for 'max_x86_isa', got '{spec}'"
                                ),
                            )
                        })?;
                        cfg.max_x86_isa = Some(level);
                    }
                    "require_hardening" => {
                        cfg.require_hardening =
                            Some(parse_bool_value(val_trimmed, "require_hardening", line_no)?);
                    }
                    "forbid_abi_tags" => {
                        cfg.forbid_abi_tags = parse_string_array_value(
                            val_trimmed,
                            &lines,
                            &mut idx,
                            line_no,
                            "forbid_abi_tags",
                        )?;
                    }
                    "forbid_needed" => {
                        cfg.forbid_needed = parse_string_array_value(
                            val_trimmed,
                            &lines,
                            &mut idx,
                            line_no,
                            "forbid_needed",
                        )?;
                    }
                    "allow_needed" => {
                        cfg.allow_needed = parse_string_array_value(
                            val_trimmed,
                            &lines,
                            &mut idx,
                            line_no,
                            "allow_needed",
                        )?;
                    }
                    "ignore_weak_symbols" => {
                        cfg.ignore_weak_symbols = Some(parse_bool_value(
                            val_trimmed,
                            "ignore_weak_symbols",
                            line_no,
                        )?);
                    }
                    "allow_symbols" => {
                        let items = parse_string_array_value(
                            val_trimmed,
                            &lines,
                            &mut idx,
                            line_no,
                            "allow_symbols",
                        )?;
                        for item in &items {
                            Policy::validate_allow_symbol_spec(item).map_err(|err| {
                                config_err(
                                    line_no,
                                    &format!("invalid entry in 'allow_symbols': {err}"),
                                )
                            })?;
                        }
                        cfg.allow_symbols = items;
                    }
                    "exclude" => {
                        cfg.exclude = parse_string_array_value(
                            val_trimmed,
                            &lines,
                            &mut idx,
                            line_no,
                            "exclude",
                        )?;
                    }
                    "exports_baseline" => {
                        let raw = parse_string_value(val_trimmed, "exports_baseline", line_no)?;
                        if raw.is_empty() {
                            return Err(config_err(
                                line_no,
                                "'exports_baseline' must be a non-empty file path",
                            ));
                        }
                        cfg.exports_baseline = Some(raw);
                    }
                    other => {
                        return Err(config_err(
                            line_no,
                            &format!("unknown config key '{other}'"),
                        ));
                    }
                }
            }
        }
    }

    Ok(cfg)
}

fn config_err(line_no: usize, msg: &str) -> BincompatError {
    BincompatError::InvalidArgument(format!("line {line_no}: {msg}"))
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..byte_idx],
                _ => {}
            }
        }
    }
    line
}

fn split_key_value(line: &str, line_no: usize) -> Result<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '=' => return Ok((&line[..byte_idx], &line[byte_idx + 1..])),
                _ => {}
            }
        }
    }
    Err(config_err(line_no, "expected 'key = value' assignment"))
}

fn parse_key(raw: &str, line_no: usize) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(config_err(line_no, "empty key before '='"));
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let key = parse_string_value(trimmed, "key", line_no)?;
        if key.is_empty() {
            return Err(config_err(line_no, "empty quoted key before '='"));
        }
        return Ok(key);
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(config_err(
            line_no,
            &format!("invalid bare key '{trimmed}'"),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_bool_value(raw: &str, key: &str, line_no: usize) -> Result<bool> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(config_err(
            line_no,
            &format!("expected boolean (true or false) for '{key}', got '{other}'"),
        )),
    }
}

fn parse_version_value(raw: &str, key: &str, line_no: usize) -> Result<Version> {
    let s = parse_string_value(raw, key, line_no)?;
    Version::parse(&s).ok_or_else(|| {
        config_err(
            line_no,
            &format!("invalid dotted version '{s}' for '{key}'"),
        )
    })
}

fn parse_string_value(raw: &str, key: &str, line_no: usize) -> Result<String> {
    let (val, rest) = parse_string_prefix(raw, key, line_no)?;
    if !rest.trim().is_empty() {
        return Err(config_err(
            line_no,
            &format!(
                "unexpected trailing tokens '{}' after string for '{key}'",
                rest.trim()
            ),
        ));
    }
    Ok(val)
}

fn parse_string_prefix<'a>(raw: &'a str, key: &str, line_no: usize) -> Result<(String, &'a str)> {
    let mut chars = raw.char_indices();
    let Some((_, quote)) = chars.next() else {
        return Err(config_err(line_no, &format!("expected string for '{key}'")));
    };
    if quote == '\'' {
        for (byte_idx, ch) in chars {
            if ch == '\'' {
                return Ok((raw[1..byte_idx].to_string(), &raw[byte_idx + 1..]));
            }
        }
        return Err(config_err(
            line_no,
            &format!("unterminated single-quoted string for '{key}'"),
        ));
    }
    if quote != '"' {
        return Err(config_err(
            line_no,
            &format!("expected quoted string for '{key}', got '{raw}'"),
        ));
    }

    let mut out = String::new();
    let mut escaped = false;
    for (byte_idx, ch) in chars {
        if escaped {
            escaped = false;
            match ch {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(config_err(
                        line_no,
                        &format!("unsupported escape '\\{other}' in string for '{key}'"),
                    ));
                }
            }
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Ok((out, &raw[byte_idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    Err(config_err(
        line_no,
        &format!("unterminated double-quoted string for '{key}'"),
    ))
}

fn parse_string_array_value(
    first_val: &str,
    lines: &[&str],
    next_idx: &mut usize,
    start_line_no: usize,
    key: &str,
) -> Result<Vec<String>> {
    if !first_val.starts_with('[') {
        return Err(config_err(
            start_line_no,
            &format!("expected array '[...]' for '{key}', got '{first_val}'"),
        ));
    }

    // Collect (line_no, fragment) chunks between the opening '[' and matching closing ']'.
    let mut chunks: Vec<(usize, &str)> = Vec::new();
    let mut cur_line_no = start_line_no;
    let mut cur_slice = &first_val[1..];
    let mut found_close = false;

    loop {
        if let Some(close_pos) = find_closing_bracket(cur_slice, key, cur_line_no)? {
            let before = &cur_slice[..close_pos];
            let after = cur_slice[close_pos + 1..].trim();
            if !after.is_empty() {
                return Err(config_err(
                    cur_line_no,
                    &format!("unexpected trailing tokens '{after}' after ']' for '{key}'"),
                ));
            }
            if !before.trim().is_empty() {
                chunks.push((cur_line_no, before));
            }
            found_close = true;
            break;
        }
        if !cur_slice.trim().is_empty() {
            chunks.push((cur_line_no, cur_slice));
        }
        if *next_idx >= lines.len() {
            break;
        }
        cur_line_no = *next_idx + 1;
        cur_slice = strip_comment(lines[*next_idx]);
        *next_idx += 1;
    }

    if !found_close {
        return Err(config_err(
            start_line_no,
            &format!("unterminated array for '{key}'"),
        ));
    }

    let mut items = Vec::new();
    let mut expect_item_or_end = true;
    for (chunk_line, mut rest) in chunks {
        loop {
            rest = rest.trim_start();
            if rest.is_empty() {
                break;
            }
            if expect_item_or_end {
                if rest.starts_with(',') {
                    return Err(config_err(
                        chunk_line,
                        &format!("unexpected ',' in array '{key}'"),
                    ));
                }
                let (item, tail) = parse_string_prefix(rest, key, chunk_line)?;
                if item.is_empty() {
                    return Err(config_err(
                        chunk_line,
                        &format!("empty string entry not allowed in '{key}'"),
                    ));
                }
                items.push(item);
                rest = tail;
                expect_item_or_end = false;
            } else if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma;
                expect_item_or_end = true;
            } else {
                return Err(config_err(
                    chunk_line,
                    &format!("expected ',' between array elements in '{key}'"),
                ));
            }
        }
    }

    Ok(items)
}

fn find_closing_bracket(slice: &str, key: &str, line_no: usize) -> Result<Option<usize>> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (byte_idx, ch) in slice.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => {
                    return Err(config_err(
                        line_no,
                        &format!("nested arrays are not supported in '{key}'"),
                    ));
                }
                ']' => return Ok(Some(byte_idx)),
                _ => {}
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_policy_config_with_multiline_arrays_comments_and_max_versions() {
        let toml = r#"
# Project release portability gate
target = "rhel-8" # inline comment
max_glibc = "2.31"
max_glibcxx = "3.4.28"
max_cxxabi = "1.3.11"
forbid_rpath = true
forbid_textrel = true
require_pie = true
require_relro = "full"
require_nx = true
require_canary = true
require_fortify = false
require_cet = true
require_bti = true
require_pac = false
max_x86_isa = "v2"
require_hardening = true

forbid_abi_tags = ["GLIBC_ABI_DT_RELR"]
forbid_needed = [
  # Disallow OpenSSL 1.1 and custom hash-containing tag comment
  "libssl.so.1.1", # trailing comment
  'libcrypto.so.1.1',
]
allow_needed = [
  "libc.so.6",
  "libm.so.6",
]
ignore_weak_symbols = true
allow_symbols = [
  "arc4random@GLIBC_2.36",
  "pthread_*",
]
exclude = [
  "*.debug",
  "**/build/**",
]

[max_versions]
GCC = "4.2.0"
"CXXABI" = "1.3.12"
"#;
        let cfg = parse_policy_config(toml).unwrap();
        assert_eq!(cfg.target.as_deref(), Some("rhel-8"));
        assert_eq!(cfg.max_glibc, Version::parse("2.31"));
        assert_eq!(cfg.max_glibcxx, Version::parse("3.4.28"));
        assert_eq!(cfg.max_cxxabi, Version::parse("1.3.11"));
        assert_eq!(cfg.forbid_rpath, Some(true));
        assert_eq!(cfg.forbid_textrel, Some(true));
        assert_eq!(cfg.require_pie, Some(true));
        assert_eq!(cfg.require_relro, Some(Some(RelroStatus::Full)));
        assert_eq!(cfg.require_nx, Some(true));
        assert_eq!(cfg.require_canary, Some(true));
        assert_eq!(cfg.require_fortify, Some(false));
        assert_eq!(cfg.require_cet, Some(true));
        assert_eq!(cfg.require_bti, Some(true));
        assert_eq!(cfg.require_pac, Some(false));
        assert_eq!(cfg.max_x86_isa, Some(2));
        assert_eq!(cfg.require_hardening, Some(true));
        assert_eq!(cfg.forbid_abi_tags, vec!["GLIBC_ABI_DT_RELR"]);
        assert_eq!(cfg.forbid_needed, vec!["libssl.so.1.1", "libcrypto.so.1.1"]);
        assert_eq!(cfg.allow_needed, vec!["libc.so.6", "libm.so.6"]);
        assert_eq!(cfg.ignore_weak_symbols, Some(true));
        assert_eq!(
            cfg.allow_symbols,
            vec!["arc4random@GLIBC_2.36", "pthread_*"]
        );
        assert_eq!(cfg.exclude, vec!["*.debug", "**/build/**"]);
        assert_eq!(
            cfg.max_versions.get("GCC"),
            Version::parse("4.2.0").as_ref()
        );
        assert_eq!(
            cfg.max_versions.get("CXXABI"),
            Version::parse("1.3.12").as_ref()
        );

        let mut policy = Policy::default();
        cfg.apply_to_policy(&mut policy, true).unwrap();
        // Top-level max_glibc overrides rhel-8 default (2.28 -> 2.31)
        assert_eq!(
            policy.max_versions.get("GLIBC"),
            Version::parse("2.31").as_ref()
        );
        assert_eq!(
            policy.max_versions.get("GCC"),
            Version::parse("4.2.0").as_ref()
        );
        assert!(policy.forbid_textrel);
        assert!(policy.forbid_rpath);
        assert!(policy.require_cet);
        assert!(policy.require_bti);
        assert!(!policy.require_pac);
        assert_eq!(policy.max_x86_isa, Some(2));
        assert!(policy.forbid_needed.contains("libssl.so.1.1"));
        assert!(policy.allow_needed.contains("libc.so.6"));
        assert!(policy.ignore_weak_symbols);
        assert!(policy.allow_symbols.contains("arc4random@GLIBC_2.36"));
        assert!(policy.allow_symbols.contains("pthread_*"));
    }

    #[test]
    fn supports_relro_none_empty_arrays_and_hash_inside_strings() {
        let toml = "\u{feff}\
target = \"alpine\"\n\
require_hardening = true\n\
require_relro = \"none\"\n\
forbid_needed = []\n\
forbid_abi_tags = [\n  # empty multiline\n]\n\
allow_needed = [\"lib#special.so.1\"]\n";
        let cfg = parse_policy_config(toml).unwrap();
        assert_eq!(cfg.target.as_deref(), Some("alpine"));
        assert_eq!(cfg.require_relro, Some(None));
        assert!(cfg.forbid_needed.is_empty());
        assert!(cfg.forbid_abi_tags.is_empty());
        assert_eq!(cfg.allow_needed, vec!["lib#special.so.1"]);

        let mut policy = Policy::default();
        cfg.apply_to_policy(&mut policy, true).unwrap();
        assert_eq!(policy.min_relro, None);
        assert!(policy.require_pie);
    }

    #[test]
    fn reports_exact_one_based_line_numbers_on_errors() {
        let cases = [
            (
                "\n\nunknown_key = true\n",
                "line 3: unknown config key 'unknown_key'",
            ),
            (
                "target = \"rhel-8\"\nforbid_rpath = \"yes\"\n",
                "line 2: expected boolean",
            ),
            (
                "target = \"rhel-8\"\nrequire_relro = \"strict\"\n",
                "line 2: expected 'none', 'partial', or 'full'",
            ),
            (
                "target = \"rhel-8\"\nmax_x86_isa = \"v5\"\n",
                "line 2: expected 'v1', 'v2', 'v3', or 'v4' for 'max_x86_isa'",
            ),
            (
                "require_cet = \"yes\"\n",
                "line 1: expected boolean (true or false) for 'require_cet'",
            ),
            (
                "ignore_weak_symbols = \"yes\"\n",
                "line 1: expected boolean (true or false) for 'ignore_weak_symbols'",
            ),
            (
                "allow_symbols = [\"@GLIBC_2.36\"]\n",
                "line 1: invalid entry in 'allow_symbols'",
            ),
            (
                "allow_symbols = [\"arc4random@\"]\n",
                "line 1: invalid entry in 'allow_symbols'",
            ),
            (
                "exclude = \"*.debug\"\n",
                "line 1: expected array '[...]' for 'exclude'",
            ),
            (
                "exclude = [\"\"]\n",
                "line 1: empty string entry not allowed in 'exclude'",
            ),
            (
                "max_glibc = \"not-a-ver\"\n",
                "line 1: invalid dotted version",
            ),
            (
                "target = \"bogus-os\"\n",
                "line 1: unknown target 'bogus-os'",
            ),
            (
                "[unknown_table]\n",
                "line 1: unknown table '[unknown_table]'",
            ),
            ("[unterminated\n", "line 1: unterminated table header"),
            ("no_equals_here\n", "line 1: expected 'key = value'"),
            (
                "forbid_needed = [\n  \"libc.so.6\"\n  \"libm.so.6\"\n]\n",
                "line 3: expected ','",
            ),
            (
                "forbid_needed = [\n  \"libc.so.6\",\n",
                "line 1: unterminated array",
            ),
            (
                "forbid_rpath = true\nforbid_rpath = false\n",
                "line 2: duplicate key 'forbid_rpath'",
            ),
            (
                "forbid_needed = \"libc.so.6\"\n",
                "line 1: expected array '[...]'",
            ),
            ("forbid_needed = [\"\"]\n", "line 1: empty string entry"),
        ];

        for (input, expected) in cases {
            let err = parse_policy_config(input).unwrap_err().to_string();
            assert!(
                err.contains(expected),
                "expected {expected:?} in error {err:?} for input:\n{input}"
            );
        }
    }

    #[test]
    fn parses_exports_baseline_key_and_resolves_relative_to_config_dir() {
        let cfg = parse_policy_config(
            "target = \"rhel-8\"\nexports_baseline = \"baselines/v1-exports.json\"\n",
        )
        .unwrap();
        assert_eq!(
            cfg.exports_baseline.as_deref(),
            Some("baselines/v1-exports.json")
        );
        let resolved = cfg
            .resolve_exports_baseline_path(Path::new("/repo/ci/bincompat.toml"))
            .unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("/repo/ci/baselines/v1-exports.json")
        );

        let err = parse_policy_config("exports_baseline = \"\"\n").unwrap_err();
        assert!(err.to_string().contains("line 1"));
    }
}

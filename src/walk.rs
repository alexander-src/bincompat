use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::error::{BincompatError, Result};

const ELF64_SNIFF_MAGIC: [u8; 5] = [0x7f, b'E', b'L', b'F', 2];

/// Options controlling directory discovery for multi-binary `scan` and `check`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoverOptions {
    /// When true, descend recursively into subdirectories without following symlinks.
    /// When false, scan only regular files directly inside each given directory.
    pub recursive: bool,
    /// Glob patterns (`*`, `?`, `**`) matched against entry basenames and
    /// `/`-normalized paths relative to each scanned root directory.
    pub excludes: Vec<String>,
}

/// Deterministic discovery result returned by [`discover_targets`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredTargets {
    pub elf_files: Vec<PathBuf>,
    pub skipped_non_elf: usize,
    pub excluded: usize,
}

/// A candidate file discovered before ELF64 header sniffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePath {
    pub path: PathBuf,
    /// True when passed directly as an explicit CLI file argument (skip magic sniffing).
    pub explicit: bool,
}

/// Deterministic candidate file list produced by [`collect_candidate_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectedCandidates {
    pub files: Vec<CandidatePath>,
    pub excluded: usize,
}

/// Collects sorted regular candidate files from explicit paths and directories
/// without opening individual files for ELF magic sniffing yet.
pub fn collect_candidate_files(
    inputs: &[PathBuf],
    options: &DiscoverOptions,
) -> Result<CollectedCandidates> {
    let mut out = CollectedCandidates::default();
    let compiled_excludes: Vec<CompiledExclude> = options
        .excludes
        .iter()
        .filter_map(|p| CompiledExclude::compile(p))
        .collect();
    for input in inputs {
        let meta = fs::metadata(input).map_err(|source| BincompatError::Io {
            path: input.clone(),
            source,
        })?;
        if meta.is_dir() {
            walk_dir_candidates(input, "", options.recursive, &compiled_excludes, &mut out)?;
        } else {
            out.files.push(CandidatePath {
                path: input.clone(),
                explicit: true,
            });
        }
    }
    Ok(out)
}

/// Discovers ELF64 binary targets from explicit file paths and directories.
///
/// Explicit non-directory file arguments are returned directly without magic
/// sniffing so strict ELF parsing errors remain visible. Directory entries are
/// sorted lexicographically, never follow symlinks, prune paths matching
/// `options.excludes`, and skip regular files that do not start with the 5-byte
/// ELF64 header (`\x7fELF` + `EI_CLASS == 2`).
pub fn discover_targets(inputs: &[PathBuf], options: DiscoverOptions) -> Result<DiscoveredTargets> {
    let candidates = collect_candidate_files(inputs, &options)?;
    let mut out = DiscoveredTargets {
        elf_files: Vec::with_capacity(candidates.files.len()),
        skipped_non_elf: 0,
        excluded: candidates.excluded,
    };
    for cand in candidates.files {
        if cand.explicit || is_elf64_file(&cand.path)? {
            out.elf_files.push(cand.path);
        } else {
            out.skipped_non_elf += 1;
        }
    }
    Ok(out)
}

/// Returns true if `path` starts with the 5-byte ELF64 magic and class header.
pub fn is_elf64_file(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut header = [0u8; 5];
    let mut read_total = 0usize;
    while read_total < header.len() {
        match file.read(&mut header[read_total..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(BincompatError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(header == ELF64_SNIFF_MAGIC)
}

/// Matches a glob pattern (`*`, `?`, `**`) against a relative path or entry basename.
///
/// Patterns without `/` match the entry basename at any directory depth
/// (for example `*.debug` or `build`). Patterns containing `/` match the
/// `/`-normalized relative path from the walked root directory, where `**`
/// matches zero or more path segments (for example `tests/*` or `**/build/**`).
pub fn glob_matches(pattern: &str, rel_path: &str) -> bool {
    let pat_norm = pattern.replace('\\', "/");
    let mut pat = pat_norm.as_str();
    while let Some(stripped) = pat.strip_prefix("./") {
        pat = stripped;
    }
    let pat = pat.trim_matches('/');
    if pat.is_empty() {
        return false;
    }

    let rel_norm = rel_path.replace('\\', "/");
    let mut rel = rel_norm.as_str();
    while let Some(stripped) = rel.strip_prefix("./") {
        rel = stripped;
    }
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        return false;
    }

    if !pat.contains('/') {
        let basename = rel.rsplit('/').next().unwrap_or(rel);
        return wildcard_segment_match(pat, basename);
    }

    let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    glob_segments_match(&pat_segs, &path_segs)
}

fn glob_segments_match(pat: &[&str], path: &[&str]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < path.len() {
        if pi < pat.len() && pat[pi] == "**" {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < pat.len() && wildcard_segment_match(pat[pi], path[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == "**" {
        pi += 1;
    }
    pi == pat.len()
}

fn wildcard_segment_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard_bytes_match(pattern.as_bytes(), text.as_bytes());
    }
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

fn wildcard_bytes_match(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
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
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

enum CompiledExclude {
    Basename(String),
    PathSegments(Vec<String>),
}

impl CompiledExclude {
    fn compile(pattern: &str) -> Option<Self> {
        let pat_norm = pattern.replace('\\', "/");
        let mut pat = pat_norm.as_str();
        while let Some(stripped) = pat.strip_prefix("./") {
            pat = stripped;
        }
        let pat = pat.trim_matches('/');
        if pat.is_empty() {
            return None;
        }
        if !pat.contains('/') {
            Some(Self::Basename(pat.to_string()))
        } else {
            let segs = pat
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            Some(Self::PathSegments(segs))
        }
    }

    fn matches(&self, basename: &str, rel_path: &str) -> bool {
        match self {
            Self::Basename(pat) => wildcard_segment_match(pat, basename),
            Self::PathSegments(pat_segs) => {
                let rel_owned;
                let rel_str = if rel_path.contains('\\') {
                    rel_owned = rel_path.replace('\\', "/");
                    rel_owned.as_str()
                } else {
                    rel_path
                };
                let mut rel = rel_str;
                while let Some(stripped) = rel.strip_prefix("./") {
                    rel = stripped;
                }
                let rel = rel.trim_matches('/');
                if rel.is_empty() {
                    return false;
                }
                let pat_refs: Vec<&str> = pat_segs.iter().map(String::as_str).collect();
                let path_segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
                glob_segments_match(&pat_refs, &path_segs)
            }
        }
    }
}

fn is_excluded(excludes: &[CompiledExclude], basename: &str, rel_path: &str) -> bool {
    excludes.iter().any(|pat| pat.matches(basename, rel_path))
}

fn walk_dir_candidates(
    dir: &Path,
    rel_prefix: &str,
    recursive: bool,
    excludes: &[CompiledExclude],
    out: &mut CollectedCandidates,
) -> Result<()> {
    let read_dir = fs::read_dir(dir).map_err(|source| BincompatError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut entries: Vec<(OsString, fs::DirEntry)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|source| BincompatError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        entries.push((entry.file_name(), entry));
    }
    entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));

    let has_excludes = !excludes.is_empty();
    let needs_rel_path = excludes
        .iter()
        .any(|e| matches!(e, CompiledExclude::PathSegments(_)));

    for (file_name, entry) in entries {
        let ft = entry.file_type().map_err(|source| BincompatError::Io {
            path: entry.path(),
            source,
        })?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if !recursive {
                continue;
            }
            let path = entry.path();
            if has_excludes {
                let name_lossy = file_name.to_string_lossy();
                let rel_path = if rel_prefix.is_empty() {
                    name_lossy.as_ref().to_string()
                } else {
                    format!("{rel_prefix}/{name_lossy}")
                };
                if is_excluded(excludes, name_lossy.as_ref(), &rel_path) {
                    out.excluded += 1;
                    continue;
                }
                walk_dir_candidates(&path, &rel_path, true, excludes, out)?;
            } else {
                walk_dir_candidates(&path, "", true, excludes, out)?;
            }
        } else if ft.is_file() {
            if has_excludes {
                let name_lossy = file_name.to_string_lossy();
                let excluded = if needs_rel_path && !rel_prefix.is_empty() {
                    let rel_path = format!("{rel_prefix}/{name_lossy}");
                    is_excluded(excludes, name_lossy.as_ref(), &rel_path)
                } else {
                    is_excluded(excludes, name_lossy.as_ref(), name_lossy.as_ref())
                };
                if excluded {
                    out.excluded += 1;
                    continue;
                }
            }
            out.files.push(CandidatePath {
                path: entry.path(),
                explicit: false,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bincompat_walk_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sniffs_elf64_and_skips_non_elf_and_elf32_in_sorted_order() {
        let root = temp_test_dir("sorted_sniff");
        let sub = root.join("nested");
        fs::create_dir_all(&sub).unwrap();

        let elf64_stub = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        let elf32_stub = [0x7f, b'E', b'L', b'F', 1, 1, 1, 0];

        fs::write(root.join("z_bin"), elf64_stub).unwrap();
        fs::write(root.join("a_bin"), elf64_stub).unwrap();
        fs::write(root.join("script.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(root.join("tiny"), b"ab").unwrap();
        fs::write(root.join("app32"), elf32_stub).unwrap();
        fs::write(sub.join("deep_bin"), elf64_stub).unwrap();
        fs::write(sub.join("README.md"), b"notes\n").unwrap();

        // Non-recursive scans top-level regular files only
        let flat = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions {
                recursive: false,
                excludes: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(flat.elf_files, vec![root.join("a_bin"), root.join("z_bin")]);
        assert_eq!(flat.skipped_non_elf, 3);
        assert_eq!(flat.excluded, 0);

        // Recursive descends deterministically into nested subdirectories
        let deep = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions {
                recursive: true,
                excludes: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            deep.elf_files,
            vec![root.join("a_bin"), sub.join("deep_bin"), root.join("z_bin"),]
        );
        assert_eq!(deep.skipped_non_elf, 4);
        assert_eq!(deep.excluded, 0);

        // Explicit non-ELF file is preserved without skipping so analyze_file reports the error
        let explicit = discover_targets(
            &[root.join("script.sh")],
            DiscoverOptions {
                recursive: false,
                excludes: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(explicit.elf_files, vec![root.join("script.sh")]);
        assert_eq!(explicit.skipped_non_elf, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn glob_matcher_supports_star_question_and_double_star_segments() {
        assert!(glob_matches("*.debug", "app.debug"));
        assert!(glob_matches("*.debug", "nested/dir/app.debug"));
        assert!(!glob_matches("*.debug", "nested/dir/app.elf"));

        assert!(glob_matches("a?c.elf", "abc.elf"));
        assert!(!glob_matches("a?c.elf", "abbc.elf"));

        assert!(glob_matches("tests/*", "tests/unit.elf"));
        assert!(!glob_matches("tests/*", "tests"));
        assert!(!glob_matches("tests/*", "tests/sub/unit.elf"));

        assert!(glob_matches("**/build/**", "build"));
        assert!(glob_matches("**/build/**", "a/b/build"));
        assert!(glob_matches("**/build/**", "build/app.elf"));
        assert!(glob_matches("**/build/**", "a/build/debug/app.elf"));
        assert!(!glob_matches("**/build/**", "rebuild/app.elf"));

        assert!(glob_matches("**/*.debug", "top.debug"));
        assert!(glob_matches("**/*.debug", "a/b/deep.debug"));
        assert!(glob_matches("sub\\*.elf", "sub/foo.elf"));
        assert!(!glob_matches("", "foo.elf"));
    }

    #[test]
    fn excludes_files_and_prunes_directories_matching_globs() {
        let root = temp_test_dir("excludes");
        let tests_dir = root.join("tests");
        let nested_build = root.join("pkg").join("build").join("out");
        let keep_dir = root.join("pkg").join("bin");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::create_dir_all(&nested_build).unwrap();
        fs::create_dir_all(&keep_dir).unwrap();

        let elf64_stub = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        fs::write(root.join("app.elf"), elf64_stub).unwrap();
        fs::write(root.join("app.debug"), elf64_stub).unwrap();
        fs::write(tests_dir.join("test_a.elf"), elf64_stub).unwrap();
        fs::write(nested_build.join("built.elf"), elf64_stub).unwrap();
        fs::write(keep_dir.join("worker.elf"), elf64_stub).unwrap();
        fs::write(keep_dir.join("worker.debug"), elf64_stub).unwrap();

        let res = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions {
                recursive: true,
                excludes: vec![
                    "*.debug".to_string(),
                    "tests/*".to_string(),
                    "**/build/**".to_string(),
                ],
            },
        )
        .unwrap();

        assert_eq!(
            res.elf_files,
            vec![root.join("app.elf"), keep_dir.join("worker.elf")]
        );
        assert_eq!(res.skipped_non_elf, 0);
        // Excluded: app.debug, pkg/build (pruned directory), pkg/bin/worker.debug, tests/test_a.elf
        assert_eq!(res.excluded, 4);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_directory_cycles_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temp_test_dir("symlink_cycle");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();

        let elf64_stub = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        fs::write(root.join("real.elf"), elf64_stub).unwrap();
        fs::write(sub.join("inner.elf"), elf64_stub).unwrap();

        // Directory cycle + file symlink + dangling symlink
        symlink(&root, sub.join("loop_to_root")).unwrap();
        symlink(root.join("real.elf"), root.join("alias.elf")).unwrap();
        symlink(root.join("missing.elf"), root.join("dangling.elf")).unwrap();

        let res = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions {
                recursive: true,
                excludes: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            res.elf_files,
            vec![root.join("real.elf"), sub.join("inner.elf")]
        );
        assert_eq!(res.skipped_non_elf, 0);

        let _ = fs::remove_dir_all(&root);
    }
}

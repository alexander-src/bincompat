use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fmt::Write;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::distro::{evaluate_distro_matrix, DistroCompatibility};
use crate::elf::{
    analyze_file_with_options, AbiTagRequirement, AnalyzeOptions, BinaryAnalysis, Endianness,
};
use crate::error::{BincompatError, Result};
use crate::html::render_tree_html;
use crate::policy::Policy;
use crate::report::{endian_label, push_csv_field, BatchCheckEntry, OutputFormat};
use crate::version::Version;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

/// Default maximum recursion depth for `bincompat tree`.
pub const DEFAULT_TREE_MAX_DEPTH: usize = 32;

/// Configuration options for static ELF64 dynamic dependency tree resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeOptions {
    /// Additional library search directories (`--search-path`), searched after `DT_RPATH`.
    pub search_paths: Vec<PathBuf>,
    /// Optional root filesystem directory (`--sysroot`) prefixed onto absolute ELF search paths
    /// and standard system library directories.
    pub sysroot: Option<PathBuf>,
    /// When true, also search directories from the `LD_LIBRARY_PATH` environment variable.
    /// Disabled by default so CI runs remain deterministic.
    pub use_env: bool,
    /// When true, skip standard system library directories (`/lib64`, `/usr/lib64`, etc.).
    pub no_default_paths: bool,
    /// Maximum recursion depth for transitive `DT_NEEDED` resolution (root dependencies are depth 1).
    pub max_depth: usize,
}

impl Default for TreeOptions {
    fn default() -> Self {
        Self {
            search_paths: Vec::new(),
            sysroot: None,
            use_env: false,
            no_default_paths: false,
            max_depth: DEFAULT_TREE_MAX_DEPTH,
        }
    }
}

/// Which ELF loader search-path layer satisfied a `DT_NEEDED` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSource {
    DirectPath,
    Rpath,
    SearchPath,
    LdLibraryPath,
    Runpath,
    DefaultPath,
}

impl ResolutionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectPath => "direct",
            Self::Rpath => "rpath",
            Self::SearchPath => "search-path",
            Self::LdLibraryPath => "LD_LIBRARY_PATH",
            Self::Runpath => "runpath",
            Self::DefaultPath => "default",
        }
    }
}

/// Resolution outcome for one `DT_NEEDED` edge in the dependency tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyStatus {
    /// First expansion of a resolved ELF64 library; transitive dependencies are populated.
    Resolved,
    /// Library was already expanded elsewhere in the tree; children are omitted to avoid duplication.
    Seen,
    /// Circular dependency pointing back to an active ancestor on the current resolution path.
    Cycle,
    /// Library resolved cleanly, but transitive expansion stopped because `--max-depth` was reached.
    DepthLimit,
    /// No matching ELF64 object (same class, endianness, and `e_machine`) was found.
    Missing,
}

impl DependencyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Seen => "seen",
            Self::Cycle => "cycle",
            Self::DepthLimit => "depth-limit",
            Self::Missing => "missing",
        }
    }
}

/// One node in a static ELF64 dynamic dependency tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyNode {
    pub needed: String,
    pub status: DependencyStatus,
    pub resolved_path: Option<PathBuf>,
    pub source: Option<ResolutionSource>,
    pub searched_paths: Vec<PathBuf>,
    pub soname: Option<String>,
    pub max_versions: BTreeMap<String, Version>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub children: Vec<DependencyNode>,
}

/// Summary record for each unique resolved shared library in the transitive closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLibrarySummary {
    pub path: PathBuf,
    pub soname: Option<String>,
    pub source: ResolutionSource,
    pub max_versions: BTreeMap<String, Version>,
    pub has_dt_relr: bool,
    pub abi_tags: Vec<AbiTagRequirement>,
}

/// Aggregated transitive ABI and resolution summary across root and all resolved libraries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSummary {
    pub unique_resolved: usize,
    pub missing_count: usize,
    pub missing_libraries: Vec<String>,
    pub cycle_count: usize,
    pub depth_limited_count: usize,
    pub max_versions: BTreeMap<String, Version>,
    pub abi_tags: Vec<AbiTagRequirement>,
    pub has_dt_relr: bool,
    pub distro_matrix: Vec<DistroCompatibility>,
}

/// Complete static ELF64 dynamic dependency tree and transitive ABI summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyTree {
    pub root_path: PathBuf,
    pub root_analysis: BinaryAnalysis,
    pub root_children: Vec<DependencyNode>,
    pub resolved_libraries: Vec<ResolvedLibrarySummary>,
    pub summary: TreeSummary,
}

/// Result of evaluating a portability and hardening `Policy` across one or more
/// root ELF64 binaries and all unique resolved transitive `DT_NEEDED` libraries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeCheckReport {
    pub entries: Vec<BatchCheckEntry>,
    pub missing_libraries: Vec<String>,
    pub cycle_count: usize,
    pub depth_limited_count: usize,
    pub fail_on_missing: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Elf64Arch {
    endianness: Endianness,
    e_machine: u16,
}

fn probe_elf64_arch(path: &Path) -> Option<Elf64Arch> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; 20];
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => return None,
            Ok(n) => read += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if buf[0..4] != ELF_MAGIC || buf[4] != ELFCLASS64 {
        return None;
    }
    let endianness = match buf[5] {
        ELFDATA2LSB => Endianness::Little,
        ELFDATA2MSB => Endianness::Big,
        _ => return None,
    };
    let e_machine = match endianness {
        Endianness::Little => u16::from_le_bytes([buf[18], buf[19]]),
        Endianness::Big => u16::from_be_bytes([buf[18], buf[19]]),
    };
    Some(Elf64Arch {
        endianness,
        e_machine,
    })
}

fn canonical_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn strip_windows_verbatim_str(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn strip_windows_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with("\\\\?\\") {
        PathBuf::from(strip_windows_verbatim_str(&raw))
    } else {
        path.to_path_buf()
    }
}

fn resolve_dot_segments<'a>(segments: impl Iterator<Item = &'a str>, is_abs: bool) -> Vec<&'a str> {
    let mut stack: Vec<&'a str> = Vec::new();
    for seg in segments {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last() {
                if last != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    stack
}

fn normalize_expanded_path_str(raw: &str) -> String {
    let stripped = strip_windows_verbatim_str(raw);
    let bytes = stripped.as_bytes();

    // Windows drive-letter path (e.g. `C:\dir\bin/../lib` or `D:/dir/bin/../lib`).
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = &stripped[..2];
        let rest = &stripped[2..];
        let is_abs = rest.starts_with('\\') || rest.starts_with('/');
        let stack = resolve_dot_segments(rest.split(['\\', '/']), is_abs);
        return if is_abs {
            format!("{drive}\\{}", stack.join("\\"))
        } else if stack.is_empty() {
            format!("{drive}.")
        } else {
            format!("{drive}{}", stack.join("\\"))
        };
    }

    // Windows UNC path (e.g. `\\server\share\bin/../lib`).
    if let Some(after_unc) = stripped.strip_prefix("\\\\") {
        let mut parts = after_unc.split(['\\', '/']).filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            let stack = resolve_dot_segments(parts, true);
            return if stack.is_empty() {
                format!("\\\\{server}\\{share}")
            } else {
                format!("\\\\{server}\\{share}\\{}", stack.join("\\"))
            };
        }
    }

    // POSIX or relative path.
    let is_abs = stripped.starts_with('/') || (cfg!(windows) && stripped.starts_with('\\'));
    let stack = if cfg!(windows) {
        resolve_dot_segments(stripped.split(['/', '\\']), is_abs)
    } else {
        resolve_dot_segments(stripped.split('/'), is_abs)
    };
    let sep = if cfg!(windows) { "\\" } else { "/" };
    if is_abs {
        format!("{sep}{}", stack.join(sep))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join(sep)
    }
}

fn normalize_expanded_path(raw: &str) -> PathBuf {
    PathBuf::from(normalize_expanded_path_str(raw))
}

fn lib_dir_token(machine: &str) -> &'static str {
    match machine {
        "x86-64" | "aarch64" | "powerpc64" | "s390x" | "riscv" | "loongarch" => "lib64",
        _ => "lib",
    }
}

fn default_system_dirs(machine: &str, sysroot: Option<&Path>) -> Vec<PathBuf> {
    let mut raw: Vec<&'static str> = Vec::with_capacity(8);
    match machine {
        "x86-64" => {
            raw.push("/lib/x86_64-linux-gnu");
            raw.push("/usr/lib/x86_64-linux-gnu");
        }
        "aarch64" => {
            raw.push("/lib/aarch64-linux-gnu");
            raw.push("/usr/lib/aarch64-linux-gnu");
        }
        "riscv" => {
            raw.push("/lib/riscv64-linux-gnu");
            raw.push("/usr/lib/riscv64-linux-gnu");
        }
        "powerpc64" => {
            raw.push("/lib/powerpc64le-linux-gnu");
            raw.push("/usr/lib/powerpc64le-linux-gnu");
            raw.push("/lib/powerpc64-linux-gnu");
            raw.push("/usr/lib/powerpc64-linux-gnu");
        }
        "s390x" => {
            raw.push("/lib/s390x-linux-gnu");
            raw.push("/usr/lib/s390x-linux-gnu");
        }
        "loongarch" => {
            raw.push("/lib/loongarch64-linux-gnu");
            raw.push("/usr/lib/loongarch64-linux-gnu");
        }
        _ => {}
    }
    raw.extend_from_slice(&[
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
        "/usr/local/lib64",
        "/usr/local/lib",
    ]);

    raw.into_iter()
        .map(|dir| match sysroot {
            Some(root) => rebase_under_sysroot(root, dir),
            None => PathBuf::from(dir),
        })
        .collect()
}

fn rebase_under_sysroot(sysroot: &Path, abs_posix_path: &str) -> PathBuf {
    let mut out = strip_windows_verbatim_path(sysroot);
    let segments = resolve_dot_segments(abs_posix_path.split('/'), true);
    for seg in segments {
        out.push(seg);
    }
    out
}

fn expand_elf_tokens(entry: &str, origin_dir: &Path, lib_token: &str) -> String {
    let origin_str = origin_dir.to_string_lossy();
    let bytes = entry.as_bytes();
    let mut out = String::with_capacity(entry.len() + origin_str.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            let rest = &entry[i + 1..];
            if let Some(after) = rest.strip_prefix("{ORIGIN}") {
                out.push_str(&origin_str);
                i = entry.len() - after.len();
                continue;
            }
            if let Some(after) = rest.strip_prefix("ORIGIN") {
                if !after
                    .as_bytes()
                    .first()
                    .map(|&b| b.is_ascii_alphanumeric() || b == b'_')
                    .unwrap_or(false)
                {
                    out.push_str(&origin_str);
                    i = entry.len() - after.len();
                    continue;
                }
            }
            if let Some(after) = rest.strip_prefix("{LIB}") {
                out.push_str(lib_token);
                i = entry.len() - after.len();
                continue;
            }
            if let Some(after) = rest.strip_prefix("LIB") {
                if !after
                    .as_bytes()
                    .first()
                    .map(|&b| b.is_ascii_alphanumeric() || b == b'_')
                    .unwrap_or(false)
                {
                    out.push_str(lib_token);
                    i = entry.len() - after.len();
                    continue;
                }
            }
        }
        let ch = entry[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expand_search_list(
    raw: &str,
    origin_dir: &Path,
    lib_token: &str,
    sysroot: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for part in raw.split(':') {
        if part.is_empty() {
            out.push(PathBuf::from("."));
            continue;
        }
        let started_with_slash = part.starts_with('/');
        let expanded = expand_elf_tokens(part, origin_dir, lib_token);
        if started_with_slash {
            if let Some(root) = sysroot {
                out.push(rebase_under_sysroot(root, &expanded));
                continue;
            }
        }
        out.push(normalize_expanded_path(&expanded));
    }
    out
}

fn load_env_library_paths() -> Vec<PathBuf> {
    match env::var_os("LD_LIBRARY_PATH") {
        Some(val) if !val.is_empty() => env::split_paths(&val)
            .map(|p| {
                if p.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    p
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone)]
struct CachedDeps {
    machine: String,
    needed: Vec<String>,
    rpath: Option<String>,
    runpath: Option<String>,
}

impl CachedDeps {
    fn from_analysis(analysis: &BinaryAnalysis) -> Self {
        Self {
            machine: analysis.machine.clone(),
            needed: analysis.needed.clone(),
            rpath: analysis.rpath.clone(),
            runpath: analysis.runpath.clone(),
        }
    }
}

/// Shared canonical-path cache for ELF64 header probes, directory existence
/// checks, path canonicalization, dependency edges, and parsed [`BinaryAnalysis`]
/// instances across dependency-tree traversals (`bincompat tree`, `check --tree`,
/// and `matrix --tree`).
#[derive(Debug, Default)]
pub struct TreeParseCache {
    analyses: HashMap<(PathBuf, bool, bool), Arc<BinaryAnalysis>>,
    deps_only: HashMap<PathBuf, Arc<CachedDeps>>,
    arch_probes: HashMap<PathBuf, Option<Elf64Arch>>,
    canonical_paths: HashMap<PathBuf, PathBuf>,
    dir_exists_cache: HashMap<PathBuf, bool>,
    hits: usize,
    misses: usize,
}

impl TreeParseCache {
    /// Creates an empty parse cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of ELF64 analysis or dependency-graph lookups served from the cache.
    pub fn cache_hits(&self) -> usize {
        self.hits
    }

    /// Number of ELF64 parses read from disk.
    pub fn cache_misses(&self) -> usize {
        self.misses
    }

    /// Number of distinct canonical paths with cached full analyses or dependency edges.
    pub fn cached_analyses(&self) -> usize {
        self.analyses.len().max(self.deps_only.len())
    }

    /// Clears all cached entries and resets hit/miss counters.
    pub fn clear(&mut self) {
        self.analyses.clear();
        self.deps_only.clear();
        self.arch_probes.clear();
        self.canonical_paths.clear();
        self.dir_exists_cache.clear();
        self.hits = 0;
        self.misses = 0;
    }

    fn canonical_key(&mut self, path: &Path) -> PathBuf {
        if let Some(cached) = self.canonical_paths.get(path) {
            return cached.clone();
        }
        let resolved = canonical_key(path);
        self.canonical_paths
            .insert(path.to_path_buf(), resolved.clone());
        resolved
    }

    fn origin_dir_for(&mut self, path: &Path) -> PathBuf {
        let canonical = strip_windows_verbatim_path(&self.canonical_key(path));
        match canonical.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }

    fn dir_exists(&mut self, dir: &Path) -> bool {
        if let Some(&exists) = self.dir_exists_cache.get(dir) {
            return exists;
        }
        let exists = fs::metadata(dir).map(|m| m.is_dir()).unwrap_or(false);
        self.dir_exists_cache.insert(dir.to_path_buf(), exists);
        exists
    }

    fn probe_elf64_arch(&mut self, path: &Path) -> Option<Elf64Arch> {
        if let Some(&cached) = self.arch_probes.get(path) {
            return cached;
        }
        let probed = probe_elf64_arch(path);
        self.arch_probes.insert(path.to_path_buf(), probed);
        probed
    }

    fn analyze_shared(
        &mut self,
        path: &Path,
        key: &Path,
        include_attributed_symbols: bool,
        include_exports: bool,
    ) -> Result<Arc<BinaryAnalysis>> {
        let cache_key = (
            key.to_path_buf(),
            include_attributed_symbols,
            include_exports,
        );
        if let Some(existing) = self.analyses.get(&cache_key) {
            self.hits += 1;
            return Ok(Arc::clone(existing));
        }
        self.misses += 1;
        let analysis = Arc::new(analyze_file_with_options(
            path,
            AnalyzeOptions {
                include_attributed_symbols,
                include_exports,
            },
        )?);
        self.deps_only
            .entry(key.to_path_buf())
            .or_insert_with(|| Arc::new(CachedDeps::from_analysis(&analysis)));
        self.analyses.insert(cache_key, Arc::clone(&analysis));
        Ok(analysis)
    }

    fn lookup_deps_only(&mut self, key: &Path) -> Option<Arc<CachedDeps>> {
        if let Some(existing) = self.deps_only.get(key) {
            self.hits += 1;
            return Some(Arc::clone(existing));
        }
        None
    }

    fn analyze_owned_and_record_deps(
        &mut self,
        path: &Path,
        key: &Path,
        include_attributed_symbols: bool,
        include_exports: bool,
    ) -> Result<(BinaryAnalysis, Arc<CachedDeps>)> {
        let cache_key = (
            key.to_path_buf(),
            include_attributed_symbols,
            include_exports,
        );
        if let Some(existing) = self.analyses.get(&cache_key) {
            self.hits += 1;
            let deps = self
                .deps_only
                .entry(key.to_path_buf())
                .or_insert_with(|| Arc::new(CachedDeps::from_analysis(existing)))
                .clone();
            return Ok(((**existing).clone(), deps));
        }
        self.misses += 1;
        let analysis = analyze_file_with_options(
            path,
            AnalyzeOptions {
                include_attributed_symbols,
                include_exports,
            },
        )?;
        let deps = Arc::new(CachedDeps::from_analysis(&analysis));
        self.deps_only.insert(key.to_path_buf(), Arc::clone(&deps));
        Ok((analysis, deps))
    }
}

struct CachedLibrary {
    path: PathBuf,
    source: ResolutionSource,
    analysis: Arc<BinaryAnalysis>,
}

struct ResolverState<'a, 'c> {
    options: &'a TreeOptions,
    parse_cache: &'c mut TreeParseCache,
    include_attributed_symbols: bool,
    include_exports: bool,
    root_arch: Elf64Arch,
    lib_token: &'static str,
    env_paths: &'a [PathBuf],
    default_paths: Vec<PathBuf>,
    active_stack: Vec<PathBuf>,
    inherited_rpaths: Vec<Vec<PathBuf>>,
    cache: BTreeMap<PathBuf, CachedLibrary>,
    resolved_order: Vec<PathBuf>,
    expanded: BTreeSet<PathBuf>,
    missing_libraries: BTreeSet<String>,
    cycle_count: usize,
    depth_limited_count: usize,
}

#[allow(clippy::too_many_arguments)]
fn try_search_dirs<'d>(
    dirs: &'d [PathBuf],
    source: ResolutionSource,
    needed: &str,
    root_arch: Elf64Arch,
    build_searched: bool,
    parse_cache: &mut TreeParseCache,
    candidate_buf: &mut PathBuf,
    seen_dirs: &mut Vec<&'d Path>,
    searched: &mut Vec<PathBuf>,
) -> Option<(PathBuf, ResolutionSource)> {
    for dir in dirs {
        let dir_path = dir.as_path();
        if seen_dirs.contains(&dir_path) {
            continue;
        }
        if parse_cache.dir_exists(dir_path) {
            candidate_buf.clear();
            candidate_buf.push(dir_path);
            candidate_buf.push(needed);
            if parse_cache.probe_elf64_arch(candidate_buf) == Some(root_arch) {
                return Some((candidate_buf.clone(), source));
            }
        }
        seen_dirs.push(dir_path);
        if build_searched {
            searched.push(dir.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn find_candidate_shared<'d>(
    options: &'d TreeOptions,
    parse_cache: &mut TreeParseCache,
    root_arch: Elf64Arch,
    lib_token: &'static str,
    env_paths: &'d [PathBuf],
    default_paths: &'d [PathBuf],
    inherited_rpaths: &'d [Vec<PathBuf>],
    build_searched: bool,
    needed: &str,
    origin_dir: &Path,
    parent_has_runpath: bool,
    own_rpath: Option<&'d [PathBuf]>,
    own_runpath: &'d [PathBuf],
) -> (Option<(PathBuf, ResolutionSource)>, Vec<PathBuf>) {
    // Direct path in DT_NEEDED (contains '/') bypasses search directories per ld.so(8).
    if needed.contains('/') {
        let started_with_slash = needed.starts_with('/');
        let expanded = expand_elf_tokens(needed, origin_dir, lib_token);
        let candidate = if started_with_slash {
            match options.sysroot.as_deref() {
                Some(root) => rebase_under_sysroot(root, &expanded),
                None => normalize_expanded_path(&expanded),
            }
        } else {
            normalize_expanded_path(&expanded)
        };
        if parse_cache.probe_elf64_arch(&candidate) == Some(root_arch) {
            return (Some((candidate, ResolutionSource::DirectPath)), Vec::new());
        }
        let searched = if build_searched {
            vec![candidate]
        } else {
            Vec::new()
        };
        return (None, searched);
    }

    let mut seen_dirs: Vec<&'d Path> = Vec::with_capacity(12);
    let mut searched: Vec<PathBuf> = Vec::new();
    let mut candidate_buf = PathBuf::with_capacity(64);

    // 1. DT_RPATH (own + inherited ancestors) when referencing object has no DT_RUNPATH.
    if !parent_has_runpath {
        if let Some(rpath_dirs) = own_rpath {
            if let Some(hit) = try_search_dirs(
                rpath_dirs,
                ResolutionSource::Rpath,
                needed,
                root_arch,
                build_searched,
                parse_cache,
                &mut candidate_buf,
                &mut seen_dirs,
                &mut searched,
            ) {
                return (Some(hit), Vec::new());
            }
        }
        for ancestor_rpath in inherited_rpaths.iter().rev() {
            if let Some(hit) = try_search_dirs(
                ancestor_rpath,
                ResolutionSource::Rpath,
                needed,
                root_arch,
                build_searched,
                parse_cache,
                &mut candidate_buf,
                &mut seen_dirs,
                &mut searched,
            ) {
                return (Some(hit), Vec::new());
            }
        }
    }

    // 2. Explicit CLI --search-path directories.
    if let Some(hit) = try_search_dirs(
        &options.search_paths,
        ResolutionSource::SearchPath,
        needed,
        root_arch,
        build_searched,
        parse_cache,
        &mut candidate_buf,
        &mut seen_dirs,
        &mut searched,
    ) {
        return (Some(hit), Vec::new());
    }

    // 3. LD_LIBRARY_PATH (only when --use-env is explicitly enabled).
    if options.use_env {
        if let Some(hit) = try_search_dirs(
            env_paths,
            ResolutionSource::LdLibraryPath,
            needed,
            root_arch,
            build_searched,
            parse_cache,
            &mut candidate_buf,
            &mut seen_dirs,
            &mut searched,
        ) {
            return (Some(hit), Vec::new());
        }
    }

    // 4. Referencing object's own DT_RUNPATH (never inherited).
    if let Some(hit) = try_search_dirs(
        own_runpath,
        ResolutionSource::Runpath,
        needed,
        root_arch,
        build_searched,
        parse_cache,
        &mut candidate_buf,
        &mut seen_dirs,
        &mut searched,
    ) {
        return (Some(hit), Vec::new());
    }

    // 5. Standard system library directories (prefixed by --sysroot if set; skipped by --no-default-paths).
    if !options.no_default_paths {
        if let Some(hit) = try_search_dirs(
            default_paths,
            ResolutionSource::DefaultPath,
            needed,
            root_arch,
            build_searched,
            parse_cache,
            &mut candidate_buf,
            &mut seen_dirs,
            &mut searched,
        ) {
            return (Some(hit), Vec::new());
        }
    }

    (None, searched)
}

impl<'a, 'c> ResolverState<'a, 'c> {
    fn resolve_children(
        &mut self,
        parent_path: &Path,
        parent_analysis: &BinaryAnalysis,
        depth: usize,
    ) -> Result<Vec<DependencyNode>> {
        if parent_analysis.needed.is_empty() {
            return Ok(Vec::new());
        }

        let origin_dir = self.parse_cache.origin_dir_for(parent_path);
        let parent_has_runpath = parent_analysis.runpath.is_some();

        let own_rpath = if !parent_has_runpath {
            parent_analysis.rpath.as_deref().map(|raw| {
                expand_search_list(
                    raw,
                    &origin_dir,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                )
            })
        } else {
            None
        };
        let own_runpath = parent_analysis
            .runpath
            .as_deref()
            .map(|raw| {
                expand_search_list(
                    raw,
                    &origin_dir,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                )
            })
            .unwrap_or_default();

        let mut nodes = Vec::with_capacity(parent_analysis.needed.len());
        for needed in &parent_analysis.needed {
            let node = self.resolve_one(
                needed,
                &origin_dir,
                parent_has_runpath,
                own_rpath.as_deref(),
                &own_runpath,
                depth,
            )?;
            nodes.push(node);
        }
        Ok(nodes)
    }

    fn resolve_one(
        &mut self,
        needed: &str,
        origin_dir: &Path,
        parent_has_runpath: bool,
        own_rpath: Option<&[PathBuf]>,
        own_runpath: &[PathBuf],
        depth: usize,
    ) -> Result<DependencyNode> {
        let (found, searched_paths) = find_candidate_shared(
            self.options,
            self.parse_cache,
            self.root_arch,
            self.lib_token,
            self.env_paths,
            &self.default_paths,
            &self.inherited_rpaths,
            true,
            needed,
            origin_dir,
            parent_has_runpath,
            own_rpath,
            own_runpath,
        );

        let Some((resolved_path, source)) = found else {
            self.missing_libraries.insert(needed.to_string());
            return Ok(DependencyNode {
                needed: needed.to_string(),
                status: DependencyStatus::Missing,
                resolved_path: None,
                source: None,
                searched_paths,
                soname: None,
                max_versions: BTreeMap::new(),
                rpath: None,
                runpath: None,
                children: Vec::new(),
            });
        };

        let key = self.parse_cache.canonical_key(&resolved_path);

        let analysis = if let Some(cached) = self.cache.get(&key) {
            Arc::clone(&cached.analysis)
        } else {
            let analysis = self.parse_cache.analyze_shared(
                &resolved_path,
                &key,
                self.include_attributed_symbols,
                self.include_exports,
            )?;
            if self.active_stack.first() != Some(&key) {
                self.resolved_order.push(key.clone());
                self.cache.insert(
                    key.clone(),
                    CachedLibrary {
                        path: resolved_path.clone(),
                        source,
                        analysis: Arc::clone(&analysis),
                    },
                );
            }
            analysis
        };

        if self.active_stack.contains(&key) {
            self.cycle_count += 1;
            return Ok(DependencyNode {
                needed: needed.to_string(),
                status: DependencyStatus::Cycle,
                resolved_path: Some(resolved_path),
                source: Some(source),
                searched_paths: Vec::new(),
                soname: analysis.soname.clone(),
                max_versions: analysis.max_versions.clone(),
                rpath: analysis.rpath.clone(),
                runpath: analysis.runpath.clone(),
                children: Vec::new(),
            });
        }

        if self.expanded.contains(&key) {
            return Ok(DependencyNode {
                needed: needed.to_string(),
                status: DependencyStatus::Seen,
                resolved_path: Some(resolved_path),
                source: Some(source),
                searched_paths: Vec::new(),
                soname: analysis.soname.clone(),
                max_versions: analysis.max_versions.clone(),
                rpath: analysis.rpath.clone(),
                runpath: analysis.runpath.clone(),
                children: Vec::new(),
            });
        }

        if depth >= self.options.max_depth && !analysis.needed.is_empty() {
            self.depth_limited_count += 1;
            return Ok(DependencyNode {
                needed: needed.to_string(),
                status: DependencyStatus::DepthLimit,
                resolved_path: Some(resolved_path),
                source: Some(source),
                searched_paths: Vec::new(),
                soname: analysis.soname.clone(),
                max_versions: analysis.max_versions.clone(),
                rpath: analysis.rpath.clone(),
                runpath: analysis.runpath.clone(),
                children: Vec::new(),
            });
        }

        self.expanded.insert(key.clone());

        let pushed_rpath = if analysis.runpath.is_none() {
            if let Some(raw_rpath) = analysis.rpath.as_deref() {
                let child_origin = self.parse_cache.origin_dir_for(&resolved_path);
                let expanded_rpath = expand_search_list(
                    raw_rpath,
                    &child_origin,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                );
                self.inherited_rpaths.push(expanded_rpath);
                true
            } else {
                false
            }
        } else {
            false
        };

        self.active_stack.push(key);
        let children = self.resolve_children(&resolved_path, &analysis, depth + 1)?;
        self.active_stack.pop();
        if pushed_rpath {
            self.inherited_rpaths.pop();
        }

        Ok(DependencyNode {
            needed: needed.to_string(),
            status: DependencyStatus::Resolved,
            resolved_path: Some(resolved_path),
            source: Some(source),
            searched_paths: Vec::new(),
            soname: analysis.soname.clone(),
            max_versions: analysis.max_versions.clone(),
            rpath: analysis.rpath.clone(),
            runpath: analysis.runpath.clone(),
            children,
        })
    }
}

/// Lean closure walker used by `check_dependency_trees` and `collect_dependency_tree_analyses`:
/// never retains duplicate `BinaryAnalysis` copies in `TreeParseCache` for already-emitted
/// libraries, keeping only lightweight `CachedDeps` edge lists in memory.
struct ClosureWalker<'a, 'c, 's> {
    options: &'a TreeOptions,
    parse_cache: &'c mut TreeParseCache,
    emitted_keys: &'s mut BTreeSet<PathBuf>,
    include_attributed_symbols: bool,
    include_exports: bool,
    root_arch: Elf64Arch,
    lib_token: &'static str,
    env_paths: &'a [PathBuf],
    default_paths: Vec<PathBuf>,
    active_stack: Vec<PathBuf>,
    inherited_rpaths: Vec<Vec<PathBuf>>,
    expanded: BTreeSet<PathBuf>,
    newly_resolved: Vec<(PathBuf, BinaryAnalysis)>,
    resolved_any: bool,
    missing_libraries: BTreeSet<String>,
    cycle_count: usize,
    depth_limited_count: usize,
}

impl<'a, 'c, 's> ClosureWalker<'a, 'c, 's> {
    fn walk_children(&mut self, parent_path: &Path, deps: &CachedDeps, depth: usize) -> Result<()> {
        if deps.needed.is_empty() {
            return Ok(());
        }

        let origin_dir = self.parse_cache.origin_dir_for(parent_path);
        let parent_has_runpath = deps.runpath.is_some();

        let own_rpath = if !parent_has_runpath {
            deps.rpath.as_deref().map(|raw| {
                expand_search_list(
                    raw,
                    &origin_dir,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                )
            })
        } else {
            None
        };
        let own_runpath = deps
            .runpath
            .as_deref()
            .map(|raw| {
                expand_search_list(
                    raw,
                    &origin_dir,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                )
            })
            .unwrap_or_default();

        for needed in &deps.needed {
            self.walk_one(
                needed,
                &origin_dir,
                parent_has_runpath,
                own_rpath.as_deref(),
                &own_runpath,
                depth,
            )?;
        }
        Ok(())
    }

    fn walk_one(
        &mut self,
        needed: &str,
        origin_dir: &Path,
        parent_has_runpath: bool,
        own_rpath: Option<&[PathBuf]>,
        own_runpath: &[PathBuf],
        depth: usize,
    ) -> Result<()> {
        let (found, _) = find_candidate_shared(
            self.options,
            self.parse_cache,
            self.root_arch,
            self.lib_token,
            self.env_paths,
            &self.default_paths,
            &self.inherited_rpaths,
            false,
            needed,
            origin_dir,
            parent_has_runpath,
            own_rpath,
            own_runpath,
        );

        let Some((resolved_path, _source)) = found else {
            self.missing_libraries.insert(needed.to_string());
            return Ok(());
        };

        let key = self.parse_cache.canonical_key(&resolved_path);
        let is_root = self.active_stack.first() == Some(&key);
        if !is_root {
            self.resolved_any = true;
        }

        if self.active_stack.contains(&key) {
            self.cycle_count += 1;
            return Ok(());
        }

        if self.expanded.contains(&key) {
            return Ok(());
        }

        let deps = if self.emitted_keys.contains(&key) {
            if let Some(d) = self.parse_cache.lookup_deps_only(&key) {
                d
            } else {
                let (_analysis, d) = self.parse_cache.analyze_owned_and_record_deps(
                    &resolved_path,
                    &key,
                    self.include_attributed_symbols,
                    self.include_exports,
                )?;
                d
            }
        } else {
            let (analysis, d) = self.parse_cache.analyze_owned_and_record_deps(
                &resolved_path,
                &key,
                self.include_attributed_symbols,
                self.include_exports,
            )?;
            if !is_root && self.emitted_keys.insert(key.clone()) {
                self.newly_resolved.push((resolved_path.clone(), analysis));
            }
            d
        };

        if depth >= self.options.max_depth && !deps.needed.is_empty() {
            self.depth_limited_count += 1;
            return Ok(());
        }

        self.expanded.insert(key.clone());

        let pushed_rpath = if deps.runpath.is_none() {
            if let Some(raw_rpath) = deps.rpath.as_deref() {
                let child_origin = self.parse_cache.origin_dir_for(&resolved_path);
                let expanded_rpath = expand_search_list(
                    raw_rpath,
                    &child_origin,
                    self.lib_token,
                    self.options.sysroot.as_deref(),
                );
                self.inherited_rpaths.push(expanded_rpath);
                true
            } else {
                false
            }
        } else {
            false
        };

        self.active_stack.push(key);
        self.walk_children(&resolved_path, &deps, depth + 1)?;
        self.active_stack.pop();
        if pushed_rpath {
            self.inherited_rpaths.pop();
        }
        Ok(())
    }
}

/// Statically resolves the ELF64 `DT_NEEDED` dependency tree for `root_path` without
/// executing the binary or invoking any dynamic linker.
pub fn resolve_dependency_tree(root_path: &Path, options: &TreeOptions) -> Result<DependencyTree> {
    let mut cache = TreeParseCache::new();
    resolve_dependency_tree_with_cache(root_path, options, &mut cache)
}

/// Statically resolves the ELF64 `DT_NEEDED` dependency tree for `root_path`,
/// reusing `cache` to avoid re-probing or re-parsing shared libraries across calls.
pub fn resolve_dependency_tree_with_cache(
    root_path: &Path,
    options: &TreeOptions,
    cache: &mut TreeParseCache,
) -> Result<DependencyTree> {
    let env_paths = if options.use_env {
        load_env_library_paths()
    } else {
        Vec::new()
    };
    resolve_dependency_tree_inner(root_path, options, &env_paths, cache, false, false)
}

/// Resolves `root_path` and every unique transitive `DT_NEEDED` shared library, then
/// evaluates `policy` against the root binary and every resolved library in the closure.
pub fn check_dependency_tree(
    root_path: &Path,
    policy: &Policy,
    options: &TreeOptions,
    fail_on_missing: bool,
) -> Result<TreeCheckReport> {
    check_dependency_trees(
        &[root_path.to_path_buf()],
        policy,
        options,
        fail_on_missing,
        false,
    )
}

/// Resolves one or more root ELF64 binaries and all unique transitive `DT_NEEDED` shared
/// libraries, evaluating `policy` once per unique binary across the combined closure.
pub fn check_dependency_trees(
    roots: &[PathBuf],
    policy: &Policy,
    options: &TreeOptions,
    fail_on_missing: bool,
    fail_fast: bool,
) -> Result<TreeCheckReport> {
    let mut cache = TreeParseCache::new();
    check_dependency_trees_with_cache(
        roots,
        policy,
        options,
        fail_on_missing,
        fail_fast,
        &mut cache,
    )
}

/// Resolves one or more root ELF64 binaries and all unique transitive `DT_NEEDED` shared
/// libraries using a caller-supplied [`TreeParseCache`], parsing each canonical shared
/// library at most once across the entire multi-binary sweep.
pub fn check_dependency_trees_with_cache(
    roots: &[PathBuf],
    policy: &Policy,
    options: &TreeOptions,
    fail_on_missing: bool,
    fail_fast: bool,
    cache: &mut TreeParseCache,
) -> Result<TreeCheckReport> {
    let include_exports = policy.exports_baseline.is_some();
    let env_paths = if options.use_env {
        load_env_library_paths()
    } else {
        Vec::new()
    };
    let mut seen_keys: BTreeSet<PathBuf> = BTreeSet::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut entries: Vec<BatchCheckEntry> = Vec::with_capacity(roots.len());
    let mut cycle_count = 0usize;
    let mut depth_limited_count = 0usize;
    let mut any_failed = false;
    let mut matched_baseline_any = false;
    let mut stopped_early = false;

    'outer: for root in roots {
        let closure = resolve_closure_with_cache(
            root,
            options,
            &env_paths,
            cache,
            &mut seen_keys,
            true,
            include_exports,
        )?;
        cycle_count += closure.cycle_count;
        depth_limited_count += closure.depth_limited_count;
        missing_set.extend(closure.missing_libraries);

        if let Some(root_analysis) = closure.root_analysis {
            let path_label = root.display().to_string();
            let (evaluation, matched) = policy.evaluate_with_path(
                Some(&path_label),
                &root_analysis,
                roots.len() == 1 && !closure.resolved_any,
            );
            if matched {
                matched_baseline_any = true;
            }
            if !evaluation.passed {
                any_failed = true;
            }
            entries.push(BatchCheckEntry {
                path: path_label,
                analysis: root_analysis,
                evaluation,
            });
            if fail_fast && any_failed {
                stopped_early = true;
                break 'outer;
            }
        }

        for (path, analysis) in closure.newly_resolved {
            let path_label = strip_windows_verbatim_path(&path).display().to_string();
            let (evaluation, matched) =
                policy.evaluate_with_path(Some(&path_label), &analysis, false);
            if matched {
                matched_baseline_any = true;
            }
            if !evaluation.passed {
                any_failed = true;
            }
            entries.push(BatchCheckEntry {
                path: path_label,
                analysis,
                evaluation,
            });
            if fail_fast && any_failed {
                stopped_early = true;
                break 'outer;
            }
        }

        if fail_fast && fail_on_missing && !missing_set.is_empty() {
            stopped_early = true;
            break 'outer;
        }
    }

    if let Some(baseline) = &policy.exports_baseline {
        if !matched_baseline_any && !stopped_early {
            return Err(BincompatError::InvalidArgument(format!(
                "no binary in the checked dependency tree matched any entry in exports baseline '{}' (expected SONAME or filename match; baseline contains: {})",
                baseline.source,
                baseline.describe_entries()
            )));
        }
    }

    let missing_libraries: Vec<String> = missing_set.into_iter().collect();
    let passed = !any_failed && !(fail_on_missing && !missing_libraries.is_empty());
    Ok(TreeCheckReport {
        entries,
        missing_libraries,
        cycle_count,
        depth_limited_count,
        fail_on_missing,
        passed,
    })
}

/// Collected unique ELF64 analyses across one or more root binaries and their
/// resolved transitive `DT_NEEDED` shared-library closures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeCollectedAnalyses {
    pub entries: Vec<(String, BinaryAnalysis)>,
    pub missing_libraries: Vec<String>,
    pub cycle_count: usize,
    pub depth_limited_count: usize,
}

/// Resolves one or more root ELF64 binaries and every unique transitive `DT_NEEDED`
/// shared library once, returning deduplicated `(path_label, BinaryAnalysis)` entries
/// for single-pass multi-distro evaluation (`bincompat matrix --tree`).
pub fn collect_dependency_tree_analyses(
    roots: &[PathBuf],
    options: &TreeOptions,
) -> Result<TreeCollectedAnalyses> {
    let mut cache = TreeParseCache::new();
    collect_dependency_tree_analyses_with_cache(roots, options, &mut cache)
}

/// Resolves one or more root ELF64 binaries and every unique transitive `DT_NEEDED`
/// shared library using a caller-supplied [`TreeParseCache`], parsing each canonical
/// binary at most once across the entire multi-binary closure.
pub fn collect_dependency_tree_analyses_with_cache(
    roots: &[PathBuf],
    options: &TreeOptions,
    cache: &mut TreeParseCache,
) -> Result<TreeCollectedAnalyses> {
    let env_paths = if options.use_env {
        load_env_library_paths()
    } else {
        Vec::new()
    };
    let mut seen_keys: BTreeSet<PathBuf> = BTreeSet::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut entries: Vec<(String, BinaryAnalysis)> = Vec::with_capacity(roots.len());
    let mut cycle_count = 0usize;
    let mut depth_limited_count = 0usize;

    for root in roots {
        let closure = resolve_closure_with_cache(
            root,
            options,
            &env_paths,
            cache,
            &mut seen_keys,
            true,
            false,
        )?;
        cycle_count += closure.cycle_count;
        depth_limited_count += closure.depth_limited_count;
        missing_set.extend(closure.missing_libraries);

        if let Some(root_analysis) = closure.root_analysis {
            entries.push((root.display().to_string(), root_analysis));
        }

        for (path, analysis) in closure.newly_resolved {
            let path_label = strip_windows_verbatim_path(&path).display().to_string();
            entries.push((path_label, analysis));
        }
    }

    Ok(TreeCollectedAnalyses {
        entries,
        missing_libraries: missing_set.into_iter().collect(),
        cycle_count,
        depth_limited_count,
    })
}

struct ResolvedClosure {
    root_analysis: Option<BinaryAnalysis>,
    newly_resolved: Vec<(PathBuf, BinaryAnalysis)>,
    resolved_any: bool,
    missing_libraries: BTreeSet<String>,
    cycle_count: usize,
    depth_limited_count: usize,
}

fn resolve_closure_with_cache(
    root_path: &Path,
    options: &TreeOptions,
    env_paths: &[PathBuf],
    parse_cache: &mut TreeParseCache,
    emitted_keys: &mut BTreeSet<PathBuf>,
    include_attributed_symbols: bool,
    include_exports: bool,
) -> Result<ResolvedClosure> {
    let root_key = parse_cache.canonical_key(root_path);
    let (root_analysis, root_deps) = if emitted_keys.contains(&root_key) {
        if let Some(d) = parse_cache.lookup_deps_only(&root_key) {
            (None, d)
        } else {
            let (_analysis, d) = parse_cache.analyze_owned_and_record_deps(
                root_path,
                &root_key,
                include_attributed_symbols,
                include_exports,
            )?;
            (None, d)
        }
    } else {
        let (analysis, d) = parse_cache.analyze_owned_and_record_deps(
            root_path,
            &root_key,
            include_attributed_symbols,
            include_exports,
        )?;
        emitted_keys.insert(root_key.clone());
        (Some(analysis), d)
    };
    let root_arch = parse_cache.probe_elf64_arch(root_path).ok_or_else(|| {
        BincompatError::InvalidElf("unable to read ELF64 architecture header".to_string())
    })?;

    let lib_token = lib_dir_token(&root_deps.machine);
    let root_origin = parse_cache.origin_dir_for(root_path);

    let mut inherited_rpaths = Vec::new();
    if root_deps.runpath.is_none() {
        if let Some(raw_rpath) = root_deps.rpath.as_deref() {
            inherited_rpaths.push(expand_search_list(
                raw_rpath,
                &root_origin,
                lib_token,
                options.sysroot.as_deref(),
            ));
        }
    }

    let default_paths = if options.no_default_paths {
        Vec::new()
    } else {
        default_system_dirs(&root_deps.machine, options.sysroot.as_deref())
    };

    let mut walker = ClosureWalker {
        options,
        parse_cache,
        emitted_keys,
        include_attributed_symbols,
        include_exports,
        root_arch,
        lib_token,
        env_paths,
        default_paths,
        active_stack: vec![root_key],
        inherited_rpaths,
        expanded: BTreeSet::new(),
        newly_resolved: Vec::new(),
        resolved_any: false,
        missing_libraries: BTreeSet::new(),
        cycle_count: 0,
        depth_limited_count: 0,
    };

    if options.max_depth == 0 {
        if !root_deps.needed.is_empty() {
            walker.depth_limited_count += 1;
        }
    } else {
        walker.walk_children(root_path, &root_deps, 1)?;
    }

    Ok(ResolvedClosure {
        root_analysis,
        newly_resolved: walker.newly_resolved,
        resolved_any: walker.resolved_any,
        missing_libraries: walker.missing_libraries,
        cycle_count: walker.cycle_count,
        depth_limited_count: walker.depth_limited_count,
    })
}

fn resolve_dependency_tree_inner(
    root_path: &Path,
    options: &TreeOptions,
    env_paths: &[PathBuf],
    parse_cache: &mut TreeParseCache,
    include_attributed_symbols: bool,
    include_exports: bool,
) -> Result<DependencyTree> {
    let root_key = parse_cache.canonical_key(root_path);
    let root_analysis = parse_cache.analyze_shared(
        root_path,
        &root_key,
        include_attributed_symbols,
        include_exports,
    )?;
    let root_arch = parse_cache.probe_elf64_arch(root_path).ok_or_else(|| {
        BincompatError::InvalidElf("unable to read ELF64 architecture header".to_string())
    })?;

    let lib_token = lib_dir_token(&root_analysis.machine);
    let root_origin = parse_cache.origin_dir_for(root_path);

    let mut inherited_rpaths = Vec::new();
    if root_analysis.runpath.is_none() {
        if let Some(raw_rpath) = root_analysis.rpath.as_deref() {
            inherited_rpaths.push(expand_search_list(
                raw_rpath,
                &root_origin,
                lib_token,
                options.sysroot.as_deref(),
            ));
        }
    }

    let default_paths = if options.no_default_paths {
        Vec::new()
    } else {
        default_system_dirs(&root_analysis.machine, options.sysroot.as_deref())
    };

    let mut state = ResolverState {
        options,
        parse_cache,
        include_attributed_symbols,
        include_exports,
        root_arch,
        lib_token,
        env_paths,
        default_paths,
        active_stack: vec![root_key],
        inherited_rpaths,
        cache: BTreeMap::new(),
        resolved_order: Vec::new(),
        expanded: BTreeSet::new(),
        missing_libraries: BTreeSet::new(),
        cycle_count: 0,
        depth_limited_count: 0,
    };

    let root_children = if options.max_depth == 0 {
        if !root_analysis.needed.is_empty() {
            state.depth_limited_count += 1;
        }
        Vec::new()
    } else {
        state.resolve_children(root_path, &root_analysis, 1)?
    };

    // Aggregate transitive ABI posture across root + all unique resolved libraries.
    let mut merged_max_versions = root_analysis.max_versions.clone();
    let mut merged_abi_tags: BTreeSet<(String, String)> = root_analysis
        .abi_tags
        .iter()
        .map(|t| (t.library.clone(), t.tag.clone()))
        .collect();
    let mut merged_has_dt_relr = root_analysis.has_dt_relr;
    let mut merged_needed: BTreeSet<String> = root_analysis.needed.iter().cloned().collect();

    let mut resolved_libraries = Vec::with_capacity(state.cache.len());
    for entry in state.cache.values() {
        for (family, ver) in &entry.analysis.max_versions {
            match merged_max_versions.get_mut(family.as_str()) {
                Some(cur) if ver > cur => *cur = ver.clone(),
                Some(_) => {}
                None => {
                    merged_max_versions.insert(family.clone(), ver.clone());
                }
            }
        }
        for tag in &entry.analysis.abi_tags {
            merged_abi_tags.insert((tag.library.clone(), tag.tag.clone()));
        }
        if entry.analysis.has_dt_relr {
            merged_has_dt_relr = true;
        }
        for lib in &entry.analysis.needed {
            merged_needed.insert(lib.clone());
        }
        resolved_libraries.push(ResolvedLibrarySummary {
            path: entry.path.clone(),
            soname: entry.analysis.soname.clone(),
            source: entry.source,
            max_versions: entry.analysis.max_versions.clone(),
            has_dt_relr: entry.analysis.has_dt_relr,
            abi_tags: entry.analysis.abi_tags.clone(),
        });
    }
    resolved_libraries.sort_by(|a, b| a.path.cmp(&b.path));

    let abi_tags: Vec<AbiTagRequirement> = merged_abi_tags
        .into_iter()
        .map(|(library, tag)| AbiTagRequirement {
            library,
            tag,
            symbol_count: 0,
        })
        .collect();

    let mut merged_analysis = (*root_analysis).clone();
    merged_analysis.max_versions = merged_max_versions.clone();
    merged_analysis.abi_tags = abi_tags.clone();
    merged_analysis.has_dt_relr = merged_has_dt_relr;
    merged_analysis.needed = merged_needed.into_iter().collect();
    let distro_matrix = evaluate_distro_matrix(&merged_analysis);

    let missing_libraries: Vec<String> = state.missing_libraries.into_iter().collect();
    let summary = TreeSummary {
        unique_resolved: resolved_libraries.len(),
        missing_count: missing_libraries.len(),
        missing_libraries,
        cycle_count: state.cycle_count,
        depth_limited_count: state.depth_limited_count,
        max_versions: merged_max_versions,
        abi_tags,
        has_dt_relr: merged_has_dt_relr,
        distro_matrix,
    };

    Ok(DependencyTree {
        root_path: root_path.to_path_buf(),
        root_analysis: (*root_analysis).clone(),
        root_children,
        resolved_libraries,
        summary,
    })
}

/// Renders a resolved ELF64 dependency tree in `text`, `json`, `markdown`, `html`, Graphviz `dot`, strict RFC 4180 `csv`, or CycloneDX 1.5 `cyclonedx` format.
pub fn render_tree(format: OutputFormat, tree: &DependencyTree) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_tree_text(tree)),
        OutputFormat::Json => Ok(render_tree_json(tree)),
        OutputFormat::Markdown => Ok(render_tree_markdown(tree)),
        OutputFormat::Html => Ok(render_tree_html(tree)),
        OutputFormat::Dot => Ok(render_tree_dot(tree)),
        OutputFormat::Csv => Ok(render_tree_csv(tree)),
        OutputFormat::CycloneDx => Ok(crate::sbom::render_tree_cyclonedx(tree)),
        OutputFormat::Sarif => Err(BincompatError::InvalidArgument(
            "tree does not support --format sarif (expected text, json, markdown, html, dot, csv, or cyclonedx)"
                .to_string(),
        )),
        OutputFormat::Github => Err(BincompatError::InvalidArgument(
            "tree does not support --format github (expected text, json, markdown, html, dot, csv, or cyclonedx)"
                .to_string(),
        )),
        OutputFormat::Junit => Err(BincompatError::InvalidArgument(
            "tree does not support --format junit (expected text, json, markdown, html, dot, csv, or cyclonedx)"
                .to_string(),
        )),
        OutputFormat::Toml => Err(BincompatError::InvalidArgument(
            "tree does not support --format toml (expected text, json, markdown, html, dot, csv, or cyclonedx)"
                .to_string(),
        )),
    }
}

pub(crate) fn format_versions_inline(versions: &BTreeMap<String, Version>) -> String {
    if versions.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for (i, (family, ver)) in versions.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{family}_{ver}");
    }
    out
}

fn format_node_line(node: &DependencyNode) -> String {
    match node.status {
        DependencyStatus::Resolved => {
            let path = node
                .resolved_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let src = node.source.map(ResolutionSource::as_str).unwrap_or("?");
            let vers = format_versions_inline(&node.max_versions);
            if vers.is_empty() {
                format!("{} => {path} [{src}]", node.needed)
            } else {
                format!("{} => {path} [{src}] ({vers})", node.needed)
            }
        }
        DependencyStatus::Seen => {
            let path = node
                .resolved_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!("{} => {path} [seen]", node.needed)
        }
        DependencyStatus::Cycle => {
            let path = node
                .resolved_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!("{} => {path} [cycle]", node.needed)
        }
        DependencyStatus::DepthLimit => {
            let path = node
                .resolved_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let src = node.source.map(ResolutionSource::as_str).unwrap_or("?");
            format!("{} => {path} [{src}, depth-limit]", node.needed)
        }
        DependencyStatus::Missing => format!("{} => [MISSING]", node.needed),
    }
}

fn write_ascii_tree_nodes(out: &mut String, nodes: &[DependencyNode], prefix: &str) {
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx + 1 == nodes.len();
        let branch = if is_last { "`-- " } else { "|-- " };
        let _ = writeln!(out, "{prefix}{branch}{}", format_node_line(node));
        if !node.children.is_empty() {
            let child_prefix = if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}|   ")
            };
            write_ascii_tree_nodes(out, &node.children, &child_prefix);
        }
    }
}

fn render_tree_text(tree: &DependencyTree) -> String {
    let mut out = String::with_capacity(4096);
    let r = &tree.root_analysis;
    let linking = if r.is_dynamic { "dynamic" } else { "static" };
    let _ = writeln!(out, "Root Binary: {}", tree.root_path.display());
    let _ = writeln!(
        out,
        "ELF Format:  {} ({}, {}, {linking})",
        r.elf_type,
        r.machine,
        endian_label(r.endianness)
    );
    if let Some(interp) = &r.interpreter {
        let _ = writeln!(out, "Interpreter: {interp}");
    }
    if let Some(rpath) = &r.rpath {
        let _ = writeln!(out, "DT_RPATH:    {rpath}");
    }
    if let Some(runpath) = &r.runpath {
        let _ = writeln!(out, "DT_RUNPATH:  {runpath}");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "Dependency Tree:");
    let root_vers = format_versions_inline(&r.max_versions);
    if root_vers.is_empty() {
        let _ = writeln!(out, "{}", tree.root_path.display());
    } else {
        let _ = writeln!(out, "{} ({root_vers})", tree.root_path.display());
    }
    if tree.root_children.is_empty() {
        let _ = writeln!(out, "  (no DT_NEEDED dependencies)");
    } else {
        write_ascii_tree_nodes(&mut out, &tree.root_children, "");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Transitive ABI Summary:");
    let _ = writeln!(
        out,
        "  Unique Libraries: {} resolved, {} missing, {} cycle(s){}",
        tree.summary.unique_resolved,
        tree.summary.missing_count,
        tree.summary.cycle_count,
        if tree.summary.depth_limited_count > 0 {
            format!(", {} depth-limited", tree.summary.depth_limited_count)
        } else {
            String::new()
        }
    );
    if !tree.summary.missing_libraries.is_empty() {
        let _ = writeln!(
            out,
            "  Missing Libraries: {}",
            tree.summary.missing_libraries.join(", ")
        );
    }
    if tree.summary.max_versions.is_empty() {
        let _ = writeln!(out, "  Merged Max Versions: (none)");
    } else {
        let _ = writeln!(
            out,
            "  Merged Max Versions: {}",
            format_versions_inline(&tree.summary.max_versions)
        );
    }
    if !tree.summary.abi_tags.is_empty() || tree.summary.has_dt_relr {
        let mut tags: Vec<String> = tree
            .summary
            .abi_tags
            .iter()
            .map(|t| format!("{} ({})", t.tag, t.library))
            .collect();
        if tree.summary.has_dt_relr
            && !tree
                .summary
                .abi_tags
                .iter()
                .any(|t| t.tag == "GLIBC_ABI_DT_RELR")
        {
            tags.push("DT_RELR".to_string());
        }
        let _ = writeln!(out, "  Merged ABI Tags: {}", tags.join(", "));
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Transitive Distribution Compatibility:");
    let name_width = tree
        .summary
        .distro_matrix
        .iter()
        .map(|d| d.baseline.display_name.len())
        .max()
        .unwrap_or(20);
    for entry in &tree.summary.distro_matrix {
        let status = if entry.compatible {
            "compatible"
        } else {
            "INCOMPATIBLE"
        };
        if entry.reasons.is_empty() {
            let _ = writeln!(
                out,
                "  {:<name_width$}  {status}",
                entry.baseline.display_name
            );
        } else {
            let _ = writeln!(
                out,
                "  {:<name_width$}  {status} ({})",
                entry.baseline.display_name,
                entry.reasons.join("; ")
            );
        }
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

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn push_versions_json(out: &mut String, versions: &BTreeMap<String, Version>) {
    out.push('{');
    for (i, (family, ver)) in versions.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(out, family);
        out.push_str(": ");
        push_json_str(out, &ver.to_string());
    }
    out.push('}');
}

fn push_abi_tags_json(out: &mut String, tags: &[AbiTagRequirement]) {
    out.push('[');
    for (i, tag) in tags.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str("{\"library\": ");
        push_json_str(out, &tag.library);
        out.push_str(", \"tag\": ");
        push_json_str(out, &tag.tag);
        out.push('}');
    }
    out.push(']');
}

fn push_node_json(out: &mut String, node: &DependencyNode, indent: usize) {
    push_indent(out, indent);
    out.push_str("{\n");
    let inner = indent + 2;

    push_indent(out, inner);
    out.push_str("\"needed\": ");
    push_json_str(out, &node.needed);
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"status\": ");
    push_json_str(out, node.status.as_str());
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"resolved_path\": ");
    let resolved_str = node.resolved_path.as_ref().map(|p| p.display().to_string());
    push_opt_json_str(out, resolved_str.as_deref());
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"source\": ");
    push_opt_json_str(out, node.source.map(ResolutionSource::as_str));
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"soname\": ");
    push_opt_json_str(out, node.soname.as_deref());
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"rpath\": ");
    push_opt_json_str(out, node.rpath.as_deref());
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"runpath\": ");
    push_opt_json_str(out, node.runpath.as_deref());
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"max_versions\": ");
    push_versions_json(out, &node.max_versions);
    out.push_str(",\n");

    push_indent(out, inner);
    out.push_str("\"searched_paths\": [");
    for (i, p) in node.searched_paths.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(out, &p.display().to_string());
    }
    out.push_str("],\n");

    push_indent(out, inner);
    if node.children.is_empty() {
        out.push_str("\"children\": []\n");
    } else {
        out.push_str("\"children\": [\n");
        for (i, child) in node.children.iter().enumerate() {
            push_node_json(out, child, inner + 2);
            if i + 1 < node.children.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, inner);
        out.push_str("]\n");
    }

    push_indent(out, indent);
    out.push('}');
}

fn render_tree_json(tree: &DependencyTree) -> String {
    let mut out = String::with_capacity(8 * 1024);
    let r = &tree.root_analysis;
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"tree\",\n");

    out.push_str("  \"root\": {\n");
    out.push_str("    \"path\": ");
    push_json_str(&mut out, &tree.root_path.display().to_string());
    out.push_str(",\n    \"elf_type\": ");
    push_json_str(&mut out, &r.elf_type);
    out.push_str(",\n    \"machine\": ");
    push_json_str(&mut out, &r.machine);
    out.push_str(",\n    \"endianness\": ");
    push_json_str(&mut out, endian_label(r.endianness));
    let _ = writeln!(out, ",\n    \"is_dynamic\": {},", r.is_dynamic);
    out.push_str("    \"interpreter\": ");
    push_opt_json_str(&mut out, r.interpreter.as_deref());
    out.push_str(",\n    \"rpath\": ");
    push_opt_json_str(&mut out, r.rpath.as_deref());
    out.push_str(",\n    \"runpath\": ");
    push_opt_json_str(&mut out, r.runpath.as_deref());
    let _ = writeln!(out, ",\n    \"has_dt_relr\": {},", r.has_dt_relr);
    out.push_str("    \"max_versions\": ");
    push_versions_json(&mut out, &r.max_versions);
    out.push_str(",\n    \"abi_tags\": ");
    push_abi_tags_json(&mut out, &r.abi_tags);
    out.push_str("\n  },\n");

    if tree.root_children.is_empty() {
        out.push_str("  \"tree\": [],\n");
    } else {
        out.push_str("  \"tree\": [\n");
        for (i, node) in tree.root_children.iter().enumerate() {
            push_node_json(&mut out, node, 4);
            if i + 1 < tree.root_children.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
    }

    if tree.resolved_libraries.is_empty() {
        out.push_str("  \"resolved_libraries\": [],\n");
    } else {
        out.push_str("  \"resolved_libraries\": [\n");
        for (i, lib) in tree.resolved_libraries.iter().enumerate() {
            out.push_str("    {\n      \"path\": ");
            push_json_str(&mut out, &lib.path.display().to_string());
            out.push_str(",\n      \"soname\": ");
            push_opt_json_str(&mut out, lib.soname.as_deref());
            out.push_str(",\n      \"source\": ");
            push_json_str(&mut out, lib.source.as_str());
            let _ = writeln!(out, ",\n      \"has_dt_relr\": {},", lib.has_dt_relr);
            out.push_str("      \"max_versions\": ");
            push_versions_json(&mut out, &lib.max_versions);
            out.push_str(",\n      \"abi_tags\": ");
            push_abi_tags_json(&mut out, &lib.abi_tags);
            out.push_str("\n    }");
            if i + 1 < tree.resolved_libraries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
    }

    out.push_str("  \"summary\": {\n");
    let _ = writeln!(
        out,
        "    \"unique_resolved\": {},",
        tree.summary.unique_resolved
    );
    let _ = writeln!(
        out,
        "    \"missing_count\": {},",
        tree.summary.missing_count
    );
    out.push_str("    \"missing_libraries\": [");
    for (i, lib) in tree.summary.missing_libraries.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        push_json_str(&mut out, lib);
    }
    out.push_str("],\n");
    let _ = writeln!(out, "    \"cycle_count\": {},", tree.summary.cycle_count);
    let _ = writeln!(
        out,
        "    \"depth_limited_count\": {},",
        tree.summary.depth_limited_count
    );
    let _ = writeln!(out, "    \"has_dt_relr\": {},", tree.summary.has_dt_relr);
    out.push_str("    \"max_versions\": ");
    push_versions_json(&mut out, &tree.summary.max_versions);
    out.push_str(",\n    \"abi_tags\": ");
    push_abi_tags_json(&mut out, &tree.summary.abi_tags);
    out.push_str(",\n    \"distro_compatibility\": [\n");
    for (i, entry) in tree.summary.distro_matrix.iter().enumerate() {
        out.push_str("      {\"id\": ");
        push_json_str(&mut out, entry.baseline.id);
        out.push_str(", \"display_name\": ");
        push_json_str(&mut out, entry.baseline.display_name);
        let _ = write!(
            out,
            ", \"compatible\": {}, \"reasons\": [",
            entry.compatible
        );
        for (ri, reason) in entry.reasons.iter().enumerate() {
            if ri > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, reason);
        }
        out.push_str("]}");
        if i + 1 < tree.summary.distro_matrix.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("    ]\n  }\n}\n");
    out
}

fn md_escape_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn render_tree_markdown(tree: &DependencyTree) -> String {
    let mut out = String::with_capacity(4096);
    let r = &tree.root_analysis;
    let _ = writeln!(
        out,
        "## bincompat dependency tree: `{}`",
        md_escape_cell(&tree.root_path.display().to_string())
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **ELF Format:** `{} ({}, {})`",
        r.elf_type,
        r.machine,
        endian_label(r.endianness)
    );
    let _ = writeln!(
        out,
        "- **Resolved Libraries:** `{}` unique, `{}` missing, `{}` cycle(s)",
        tree.summary.unique_resolved, tree.summary.missing_count, tree.summary.cycle_count
    );
    let merged_vers = format_versions_inline(&tree.summary.max_versions);
    let _ = writeln!(
        out,
        "- **Merged Max Versions:** `{}`",
        if merged_vers.is_empty() {
            "(none)"
        } else {
            &merged_vers
        }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "### Dependency Tree");
    let _ = writeln!(out);
    let _ = writeln!(out, "```text");
    let _ = writeln!(out, "{}", tree.root_path.display());
    if tree.root_children.is_empty() {
        let _ = writeln!(out, "  (no DT_NEEDED dependencies)");
    } else {
        write_ascii_tree_nodes(&mut out, &tree.root_children, "");
    }
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    if !tree.resolved_libraries.is_empty() {
        let _ = writeln!(out, "### Resolved Libraries");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Library | Source | SONAME | Max Versions |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for lib in &tree.resolved_libraries {
            let vers = format_versions_inline(&lib.max_versions);
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` |",
                md_escape_cell(&lib.path.display().to_string()),
                lib.source.as_str(),
                md_escape_cell(lib.soname.as_deref().unwrap_or("-")),
                if vers.is_empty() { "-" } else { &vers }
            );
        }
        let _ = writeln!(out);
    }

    if !tree.summary.missing_libraries.is_empty() {
        let _ = writeln!(out, "### Missing Libraries");
        let _ = writeln!(out);
        for lib in &tree.summary.missing_libraries {
            let _ = writeln!(out, "- `{}`", md_escape_cell(lib));
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "### Transitive Distribution Compatibility");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Target | Distribution | Status | Details |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for entry in &tree.summary.distro_matrix {
        let status = if entry.compatible {
            "compatible"
        } else {
            "INCOMPATIBLE"
        };
        let details = if entry.reasons.is_empty() {
            "OK".to_string()
        } else {
            md_escape_cell(&entry.reasons.join("; "))
        };
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} |",
            entry.baseline.id, entry.baseline.display_name, status, details
        );
    }
    out
}

fn dot_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xff {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{code:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DotNodeKey {
    Resolved(PathBuf),
    Missing(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DotNodeKind {
    Root,
    Resolved,
    DepthLimit,
    Missing,
}

#[derive(Debug, Clone)]
struct DotNode {
    id: usize,
    kind: DotNodeKind,
    label_lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DotEdgeKind {
    Normal,
    Missing,
    Cycle,
    DepthLimit,
}

struct DotEdge {
    from: usize,
    to: usize,
    kind: DotEdgeKind,
    label: String,
}

struct DotGraphBuilder {
    node_ids: BTreeMap<DotNodeKey, usize>,
    nodes: Vec<DotNode>,
    seen_edges: BTreeSet<(usize, usize, DotEdgeKind)>,
    edges: Vec<DotEdge>,
}

impl DotGraphBuilder {
    fn new(tree: &DependencyTree) -> Self {
        let root_key = DotNodeKey::Resolved(canonical_key(&tree.root_path));
        let root_display = tree.root_path.display().to_string();
        let mut label_lines = vec![
            root_display,
            format!(
                "{} ({})",
                tree.root_analysis.elf_type, tree.root_analysis.machine
            ),
        ];
        let vers = format_versions_inline(&tree.root_analysis.max_versions);
        if !vers.is_empty() {
            label_lines.push(vers);
        }
        let mut node_ids = BTreeMap::new();
        node_ids.insert(root_key, 0);
        Self {
            node_ids,
            nodes: vec![DotNode {
                id: 0,
                kind: DotNodeKind::Root,
                label_lines,
            }],
            seen_edges: BTreeSet::new(),
            edges: Vec::new(),
        }
    }

    fn ensure_node(&mut self, node: &DependencyNode) -> usize {
        if node.status == DependencyStatus::Missing {
            let key = DotNodeKey::Missing(node.needed.clone());
            if let Some(&id) = self.node_ids.get(&key) {
                return id;
            }
            let id = self.nodes.len();
            self.node_ids.insert(key, id);
            self.nodes.push(DotNode {
                id,
                kind: DotNodeKind::Missing,
                label_lines: vec![node.needed.clone(), "(missing)".to_string()],
            });
            return id;
        }

        let resolved = node.resolved_path.as_deref();
        let key = match resolved {
            Some(p) => DotNodeKey::Resolved(canonical_key(p)),
            None => DotNodeKey::Missing(node.needed.clone()),
        };

        let kind = match node.status {
            DependencyStatus::DepthLimit => DotNodeKind::DepthLimit,
            DependencyStatus::Missing => DotNodeKind::Missing,
            DependencyStatus::Resolved | DependencyStatus::Seen | DependencyStatus::Cycle => {
                DotNodeKind::Resolved
            }
        };

        if let Some(&id) = self.node_ids.get(&key) {
            if self.nodes[id].kind == DotNodeKind::DepthLimit && kind == DotNodeKind::Resolved {
                self.nodes[id].kind = DotNodeKind::Resolved;
            }
            return id;
        }

        let id = self.nodes.len();
        self.node_ids.insert(key, id);
        let title = node.soname.as_deref().unwrap_or(&node.needed).to_string();
        let mut label_lines = vec![title];
        if let Some(p) = resolved {
            label_lines.push(strip_windows_verbatim_path(p).display().to_string());
        }
        let vers = format_versions_inline(&node.max_versions);
        if !vers.is_empty() {
            label_lines.push(vers);
        }
        if kind == DotNodeKind::DepthLimit {
            label_lines.push("[depth-limit]".to_string());
        }
        self.nodes.push(DotNode {
            id,
            kind,
            label_lines,
        });
        id
    }

    fn visit_children(&mut self, parent_id: usize, children: &[DependencyNode]) {
        for child in children {
            let child_id = self.ensure_node(child);
            let (edge_kind, label) = match child.status {
                DependencyStatus::Missing => (DotEdgeKind::Missing, "missing".to_string()),
                DependencyStatus::Cycle => (DotEdgeKind::Cycle, "cycle".to_string()),
                DependencyStatus::DepthLimit => {
                    (DotEdgeKind::DepthLimit, "depth-limit".to_string())
                }
                DependencyStatus::Resolved | DependencyStatus::Seen => {
                    let src = child
                        .source
                        .map(ResolutionSource::as_str)
                        .unwrap_or("needed");
                    (DotEdgeKind::Normal, src.to_string())
                }
            };
            if self.seen_edges.insert((parent_id, child_id, edge_kind)) {
                self.edges.push(DotEdge {
                    from: parent_id,
                    to: child_id,
                    kind: edge_kind,
                    label,
                });
            }
            if !child.children.is_empty() {
                self.visit_children(child_id, &child.children);
            }
        }
    }
}

fn render_tree_dot(tree: &DependencyTree) -> String {
    let mut builder = DotGraphBuilder::new(tree);
    builder.visit_children(0, &tree.root_children);

    let mut out = String::with_capacity(
        256 + builder.nodes.len().saturating_mul(110) + builder.edges.len().saturating_mul(64),
    );
    out.push_str("digraph bincompat {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=box, fontname=\"Helvetica\", fontsize=10];\n");
    out.push_str("  edge [fontname=\"Helvetica\", fontsize=9];\n");

    for node in &builder.nodes {
        let escaped_label = node
            .label_lines
            .iter()
            .map(|line| dot_escape(line))
            .collect::<Vec<_>>()
            .join("\\n");
        let style_attrs = match node.kind {
            DotNodeKind::Root => {
                "style=\"filled,bold\", fillcolor=\"#dbeafe\", color=\"#1d4ed8\""
            }
            DotNodeKind::Resolved => {
                "style=\"filled\", fillcolor=\"#f8fafc\", color=\"#475569\""
            }
            DotNodeKind::DepthLimit => {
                "style=\"filled,dotted\", fillcolor=\"#fef9c3\", color=\"#a16207\""
            }
            DotNodeKind::Missing => {
                "style=\"filled,dashed\", fillcolor=\"#fee2e2\", color=\"#dc2626\", fontcolor=\"#991b1b\""
            }
        };
        let _ = writeln!(
            out,
            "  \"n{}\" [label=\"{escaped_label}\", {style_attrs}];",
            node.id
        );
    }

    for edge in &builder.edges {
        let escaped_label = dot_escape(&edge.label);
        match edge.kind {
            DotEdgeKind::Normal => {
                let _ = writeln!(
                    out,
                    "  \"n{}\" -> \"n{}\" [label=\"{escaped_label}\"];",
                    edge.from, edge.to
                );
            }
            DotEdgeKind::Missing => {
                let _ = writeln!(
                    out,
                    "  \"n{}\" -> \"n{}\" [label=\"{escaped_label}\", style=\"dashed\", color=\"#dc2626\", fontcolor=\"#dc2626\"];",
                    edge.from, edge.to
                );
            }
            DotEdgeKind::Cycle => {
                let _ = writeln!(
                    out,
                    "  \"n{}\" -> \"n{}\" [label=\"{escaped_label}\", style=\"dashed\", color=\"#d97706\", fontcolor=\"#d97706\"];",
                    edge.from, edge.to
                );
            }
            DotEdgeKind::DepthLimit => {
                let _ = writeln!(
                    out,
                    "  \"n{}\" -> \"n{}\" [label=\"{escaped_label}\", style=\"dotted\", color=\"#a16207\", fontcolor=\"#a16207\"];",
                    edge.from, edge.to
                );
            }
        }
    }

    out.push_str("}\n");
    out
}

fn format_versions_csv(versions: &BTreeMap<String, Version>) -> String {
    versions
        .iter()
        .map(|(family, ver)| format!("{family}_{ver}"))
        .collect::<Vec<_>>()
        .join(";")
}

struct TreeCsvRow<'a> {
    root: &'a str,
    parent: &'a str,
    depth: usize,
    needed: &'a str,
    status: &'a str,
    source: &'a str,
    resolved_path: &'a str,
    soname: &'a str,
    max_versions: &'a str,
    rpath: &'a str,
    runpath: &'a str,
    cycle: bool,
}

fn push_tree_csv_row(out: &mut String, row: &TreeCsvRow<'_>) {
    push_csv_field(out, row.root);
    out.push(',');
    push_csv_field(out, row.parent);
    let _ = write!(out, ",{},", row.depth);
    push_csv_field(out, row.needed);
    out.push(',');
    push_csv_field(out, row.status);
    out.push(',');
    push_csv_field(out, row.source);
    out.push(',');
    push_csv_field(out, row.resolved_path);
    out.push(',');
    push_csv_field(out, row.soname);
    out.push(',');
    push_csv_field(out, row.max_versions);
    out.push(',');
    push_csv_field(out, row.rpath);
    out.push(',');
    push_csv_field(out, row.runpath);
    let _ = writeln!(out, ",{}", row.cycle);
}

fn write_tree_csv_nodes(
    out: &mut String,
    root_str: &str,
    parent_label: &str,
    depth: usize,
    nodes: &[DependencyNode],
) {
    for node in nodes {
        let src = node.source.map(ResolutionSource::as_str).unwrap_or("");
        let resolved_str = node
            .resolved_path
            .as_deref()
            .map(|p| strip_windows_verbatim_path(p).display().to_string())
            .unwrap_or_default();
        let soname = node.soname.as_deref().unwrap_or("");
        let vers = format_versions_csv(&node.max_versions);
        let rpath = node.rpath.as_deref().unwrap_or("");
        let runpath = node.runpath.as_deref().unwrap_or("");
        push_tree_csv_row(
            out,
            &TreeCsvRow {
                root: root_str,
                parent: parent_label,
                depth,
                needed: &node.needed,
                status: node.status.as_str(),
                source: src,
                resolved_path: &resolved_str,
                soname,
                max_versions: &vers,
                rpath,
                runpath,
                cycle: node.status == DependencyStatus::Cycle,
            },
        );
        if !node.children.is_empty() {
            let next_parent = node.soname.as_deref().unwrap_or(&node.needed);
            write_tree_csv_nodes(out, root_str, next_parent, depth + 1, &node.children);
        }
    }
}

/// Renders a resolved ELF64 dependency tree as strict RFC 4180 CSV.
///
/// Header columns:
/// `root,parent,depth,needed,status,source,resolved_path,soname,max_versions,rpath,runpath,cycle`
pub fn render_tree_csv(tree: &DependencyTree) -> String {
    let mut out = String::with_capacity(512 + tree.root_children.len() * 128);
    out.push_str(
        "root,parent,depth,needed,status,source,resolved_path,soname,max_versions,rpath,runpath,cycle\n",
    );
    let root_str = strip_windows_verbatim_path(&tree.root_path)
        .display()
        .to_string();
    let r = &tree.root_analysis;
    let root_label = r
        .soname
        .clone()
        .or_else(|| {
            tree.root_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| root_str.clone());
    let root_vers = format_versions_csv(&r.max_versions);
    push_tree_csv_row(
        &mut out,
        &TreeCsvRow {
            root: &root_str,
            parent: "",
            depth: 0,
            needed: &root_label,
            status: "root",
            source: "root",
            resolved_path: &root_str,
            soname: r.soname.as_deref().unwrap_or(""),
            max_versions: &root_vers,
            rpath: r.rpath.as_deref().unwrap_or(""),
            runpath: r.runpath.as_deref().unwrap_or(""),
            cycle: false,
        },
    );
    write_tree_csv_nodes(&mut out, &root_str, &root_label, 1, &tree.root_children);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_origin_and_lib_tokens_and_preserves_unknown_variables() {
        let origin = Path::new("/opt/app/bin");
        assert_eq!(
            expand_elf_tokens("$ORIGIN/../lib", origin, "lib64"),
            "/opt/app/bin/../lib"
        );
        assert_eq!(
            expand_elf_tokens("${ORIGIN}/../$LIB/extra", origin, "lib64"),
            "/opt/app/bin/../lib64/extra"
        );
        assert_eq!(
            expand_elf_tokens("${LIB}/vendor:$ORIGIN_CUSTOM", origin, "lib64"),
            "lib64/vendor:$ORIGIN_CUSTOM"
        );
    }

    #[test]
    fn splits_colon_list_before_expanding_windows_style_origin_and_sysroot() {
        let win_origin = Path::new("D:\\tmp\\app\\bin");
        let dirs = expand_search_list(
            "$ORIGIN/../lib:${ORIGIN}/../${LIB}:/opt/vendor/lib:",
            win_origin,
            "lib64",
            Some(Path::new("/tmp/rootfs")),
        );
        assert_eq!(dirs.len(), 4);
        assert_eq!(dirs[0], PathBuf::from("D:\\tmp\\app\\lib"));
        assert_eq!(dirs[1], PathBuf::from("D:\\tmp\\app\\lib64"));
        assert_eq!(
            dirs[2],
            PathBuf::from("/tmp/rootfs")
                .join("opt")
                .join("vendor")
                .join("lib")
        );
        assert_eq!(dirs[3], PathBuf::from("."));

        // Windows verbatim canonicalize() prefixes (`\\?\D:\...` and `\\?\UNC\...`) must
        // normalize cleanly with POSIX `../lib` suffixes so Win32 metadata lookups succeed.
        assert_eq!(
            normalize_expanded_path_str("\\\\?\\D:\\runner\\rootfs\\usr\\bin/../lib"),
            "D:\\runner\\rootfs\\usr\\lib"
        );
        assert_eq!(
            normalize_expanded_path_str("\\\\?\\UNC\\server\\share\\bin/../rpath_libs"),
            "\\\\server\\share\\rpath_libs"
        );
        assert_eq!(
            normalize_expanded_path_str("/opt/app/bin/../lib/./sub"),
            if cfg!(windows) {
                "\\opt\\app\\lib\\sub"
            } else {
                "/opt/app/lib/sub"
            }
        );
    }

    #[test]
    fn default_system_dirs_include_arch_multiarch_and_respect_sysroot() {
        let x86_dirs = default_system_dirs("x86-64", Some(Path::new("/rootfs")));
        assert!(x86_dirs.contains(
            &PathBuf::from("/rootfs")
                .join("lib")
                .join("x86_64-linux-gnu")
        ));
        assert!(x86_dirs.contains(&PathBuf::from("/rootfs").join("usr").join("lib64")));

        let arm_dirs = default_system_dirs("aarch64", None);
        assert!(arm_dirs.contains(&PathBuf::from("/lib/aarch64-linux-gnu")));
        assert!(arm_dirs.contains(&PathBuf::from("/usr/lib/aarch64-linux-gnu")));
    }

    #[test]
    fn escapes_graphviz_dot_quotes_backslashes_and_control_chars() {
        assert_eq!(
            dot_escape("dir\\sub \"quoted\"\nline2\r\t\x01\x1f"),
            "dir\\\\sub \\\"quoted\\\"\\nline2\\r\\t\\x01\\x1f"
        );
    }

    #[test]
    fn renders_tree_csv_with_root_edges_and_rfc4180_escaping() {
        use crate::elf::{GnuProperties, HardeningReport, NxStatus, PieStatus, RelroStatus};

        let tree = DependencyTree {
            root_path: PathBuf::from("/opt/app,v1/bin/app"),
            root_analysis: BinaryAnalysis {
                elf_type: "ET_DYN (PIE)".to_string(),
                machine: "x86-64".to_string(),
                endianness: Endianness::Little,
                is_dynamic: true,
                interpreter: None,
                soname: None,
                needed: vec!["liba.so".to_string(), "libmissing.so".to_string()],
                rpath: Some("$ORIGIN/lib".to_string()),
                runpath: None,
                dt_flags: 0,
                dt_flags_1: 0,
                has_dt_relr: false,
                has_textrel: false,
                hardening: HardeningReport {
                    pie: PieStatus::Pie,
                    relro: RelroStatus::Full,
                    nx: NxStatus::Enabled,
                    stack_canary: true,
                },
                gnu_properties: GnuProperties::default(),
                fortified_symbols: Vec::new(),
                dynsym_count: 0,
                requirements: Vec::new(),
                max_versions: BTreeMap::from([(
                    "GLIBC".to_string(),
                    Version::parse("2.34").unwrap(),
                )]),
                abi_tags: Vec::new(),
                verdefs: Vec::new(),
                exported_symbols: Vec::new(),
            },
            root_children: vec![
                DependencyNode {
                    needed: "liba.so".to_string(),
                    status: DependencyStatus::Resolved,
                    resolved_path: Some(PathBuf::from("/opt/app,v1/lib/liba.so")),
                    source: Some(ResolutionSource::Rpath),
                    searched_paths: Vec::new(),
                    soname: Some("liba.so.1".to_string()),
                    max_versions: BTreeMap::from([(
                        "GLIBC".to_string(),
                        Version::parse("2.28").unwrap(),
                    )]),
                    rpath: None,
                    runpath: None,
                    children: vec![DependencyNode {
                        needed: "app".to_string(),
                        status: DependencyStatus::Cycle,
                        resolved_path: Some(PathBuf::from("/opt/app,v1/bin/app")),
                        source: Some(ResolutionSource::DefaultPath),
                        searched_paths: Vec::new(),
                        soname: None,
                        max_versions: BTreeMap::new(),
                        rpath: None,
                        runpath: None,
                        children: Vec::new(),
                    }],
                },
                DependencyNode {
                    needed: "libmissing.so".to_string(),
                    status: DependencyStatus::Missing,
                    resolved_path: None,
                    source: None,
                    searched_paths: Vec::new(),
                    soname: None,
                    max_versions: BTreeMap::new(),
                    rpath: None,
                    runpath: None,
                    children: Vec::new(),
                },
            ],
            resolved_libraries: Vec::new(),
            summary: TreeSummary {
                unique_resolved: 1,
                missing_count: 1,
                missing_libraries: vec!["libmissing.so".to_string()],
                cycle_count: 1,
                depth_limited_count: 0,
                max_versions: BTreeMap::new(),
                abi_tags: Vec::new(),
                has_dt_relr: false,
                distro_matrix: Vec::new(),
            },
        };

        let csv = render_tree(OutputFormat::Csv, &tree).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines[0],
            "root,parent,depth,needed,status,source,resolved_path,soname,max_versions,rpath,runpath,cycle"
        );
        assert!(lines[1].starts_with("\"/opt/app,v1/bin/app\",,0,app,root,root,"));
        assert!(lines[2].starts_with("\"/opt/app,v1/bin/app\",app,1,liba.so,resolved,rpath,"));
        assert!(lines[3].contains(",liba.so.1,2,app,cycle,default,"));
        assert!(lines[3].ends_with(",true"));
        assert!(lines[4].starts_with("\"/opt/app,v1/bin/app\",app,1,libmissing.so,missing,,"));
        assert!(lines[4].ends_with(",false"));
    }
}

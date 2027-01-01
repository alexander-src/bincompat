#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use bincompat::{
    all_matrix_targets, analyze_file, analyze_file_for_exports, analyze_file_with_options,
    check_dependency_trees, collect_candidate_files, collect_dependency_tree_analyses, detect_host,
    detect_host_from_sysroot, diff_analyses_with_options, diff_directories,
    diff_directory_and_snapshot_with_mode, diff_exported_abi_only,
    diff_snapshot_and_directory_with_mode, diff_snapshots_with_mode, discover_targets,
    evaluate_matrix_with_host, format_export_chunk, is_host_target_spec, is_json_snapshot_file,
    load_policy_config, load_scan_snapshot_with_kind, lookup_rule, parse_matrix_targets_with_host,
    render_batch_diff, render_batch_exports, render_check_with_options, render_completions,
    render_diff, render_explain_list, render_explain_rule, render_exports, render_exports_summary,
    render_fleet_summary, render_host, render_manpage, render_matrix, render_scan_with_options,
    render_starter_config, render_targets, render_tree, resolve_dependency_tree, summarize_check,
    summarize_scan, summarize_tree_check, try_analyze_elf64_file,
    try_analyze_elf64_file_for_exports, write_batch_check_with_report_options,
    write_batch_scan_with_report_options, write_formatted_export_chunks,
    write_tree_check_with_report_options, AnalyzeOptions, BatchCheckEntry, BatchExportEntry,
    BatchReportOptions, BatchScanEntry, BinaryAnalysis, BincompatError, CandidatePath,
    CheckBaseline, DiffOptions, DiscoverOptions, ExportReportOptions, ExportsBaseline,
    ExportsSummaryAccumulator, HostAbi, HtmlTheme, MatrixMetadata, MatrixRenderOptions,
    MatrixTarget, OutputFormat, Policy, RelroStatus, Result, ScanSnapshot, Shell, SnapshotEntry,
    SnapshotKind, TreeOptions, Version, DEFAULT_INIT_TARGET, HOST_TARGET_ID,
};

const BATCH_PARALLEL_THRESHOLD: usize = 16;
const BATCH_PARALLEL_CHUNK: usize = 16;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
bincompat - Zero-dependency ELF64 Linux binary portability and hardening CI gate

USAGE:
  bincompat scan <path>... [options] [-- <path>...]
  bincompat check <path>... [options] [-- <path>...]
  bincompat matrix <path>... [options] [-- <path>...]
  bincompat diff <baseline> <candidate> [options] [-- <baseline> <candidate>]
  bincompat exports <path>... [options] [-- <path>...]
  bincompat tree <binary> [options] [-- <binary>]
  bincompat init [path] [--target <DISTRO>] [--force] [--stdout]
  bincompat explain <RULE_ID|--list> [--format text|json|markdown|csv] [--out <FILE>]
  bincompat targets [--format text|json|markdown|github|html|csv] [--out <FILE>]
  bincompat host [--sysroot <DIR>] [--format text|json|markdown|toml|csv] [--out <FILE>]
  bincompat completions <bash|zsh|fish|powershell> [--out <FILE>]
  bincompat man [--out <FILE>]
  bincompat --help | --version

GLOBAL OPTIONS:
  --format <FMT>               Output format: text (default), json, markdown, sarif, github, html, junit, csv, dot (tree), cyclonedx (scan/tree)
  -o, --out <FILE>             Write report to FILE instead of stdout
  -h, --help                   Show help (global or per-subcommand)
  --                           Treat all remaining arguments as positional paths

All value-taking long options accept both `--flag value` and `--flag=value`.

SCAN OPTIONS:
  -r, --recursive              Descend recursively into subdirectories (never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --all-symbols                Show all versioned and fortified symbols without truncation
  --summary                    Aggregate fleet-wide arch/kind/GLIBC/GLIBCXX histograms (text, json, markdown, csv)

CHECK OPTIONS:
  -c, --config <FILE>          Load policy rules from a TOML config file (CLI flags override)
  --target <DISTRO>            Apply distro preset (run `bincompat targets` for full list;
                               includes rhel-8..10, ubuntu-20.04..26.04, debian-11..13,
                               amazon-linux-2, amazon-linux-2023, fedora-42, alpine/musl,
                               and host/native to detect this Linux machine's ABI)
  --max-glibc <VER>            Fail if any symbol requires GLIBC > VER (overrides --target)
  --max-glibcxx <VER>          Fail if any symbol requires GLIBCXX > VER (overrides --target)
  --max-cxxabi <VER>           Fail if any symbol requires CXXABI > VER (overrides --target)
  --max-version <PREFIX=VER>   Fail if PREFIX version exceeds VER (repeatable, overrides --target)
  --forbid-abi-tag <TAG>       Fail if ABI tag appears in .gnu.version_r (repeatable)
  --forbid-needed <SONAME>     Fail if DT_NEEDED matches SONAME or .so prefix (repeatable)
  --allow-needed <SONAME>      Fail if any DT_NEEDED is outside allowed SONAMEs (repeatable)
  --allow-symbol <SYM[@TAG]>   Suppress matching symbol(s) from version checks (repeatable)
  --ignore-weak-symbols        Suppress weak undefined symbols (STB_WEAK) from version checks
  --forbid-rpath               Fail if DT_RPATH or DT_RUNPATH is present
  --forbid-textrel             Fail if DT_TEXTREL or DF_TEXTREL text relocations are present
  --require-pie                Fail if binary is not position-independent (PIE/DSO)
  --require-relro <LEVEL>      Fail if RELRO is below LEVEL (partial or full)
  --require-nx                 Fail if PT_GNU_STACK is missing or executable
  --require-canary             Fail if no stack canary symbol reference is found
  --require-fortify            Fail if a dynamic glibc binary imports no __*_chk symbols
  --require-cet                Fail if an x86-64 binary lacks Intel CET (IBT + SHSTK)
  --require-bti                Fail if an AArch64 binary lacks ARM64 BTI
  --require-pac                Fail if an AArch64 binary lacks ARM64 PAC
  --max-x86-isa <LEVEL>        Fail if x86-64 ISA note exceeds LEVEL (v1, v2, v3, or v4)
  --require-hardening          Enable PIE, full RELRO, NX stack, and stack canary
  --baseline <FILE>            Suppress pre-existing violations from a saved scan/check JSON report
  --exports-baseline <FILE>    Compare DSO exports/DT_VERDEF against JSON baseline (BC201..BC203)
  --tree                       Also check all resolved transitive DT_NEEDED shared libraries
  -L, --search-path <DIR>      Extra library search directory for --tree (repeatable)
  --sysroot <DIR>              Prefix absolute RPATH/RUNPATH and system dirs under DIR (--tree)
  --use-env                    Also search LD_LIBRARY_PATH when resolving --tree
  --no-default-paths           Skip standard system library directories when resolving --tree
  --max-depth <N>              Maximum transitive resolution depth for --tree (default: 32)
  --fail-on-missing            Fail --tree check if any DT_NEEDED dependency is unresolved
  -r, --recursive              Descend recursively into subdirectories (never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --fail-fast                  Stop batch policy check after the first failing binary
  --all-symbols                Show all versioned and fortified symbols without truncation
  --summary                    Aggregate fleet-wide pass/warn/fail, histograms, and top rules (text, json, markdown, csv)
  -q, --quiet                  Suppress stdout report when check passes (exit 0)

DIFF OPTIONS:
  -r, --recursive              Descend recursively when diffing two directories
  --exclude <GLOB>             Exclude matching files/dirs during directory diffs (repeatable)
  --ignore-needed              Ignore DT_NEEDED library additions and removals (BC101)
  --ignore-rpath               Ignore DT_RPATH and DT_RUNPATH changes (BC104)
  --ignore-interp              Ignore PT_INTERP dynamic linker changes (BC106)
  --ignore-hardening           Ignore hardening and GNU property ISA regressions (BC105/BC107)
  --check-exports              Audit exported dynamic symbols and DT_VERDEF (BC201..BC203)
  --ignore-exports             Skip automatic exported ABI auditing on shared libraries
  -q, --quiet                  Suppress stdout report when diff finds no regressions (exit 0)

EXPORTS OPTIONS:
  -r, --recursive              Descend recursively into subdirectories (never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --filter <GLOB>              Filter exported symbols by * / ? glob (bare or qualified name)
  --summary                    Aggregate exported ABI counts by version tag, type, and binding
  --theme <THEME>              HTML report theme: auto (default), dark, or light

TREE OPTIONS:
  -L, --search-path <DIR>      Extra library search directory (repeatable)
  --sysroot <DIR>              Rebase absolute RPATH/RUNPATH and system library dirs under DIR
  --use-env                    Also search LD_LIBRARY_PATH (disabled by default for CI)
  --no-default-paths           Skip standard system library search directories
  --max-depth <N>              Maximum transitive resolution depth (default: 32)
  --fail-on-missing            Exit with status 1 if any dependency cannot be resolved
  -q, --quiet                  Suppress stdout report when no dependencies are missing

EXIT CODES:
  0  Scan/tree succeeded, policy check passed, or diff found no regressions
  1  Policy check failed, diff detected regressions, or tree --fail-on-missing found missing libs
  2  Usage, I/O, no ELF64 binaries discovered, or ELF parsing error
";

const SCAN_USAGE: &str = "\
bincompat scan - Inspect ELF64 portability, symbol versions, and hardening metadata

USAGE:
  bincompat scan [options] [--] <path>...

OPTIONS:
  -r, --recursive              Descend recursively into subdirectories (default scans top-level
                               entries in directories; never follows symlinked directories)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --format <FMT>               Output format: text (default), json, markdown, sarif, github, html, junit, csv, cyclonedx
  -o, --out <FILE>             Write report to FILE instead of stdout
  --all-symbols                Show all versioned and fortified symbols without truncation
  --summary                    Aggregate fleet-wide arch/kind/GLIBC/GLIBCXX histograms (text, json, markdown, csv)
  -h, --help                   Show this help message
  --                           End of options (allows paths starting with '-')

All value-taking long options accept both `--flag value` and `--flag=value`.
Passing a directory skips non-ELF and ELF32 files automatically; explicit single file paths are parsed strictly.
";

const CHECK_USAGE: &str = "\
bincompat check - Gate ELF64 binaries against portability and hardening policies

USAGE:
  bincompat check [options] [--] <path>...

OPTIONS:
  -c, --config <FILE>          Load policy rules from a TOML config file (CLI flags override)
  --target <DISTRO>            Apply distro preset (run `bincompat targets` for full list;
                               includes rhel-8..10, ubuntu-20.04..26.04, debian-11..13,
                               amazon-linux-2, amazon-linux-2023, fedora-42, alpine/musl,
                               and host/native to detect this Linux machine's ABI)
  --max-glibc <VER>            Fail if any symbol requires GLIBC > VER (overrides --target)
  --max-glibcxx <VER>          Fail if any symbol requires GLIBCXX > VER (overrides --target)
  --max-cxxabi <VER>           Fail if any symbol requires CXXABI > VER (overrides --target)
  --max-version <PREFIX=VER>   Fail if PREFIX version exceeds VER (repeatable, overrides --target)
  --forbid-abi-tag <TAG>       Fail if ABI tag appears in .gnu.version_r (repeatable)
  --forbid-needed <SONAME>     Fail if DT_NEEDED matches SONAME or .so prefix (repeatable)
  --allow-needed <SONAME>      Fail if any DT_NEEDED is outside allowed SONAMEs (repeatable)
  --allow-symbol <SYM[@TAG]>   Suppress matching symbol(s) from version checks (repeatable)
  --ignore-weak-symbols        Suppress weak undefined symbols (STB_WEAK) from version checks
  --forbid-rpath               Fail if DT_RPATH or DT_RUNPATH is present
  --forbid-textrel             Fail if DT_TEXTREL or DF_TEXTREL text relocations are present
  --require-pie                Fail if binary is not position-independent (PIE/DSO)
  --require-relro <LEVEL>      Fail if RELRO is below LEVEL (partial or full)
  --require-nx                 Fail if PT_GNU_STACK is missing or executable
  --require-canary             Fail if no stack canary symbol reference is found
  --require-fortify            Fail if a dynamic glibc binary imports no __*_chk symbols
  --require-cet                Fail if an x86-64 binary lacks Intel CET (IBT + SHSTK)
  --require-bti                Fail if an AArch64 binary lacks ARM64 BTI
  --require-pac                Fail if an AArch64 binary lacks ARM64 PAC
  --max-x86-isa <LEVEL>        Fail if x86-64 ISA note exceeds LEVEL (v1, v2, v3, or v4)
  --require-hardening          Enable PIE, full RELRO, NX stack, and stack canary
  --baseline <FILE>            Suppress pre-existing violations from a saved scan/check JSON report
  --exports-baseline <FILE>    Compare DSO exports/DT_VERDEF against JSON baseline (BC201..BC203)
  --tree                       Resolve and evaluate all transitive DT_NEEDED shared libraries
  -L, --search-path <DIR>      Extra library search directory for --tree (repeatable)
  --sysroot <DIR>              Prefix absolute RPATH/RUNPATH and system dirs under DIR (--tree)
  --use-env                    Also search LD_LIBRARY_PATH when resolving --tree
  --no-default-paths           Skip standard system library directories when resolving --tree
  --max-depth <N>              Maximum transitive resolution depth for --tree (default: 32)
  --fail-on-missing            Fail check (exit 1) if any transitive DT_NEEDED is unresolved
  -r, --recursive              Descend recursively into subdirectories (default scans top-level
                               entries in directories; never follows symlinked directories)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --fail-fast                  Stop batch policy check after the first failing binary
  --all-symbols                Show all versioned and fortified symbols without truncation
  --summary                    Aggregate fleet-wide pass/warn/fail, histograms, and top rules (text, json, markdown, csv)
  --format <FMT>               Output format: text (default), json, markdown, sarif, github, html, junit, csv
  -o, --out <FILE>             Write report to FILE instead of stdout
  -q, --quiet                  Suppress stdout report when policy check passes (exit 0)
  -h, --help                   Show this help message
  --                           End of options (allows paths starting with '-')

All value-taking long options accept both `--flag value` and `--flag=value`.
Precedence: config target -> config overrides -> CLI --target -> CLI explicit overrides.
Passing a directory skips non-ELF and ELF32 files automatically; explicit single file paths are parsed strictly.
";

const DIFF_USAGE: &str = "\
bincompat diff - Compare baseline and candidate ELF64 binaries or directories for regressions

USAGE:
  bincompat diff [options] [--] <baseline> <candidate>

OPTIONS:
  -r, --recursive              Descend recursively into subdirectories when diffing directories
                               (default compares top-level entries; never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory diffs (repeatable)
  --ignore-needed              Ignore DT_NEEDED library additions and removals (BC101)
  --ignore-rpath               Ignore DT_RPATH and DT_RUNPATH changes (BC104)
  --ignore-interp              Ignore PT_INTERP dynamic linker changes (BC106)
  --ignore-hardening           Ignore hardening and GNU property ISA regressions (BC105/BC107)
  --check-exports              Audit exported symbols and DT_VERDEF nodes (BC201..BC203)
  --ignore-exports             Skip automatic exported ABI auditing on shared libraries
  --format <FMT>               Output format: text (default), json, markdown, sarif, github, html, junit, csv
  -o, --out <FILE>             Write report to FILE instead of stdout
  -q, --quiet                  Suppress stdout report when diff finds no regressions (exit 0)
  -h, --help                   Show this help message
  --                           End of options (allows paths starting with '-')

All value-taking long options accept both `--flag value` and `--flag=value`.
Either side may be a live ELF64 binary, a directory, or a saved `bincompat scan --format json`
snapshot file (single-binary or batch). When both sides are directories or batch snapshots,
ELF64 binaries are paired by relative path; exit code 1 is returned if any matched binary has
regressions, while added and removed binaries are listed in the report.
";

const EXPORTS_USAGE: &str = "\
bincompat exports - Inspect exported ELF64 dynamic symbols and DT_VERDEF version definitions

USAGE:
  bincompat exports [options] [--] <path>...

OPTIONS:
  -r, --recursive              Descend recursively into subdirectories (never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --filter <GLOB>              Only show exported symbols matching GLOB (* and ?, bare or @@VER)
  --summary                    Aggregate exported ABI inventory by version tag, type, and binding
  --format <FMT>               Output format: text (default), json, markdown, html, csv
  --theme <THEME>              HTML color theme: auto (default), dark, light
  -o, --out <FILE>             Write report to FILE instead of stdout
  -h, --help                   Show this help message
  --                           End of options (allows paths starting with '-')

All value-taking long options accept both `--flag value` and `--flag=value`.
Parses SHT_GNU_VERDEF / DT_VERDEF (including stripped binaries via PT_DYNAMIC), pairs defined
global/weak/unique exports with SHT_GNU_VERSYM (@@VER default vs @VER hidden compat), and skips
STV_HIDDEN/STV_INTERNAL and VER_NDX_LOCAL symbols.
";

const TREE_USAGE: &str = "\
bincompat tree - Statically resolve ELF64 DT_NEEDED dependencies without executing the binary

USAGE:
  bincompat tree [options] [--] <binary>

OPTIONS:
  -L, --search-path <DIR>      Extra library search directory (repeatable)
  --sysroot <DIR>              Prefix absolute RPATH/RUNPATH and system library dirs with DIR
  --use-env                    Also search LD_LIBRARY_PATH (disabled by default for deterministic CI)
  --no-default-paths           Skip standard system library search directories
  --max-depth <N>              Maximum recursion depth for transitive dependencies (default: 32)
  --fail-on-missing            Exit with status 1 if any DT_NEEDED dependency is unresolved
  --format <FMT>               Output format: text (default), json, markdown, html, dot, csv, cyclonedx
  -o, --out <FILE>             Write report to FILE instead of stdout
  -q, --quiet                  Suppress stdout report when no dependencies are missing
  -h, --help                   Show this help message
  --                           End of options (allows paths starting with '-')

All value-taking long options accept both `--flag value` and `--flag=value`.
Search order matches ELF loader semantics: DT_RPATH (inherited when no DT_RUNPATH is set),
--search-path, optional LD_LIBRARY_PATH (--use-env), DT_RUNPATH, and standard system directories.
Candidate libraries are validated for matching ELF64 class, endianness, and e_machine.
";

const EXPLAIN_USAGE: &str = "\
bincompat explain - Explain a policy check, diff, or exported ABI rule ID (BC001..BC016, BC101..BC107, BC201..BC203)

USAGE:
  bincompat explain <RULE_ID> [--format text|json|markdown|csv] [--out <FILE>]
  bincompat explain --list [--format text|json|markdown|csv] [--out <FILE>]

OPTIONS:
  --list                       List all 26 check, diff, and export rules with summaries
  --format <FMT>               Output format: text (default), json, markdown (md), toml, csv, csv
  -o, --out <FILE>             Write output to FILE instead of stdout
  -h, --help                   Show this help message

All value-taking long options accept both `--flag value` and `--flag=value`.
";

const TARGETS_USAGE: &str = "\
bincompat targets - List built-in Linux distribution compatibility baselines

USAGE:
  bincompat targets [options]

OPTIONS:
  --format <FMT>               Output format: text (default), json, markdown (md), toml, csv, github, html, csv
  -o, --out <FILE>             Write report to FILE instead of stdout
  -h, --help                   Show this help message

All value-taking long options accept both `--flag value` and `--flag=value`.
";

const HOST_USAGE: &str = "\
bincompat host - Detect the Linux host (or sysroot) runtime ABI from ELF64 version tables

USAGE:
  bincompat host [options]

OPTIONS:
  --sysroot <DIR>              Inspect a Linux root filesystem at DIR instead of /
  --format <FMT>               Output format: text (default), json, markdown (md), toml, csv
  -o, --out <FILE>             Write report to FILE instead of stdout
  -h, --help                   Show this help message

Reads /etc/os-release (or /usr/lib/os-release), /proc/sys/kernel/osrelease, and ELF64
.gnu.version_d tables in libc.so.6, libstdc++.so.6, and libgcc_s.so.1 (or ld-musl-*.so.1)
directly without spawning external tools. Use `--target host` (alias `native`) on `check`
or `target = \"host\"` in bincompat.toml to enforce the detected host ABI.
All value-taking long options accept both `--flag value` and `--flag=value`.
";

const COMPLETIONS_USAGE: &str = "\
bincompat completions - Generate shell completion scripts for bash, zsh, fish, or powershell

USAGE:
  bincompat completions <bash|zsh|fish|powershell> [options]

OPTIONS:
  -o, --out <FILE>             Write completion script to FILE instead of stdout
  -h, --help                   Show this help message

All value-taking long options accept both `--flag value` and `--flag=value`.
";

const MAN_USAGE: &str = "\
bincompat man - Generate the Unix man(1) roff manual page for bincompat

USAGE:
  bincompat man [options]

OPTIONS:
  -o, --out <FILE>             Write roff manpage to FILE instead of stdout
  -h, --help                   Show this help message

All value-taking long options accept both `--flag value` and `--flag=value`.
";

const MATRIX_USAGE: &str = "\
bincompat matrix - Single-pass multi-distro Linux compatibility matrix for ELF64 binaries

USAGE:
  bincompat matrix <path>... [options] [-- <path>...]

OPTIONS:
  -c, --config <FILE>          Load policy modifiers (hardening, suppressions, excludes) from TOML
  --targets <LIST>             Comma-separated distro targets to evaluate (repeatable; accepts host/native; default: all 15)
  --include-host               Append the detected Linux host (or --sysroot) ABI as a matrix column
  --allow-symbol <SPEC>        Suppress symbol(s) from version ceiling checks: SYM or SYM@TAG (repeatable)
  --ignore-weak-symbols        Suppress weak undefined symbols (STB_WEAK) from version ceiling checks
  --forbid-abi-tag <TAG>       Also forbid non-numeric ABI tag across all targets (repeatable)
  --forbid-needed <SONAME>     Also forbid matching DT_NEEDED library across all targets (repeatable)
  --allow-needed <SONAME>      Only allow matching DT_NEEDED libraries across all targets (repeatable)
  --forbid-rpath               Require no DT_RPATH or DT_RUNPATH across all targets
  --forbid-textrel             Require no DT_TEXTREL or DF_TEXTREL across all targets
  --require-pie                Require position-independent binary across all targets
  --require-relro <LEVEL>      Require RELRO >= partial|full across all targets
  --require-nx                 Require non-executable stack (NX) across all targets
  --require-canary             Require stack canary protection across all targets
  --require-fortify            Require _FORTIFY_SOURCE symbols across all targets
  --require-cet                Require Intel CET (IBT + SHSTK) on x86-64 across all targets
  --require-bti                Require ARM64 BTI on AArch64 across all targets
  --require-pac                Require ARM64 PAC on AArch64 across all targets
  --max-x86-isa <LEVEL>        Cap x86-64 microarchitecture ISA level (v1|v2|v3|v4)
  --require-hardening          Shortcut: --require-pie --require-relro full --require-nx --require-canary
  -r, --recursive              Descend recursively into subdirectories (never follows symlinks)
  --exclude <GLOB>             Exclude matching files/dirs during directory scans (repeatable)
  --tree                       Resolve transitive DT_NEEDED shared libraries and evaluate the full closure
  -L, --search-path <DIR>      Additional library search directory for --tree (repeatable)
  --sysroot <DIR>              Prefix absolute ELF search paths and default dirs for --tree / host detection
  --use-env                    Also search LD_LIBRARY_PATH during --tree resolution
  --no-default-paths           Skip standard system library search directories during --tree
  --max-depth <N>              Maximum transitive recursion depth for --tree (default: 32)
  --format <FMT>               Output format: text (default), json, markdown, html, csv
  --theme <MODE>               HTML report theme: auto (default), dark, light
  -o, --out <FILE>             Write report to FILE instead of stdout
  -h, --help                   Show this help message
  --                           Treat all remaining arguments as positional paths

All value-taking long options accept both `--flag value` and `--flag=value`.
";

const INIT_USAGE: &str = "\
bincompat init - Generate an annotated starter bincompat.toml policy configuration

USAGE:
  bincompat init [path] [options] [-- [path]]

OPTIONS:
  --target <DISTRO>            Target Linux distribution preset (default: rhel-8; see `bincompat targets`)
  --force                      Overwrite existing config file at path
  --stdout                     Print generated bincompat.toml to stdout instead of writing a file
  -h, --help                   Show this help message
  --                           Treat the remaining argument as the output path

When path is omitted without --stdout, writes ./bincompat.toml and refuses to overwrite an existing file unless --force is passed.
All value-taking long options accept both `--flag value` and `--flag=value`.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpTopic {
    Global,
    Scan,
    Check,
    Matrix,
    Diff,
    Exports,
    Tree,
    Init,
    Explain,
    Targets,
    Host,
    Completions,
    Man,
}

impl HelpTopic {
    fn text(self) -> &'static str {
        match self {
            Self::Global => USAGE,
            Self::Scan => SCAN_USAGE,
            Self::Check => CHECK_USAGE,
            Self::Matrix => MATRIX_USAGE,
            Self::Diff => DIFF_USAGE,
            Self::Exports => EXPORTS_USAGE,
            Self::Tree => TREE_USAGE,
            Self::Init => INIT_USAGE,
            Self::Explain => EXPLAIN_USAGE,
            Self::Targets => TARGETS_USAGE,
            Self::Host => HOST_USAGE,
            Self::Completions => COMPLETIONS_USAGE,
            Self::Man => MAN_USAGE,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help(HelpTopic),
    Version,
    Explain {
        rule_id: Option<String>,
        list: bool,
        format: OutputFormat,
        out: Option<PathBuf>,
    },
    Targets {
        format: OutputFormat,
        out: Option<PathBuf>,
    },
    Host {
        sysroot: Option<PathBuf>,
        format: OutputFormat,
        out: Option<PathBuf>,
    },
    Completions {
        shell: Shell,
        out: Option<PathBuf>,
    },
    Man {
        out: Option<PathBuf>,
    },
    Scan {
        paths: Vec<PathBuf>,
        format: OutputFormat,
        out: Option<PathBuf>,
        all_symbols: bool,
        summary: bool,
        recursive: bool,
        excludes: Vec<String>,
    },
    Check {
        paths: Vec<PathBuf>,
        policy: Box<Policy>,
        format: OutputFormat,
        out: Option<PathBuf>,
        quiet: bool,
        all_symbols: bool,
        summary: bool,
        recursive: bool,
        fail_fast: bool,
        excludes: Vec<String>,
        tree: bool,
        tree_options: TreeOptions,
        fail_on_missing: bool,
    },
    Diff {
        baseline: PathBuf,
        candidate: PathBuf,
        format: OutputFormat,
        out: Option<PathBuf>,
        quiet: bool,
        recursive: bool,
        excludes: Vec<String>,
        options: DiffOptions,
    },
    Exports {
        paths: Vec<PathBuf>,
        format: OutputFormat,
        theme: HtmlTheme,
        filter: Option<String>,
        summary: bool,
        out: Option<PathBuf>,
        recursive: bool,
        excludes: Vec<String>,
    },
    Tree {
        path: PathBuf,
        options: TreeOptions,
        fail_on_missing: bool,
        format: OutputFormat,
        out: Option<PathBuf>,
        quiet: bool,
    },
    Matrix {
        paths: Vec<PathBuf>,
        policy: Box<Policy>,
        targets: Vec<MatrixTarget>,
        host_abi: Option<Box<HostAbi>>,
        format: OutputFormat,
        theme: HtmlTheme,
        out: Option<PathBuf>,
        recursive: bool,
        excludes: Vec<String>,
        tree: bool,
        tree_options: TreeOptions,
    },
    Init {
        path: PathBuf,
        target: Option<String>,
        force: bool,
        stdout: bool,
    },
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn emit_output(rendered: &str, out: Option<&Path>) -> Result<()> {
    emit_stream(out, |w| w.write_all(rendered.as_bytes()))
}

fn emit_stream<F>(out: Option<&Path>, write_fn: F) -> Result<()>
where
    F: FnOnce(&mut dyn io::Write) -> io::Result<()>,
{
    match out {
        Some(path) => {
            let file = fs::File::create(path).map_err(|source| BincompatError::WriteIo {
                path: path.to_path_buf(),
                source,
            })?;
            let mut writer = BufWriter::with_capacity(64 * 1024, file);
            write_fn(&mut writer).map_err(|source| BincompatError::WriteIo {
                path: path.to_path_buf(),
                source,
            })?;
            writer.flush().map_err(|source| BincompatError::WriteIo {
                path: path.to_path_buf(),
                source,
            })
        }
        None => {
            let stdout = io::stdout();
            let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
            if let Err(err) = write_fn(&mut writer).and_then(|()| writer.flush()) {
                if err.kind() != io::ErrorKind::BrokenPipe {
                    return Err(BincompatError::WriteIo {
                        path: PathBuf::from("<stdout>"),
                        source: err,
                    });
                }
            }
            Ok(())
        }
    }
}

fn is_existing_dir(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

fn no_elf_targets_error(
    skipped_non_elf: usize,
    excluded: usize,
    recursive: bool,
) -> BincompatError {
    let hint = if recursive {
        ""
    } else {
        "; pass -r/--recursive to descend into subdirectories"
    };
    let excl = if excluded > 0 {
        format!(", excluded {excluded} path(s)")
    } else {
        String::new()
    };
    BincompatError::InvalidArgument(format!(
        "no ELF64 binaries found (skipped {skipped_non_elf} non-ELF file(s){excl}{hint})"
    ))
}

fn batch_worker_count(total: usize) -> usize {
    if total < BATCH_PARALLEL_THRESHOLD {
        return 1;
    }
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(total)
}

fn process_candidates<T, F>(candidates: &[CandidatePath], process_one: F) -> Result<(Vec<T>, usize)>
where
    T: Send,
    F: Fn(&CandidatePath) -> Result<Option<T>> + Sync,
{
    let workers = batch_worker_count(candidates.len());
    if workers <= 1 {
        let mut results = Vec::with_capacity(candidates.len());
        let mut skipped = 0usize;
        for cand in candidates {
            match process_one(cand)? {
                Some(item) => results.push(item),
                None => skipped += 1,
            }
        }
        return Ok((results, skipped));
    }

    struct BatchWorkerOutput<T> {
        items: Vec<(usize, T)>,
        skipped: usize,
        err: Option<(usize, BincompatError)>,
    }

    let next_idx = AtomicUsize::new(0);
    let first_err = AtomicUsize::new(usize::MAX);
    let run_worker = || {
        let mut local_items = Vec::new();
        let mut local_skipped = 0usize;
        let mut local_err: Option<(usize, BincompatError)> = None;
        loop {
            let start = next_idx.fetch_add(BATCH_PARALLEL_CHUNK, Ordering::Relaxed);
            if start >= candidates.len() || start >= first_err.load(Ordering::Relaxed) {
                break;
            }
            let end = (start + BATCH_PARALLEL_CHUNK).min(candidates.len());
            for (idx, cand) in candidates.iter().enumerate().take(end).skip(start) {
                if idx >= first_err.load(Ordering::Relaxed) {
                    break;
                }
                match process_one(cand) {
                    Ok(Some(item)) => local_items.push((idx, item)),
                    Ok(None) => local_skipped += 1,
                    Err(err) => {
                        first_err.fetch_min(idx, Ordering::Relaxed);
                        local_err = Some((idx, err));
                        break;
                    }
                }
            }
        }
        BatchWorkerOutput {
            items: local_items,
            skipped: local_skipped,
            err: local_err,
        }
    };

    let worker_outputs: Vec<BatchWorkerOutput<T>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers - 1);
        for _ in 0..(workers - 1) {
            handles.push(scope.spawn(run_worker));
        }
        let main_output = run_worker();
        let mut outputs = Vec::with_capacity(workers);
        outputs.push(main_output);
        for h in handles {
            outputs.push(h.join().expect("batch worker panicked"));
        }
        outputs
    });

    let mut earliest_err: Option<(usize, BincompatError)> = None;
    let mut skipped_total = 0usize;
    let mut indexed = Vec::with_capacity(candidates.len());
    for output in worker_outputs {
        if let Some((idx, err)) = output.err {
            if earliest_err.as_ref().map(|(e, _)| idx < *e).unwrap_or(true) {
                earliest_err = Some((idx, err));
            }
        }
        skipped_total += output.skipped;
        indexed.extend(output.items);
    }
    if let Some((_, err)) = earliest_err {
        return Err(err);
    }
    indexed.sort_unstable_by_key(|(idx, _)| *idx);
    Ok((
        indexed.into_iter().map(|(_, item)| item).collect(),
        skipped_total,
    ))
}

fn run(args: &[String]) -> Result<u8> {
    match parse_args(args)? {
        Command::Help(topic) => {
            print!("{}", topic.text());
            Ok(0)
        }
        Command::Version => {
            println!("bincompat {VERSION_STR}");
            Ok(0)
        }
        Command::Explain {
            rule_id,
            list,
            format,
            out,
        } => {
            let rendered = if list {
                render_explain_list(format)?
            } else {
                let raw_id = rule_id.as_deref().unwrap_or("");
                let doc = lookup_rule(raw_id).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!(
                        "unknown rule ID '{raw_id}' (expected BC001..BC016, BC101..BC107, or BC201..BC203; run `bincompat explain --list`)"
                    ))
                })?;
                render_explain_rule(format, doc)?
            };
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Targets { format, out } => {
            let rendered = render_targets(format);
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Host {
            sysroot,
            format,
            out,
        } => {
            let host = match sysroot {
                Some(ref dir) => detect_host_from_sysroot(dir, env::consts::ARCH)?,
                None => detect_host()?,
            };
            let rendered = render_host(format, &host)?;
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Completions { shell, out } => {
            let rendered = render_completions(shell);
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Man { out } => {
            let rendered = render_manpage();
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Scan {
            paths,
            format,
            out,
            all_symbols,
            summary,
            recursive,
            excludes,
        } => {
            if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                let path = &paths[0];
                let label = path.display().to_string();
                if summary {
                    let analysis = analyze_file_with_options(
                        path,
                        AnalyzeOptions {
                            include_attributed_symbols: false,
                            include_exports: false,
                        },
                    )?;
                    let fleet = summarize_scan(
                        &[BatchScanEntry {
                            path: label,
                            analysis,
                        }],
                        0,
                        0,
                    );
                    let rendered = render_fleet_summary(format, &fleet)?;
                    emit_output(&rendered, out.as_deref())?;
                    return Ok(0);
                }
                let analysis = analyze_file(path)?;
                let rendered = render_scan_with_options(format, &label, &analysis, all_symbols);
                emit_output(&rendered, out.as_deref())?;
                return Ok(0);
            }

            let collected = collect_candidate_files(
                &paths,
                &DiscoverOptions {
                    recursive,
                    excludes,
                },
            )?;
            let analyze_opts = AnalyzeOptions {
                include_attributed_symbols: !summary
                    && (matches!(format, OutputFormat::Json) || all_symbols),
                include_exports: false,
            };
            let (entries, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                let maybe_analysis = if cand.explicit {
                    Some(analyze_file_with_options(&cand.path, analyze_opts)?)
                } else {
                    try_analyze_elf64_file(&cand.path, analyze_opts)?
                };
                Ok(maybe_analysis.map(|analysis| BatchScanEntry {
                    path: cand.path.display().to_string(),
                    analysis,
                }))
            })?;
            if entries.is_empty() {
                return Err(no_elf_targets_error(
                    skipped_non_elf,
                    collected.excluded,
                    recursive,
                ));
            }
            if summary {
                let fleet = summarize_scan(&entries, skipped_non_elf, collected.excluded);
                let rendered = render_fleet_summary(format, &fleet)?;
                emit_output(&rendered, out.as_deref())?;
                return Ok(0);
            }
            let report_opts = BatchReportOptions {
                skipped_non_elf,
                excluded: collected.excluded,
                all_symbols,
            };
            emit_stream(out.as_deref(), |w| {
                write_batch_scan_with_report_options(w, format, &entries, report_opts)
            })?;
            Ok(0)
        }
        Command::Check {
            paths,
            policy,
            format,
            out,
            quiet,
            all_symbols,
            summary,
            recursive,
            fail_fast,
            excludes,
            tree,
            tree_options,
            fail_on_missing,
        } => {
            if tree {
                let (roots, skipped_non_elf, excluded) =
                    if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                        (vec![paths[0].clone()], 0usize, 0usize)
                    } else {
                        let discovered = discover_targets(
                            &paths,
                            DiscoverOptions {
                                recursive,
                                excludes,
                            },
                        )?;
                        if discovered.elf_files.is_empty() {
                            return Err(no_elf_targets_error(
                                discovered.skipped_non_elf,
                                discovered.excluded,
                                recursive,
                            ));
                        }
                        (
                            discovered.elf_files,
                            discovered.skipped_non_elf,
                            discovered.excluded,
                        )
                    };
                let report = check_dependency_trees(
                    &roots,
                    &policy,
                    &tree_options,
                    fail_on_missing,
                    fail_fast,
                )?;
                if !(quiet && report.passed && out.is_none()) {
                    if summary {
                        let fleet = summarize_tree_check(&report, skipped_non_elf, excluded);
                        let rendered = render_fleet_summary(format, &fleet)?;
                        emit_output(&rendered, out.as_deref())?;
                    } else {
                        let report_opts = BatchReportOptions {
                            skipped_non_elf,
                            excluded,
                            all_symbols,
                        };
                        emit_stream(out.as_deref(), |w| {
                            write_tree_check_with_report_options(
                                w,
                                format,
                                &report,
                                &policy,
                                report_opts,
                            )
                        })?;
                    }
                }
                return Ok(if report.passed { 0 } else { 1 });
            }

            if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                let path = &paths[0];
                let analysis = analyze_file(path)?;
                let label = path.display().to_string();
                let allow_single = policy
                    .exports_baseline
                    .as_ref()
                    .map(|b| !b.is_batch)
                    .unwrap_or(true)
                    && policy
                        .check_baseline
                        .as_ref()
                        .map(|b| !b.is_batch)
                        .unwrap_or(true);
                let (eval, matched_baseline) =
                    policy.evaluate_with_path(Some(&label), &analysis, allow_single);
                if let Some(baseline) = &policy.exports_baseline {
                    if !matched_baseline {
                        return Err(BincompatError::InvalidArgument(format!(
                            "binary '{label}' did not match any entry in exports baseline '{}' (SONAME: {}; baseline contains: {})",
                            baseline.source,
                            analysis.soname.as_deref().unwrap_or("(none)"),
                            baseline.describe_entries()
                        )));
                    }
                }
                if !(quiet && eval.passed && out.is_none()) {
                    let rendered = if summary {
                        let fleet = summarize_check(
                            &[BatchCheckEntry {
                                path: label,
                                analysis,
                                evaluation: eval.clone(),
                            }],
                            0,
                            0,
                        );
                        render_fleet_summary(format, &fleet)?
                    } else {
                        render_check_with_options(
                            format,
                            &label,
                            &analysis,
                            &policy,
                            &eval,
                            all_symbols,
                        )
                    };
                    emit_output(&rendered, out.as_deref())?;
                }
                return Ok(if eval.passed { 0 } else { 1 });
            }

            let keep_requirements = matches!(format, OutputFormat::Json);
            let need_exports = policy.exports_baseline.is_some();
            let (entries, skipped_non_elf, excluded, all_passed) = if fail_fast {
                let discovered = discover_targets(
                    &paths,
                    DiscoverOptions {
                        recursive,
                        excludes,
                    },
                )?;
                if discovered.elf_files.is_empty() {
                    return Err(no_elf_targets_error(
                        discovered.skipped_non_elf,
                        discovered.excluded,
                        recursive,
                    ));
                }
                let mut entries = Vec::with_capacity(discovered.elf_files.len());
                let mut all_passed = true;
                let mut matched_baseline_any = false;
                let mut stopped_early = false;
                for path in discovered.elf_files {
                    let mut analysis = analyze_file_with_options(
                        &path,
                        AnalyzeOptions {
                            include_attributed_symbols: true,
                            include_exports: need_exports,
                        },
                    )?;
                    let label = path.display().to_string();
                    let (evaluation, matched) =
                        policy.evaluate_with_path(Some(&label), &analysis, false);
                    if matched {
                        matched_baseline_any = true;
                    }
                    let passed = evaluation.passed;
                    if !keep_requirements {
                        analysis.requirements = Vec::new();
                    }
                    entries.push(BatchCheckEntry {
                        path: label,
                        analysis,
                        evaluation,
                    });
                    if !passed {
                        all_passed = false;
                        stopped_early = true;
                        break;
                    }
                }
                if let Some(baseline) = &policy.exports_baseline {
                    if !matched_baseline_any && !stopped_early {
                        return Err(BincompatError::InvalidArgument(format!(
                            "no checked binary matched any entry in exports baseline '{}' (expected SONAME or filename match; baseline contains: {})",
                            baseline.source,
                            baseline.describe_entries()
                        )));
                    }
                }
                (
                    entries,
                    discovered.skipped_non_elf,
                    discovered.excluded,
                    all_passed,
                )
            } else {
                let collected = collect_candidate_files(
                    &paths,
                    &DiscoverOptions {
                        recursive,
                        excludes,
                    },
                )?;
                let check_opts = AnalyzeOptions {
                    include_attributed_symbols: true,
                    include_exports: need_exports,
                };
                let matched_baseline_count = AtomicUsize::new(0);
                let (entries, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                    let maybe_analysis = if cand.explicit {
                        Some(analyze_file_with_options(&cand.path, check_opts)?)
                    } else {
                        try_analyze_elf64_file(&cand.path, check_opts)?
                    };
                    Ok(maybe_analysis.map(|mut analysis| {
                        let label = cand.path.display().to_string();
                        let (evaluation, matched) =
                            policy.evaluate_with_path(Some(&label), &analysis, false);
                        if matched {
                            matched_baseline_count.fetch_add(1, Ordering::Relaxed);
                        }
                        if !keep_requirements {
                            analysis.requirements = Vec::new();
                        }
                        BatchCheckEntry {
                            path: label,
                            analysis,
                            evaluation,
                        }
                    }))
                })?;
                if entries.is_empty() {
                    return Err(no_elf_targets_error(
                        skipped_non_elf,
                        collected.excluded,
                        recursive,
                    ));
                }
                if let Some(baseline) = &policy.exports_baseline {
                    if matched_baseline_count.load(Ordering::Relaxed) == 0 {
                        return Err(BincompatError::InvalidArgument(format!(
                            "no checked binary matched any entry in exports baseline '{}' (expected SONAME or filename match; baseline contains: {})",
                            baseline.source,
                            baseline.describe_entries()
                        )));
                    }
                }
                let all_passed = entries.iter().all(|e| e.evaluation.passed);
                (entries, skipped_non_elf, collected.excluded, all_passed)
            };
            if !(quiet && all_passed && out.is_none()) {
                if summary {
                    let fleet = summarize_check(&entries, skipped_non_elf, excluded);
                    let rendered = render_fleet_summary(format, &fleet)?;
                    emit_output(&rendered, out.as_deref())?;
                } else {
                    let report_opts = BatchReportOptions {
                        skipped_non_elf,
                        excluded,
                        all_symbols,
                    };
                    emit_stream(out.as_deref(), |w| {
                        write_batch_check_with_report_options(
                            w,
                            format,
                            &entries,
                            &policy,
                            report_opts,
                        )
                    })?;
                }
            }
            Ok(if all_passed { 0 } else { 1 })
        }
        Command::Diff {
            baseline,
            candidate,
            format,
            out,
            quiet,
            recursive,
            excludes,
            options,
        } => {
            let base_input = classify_diff_input(&baseline)?;
            let cand_input = classify_diff_input(&candidate)?;
            let discover_opts = DiscoverOptions {
                recursive,
                excludes: excludes.clone(),
            };
            match (base_input, cand_input) {
                (DiffInput::Dir(b_dir), DiffInput::Dir(c_dir)) => {
                    let report = diff_directories(&b_dir, &c_dir, discover_opts, options)?;
                    if !(quiet && report.passed && out.is_none()) {
                        let rendered = render_batch_diff(format, &report);
                        emit_output(&rendered, out.as_deref())?;
                    }
                    Ok(if report.passed { 0 } else { 1 })
                }
                (
                    DiffInput::BatchSnapshot {
                        label,
                        entries,
                        skipped_non_elf,
                        excluded,
                        exports_only,
                    },
                    DiffInput::Dir(c_dir),
                ) => {
                    let report = diff_snapshot_and_directory_with_mode(
                        &label,
                        &entries,
                        skipped_non_elf,
                        excluded,
                        &c_dir,
                        discover_opts,
                        options,
                        exports_only,
                    )?;
                    if !(quiet && report.passed && out.is_none()) {
                        let rendered = render_batch_diff(format, &report);
                        emit_output(&rendered, out.as_deref())?;
                    }
                    Ok(if report.passed { 0 } else { 1 })
                }
                (
                    DiffInput::Dir(b_dir),
                    DiffInput::BatchSnapshot {
                        label,
                        entries,
                        skipped_non_elf,
                        excluded,
                        exports_only,
                    },
                ) => {
                    let report = diff_directory_and_snapshot_with_mode(
                        &b_dir,
                        &label,
                        &entries,
                        skipped_non_elf,
                        excluded,
                        discover_opts,
                        options,
                        exports_only,
                    )?;
                    if !(quiet && report.passed && out.is_none()) {
                        let rendered = render_batch_diff(format, &report);
                        emit_output(&rendered, out.as_deref())?;
                    }
                    Ok(if report.passed { 0 } else { 1 })
                }
                (
                    DiffInput::BatchSnapshot {
                        label: b_label,
                        entries: b_entries,
                        skipped_non_elf: b_skipped,
                        excluded: b_excluded,
                        exports_only: b_exports_only,
                    },
                    DiffInput::BatchSnapshot {
                        label: c_label,
                        entries: c_entries,
                        skipped_non_elf: c_skipped,
                        excluded: c_excluded,
                        exports_only: c_exports_only,
                    },
                ) => {
                    let report = diff_snapshots_with_mode(
                        &b_label,
                        &b_entries,
                        b_skipped,
                        b_excluded,
                        &c_label,
                        &c_entries,
                        c_skipped,
                        c_excluded,
                        &excludes,
                        options,
                        b_exports_only || c_exports_only,
                    )?;
                    if !(quiet && report.passed && out.is_none()) {
                        let rendered = render_batch_diff(format, &report);
                        emit_output(&rendered, out.as_deref())?;
                    }
                    Ok(if report.passed { 0 } else { 1 })
                }
                (DiffInput::Dir(_), DiffInput::SingleElf(_) | DiffInput::SingleSnapshot { .. })
                | (DiffInput::SingleElf(_) | DiffInput::SingleSnapshot { .. }, DiffInput::Dir(_)) => {
                    Err(BincompatError::InvalidArgument(
                        "cannot diff a directory against a single file (pass two files/single snapshots or two directories/batch snapshots)"
                            .to_string(),
                    ))
                }
                (
                    DiffInput::BatchSnapshot { .. },
                    DiffInput::SingleElf(_) | DiffInput::SingleSnapshot { .. },
                )
                | (
                    DiffInput::SingleElf(_) | DiffInput::SingleSnapshot { .. },
                    DiffInput::BatchSnapshot { .. },
                ) => Err(BincompatError::InvalidArgument(
                    "cannot diff a batch JSON snapshot against a single binary (pass a directory or batch snapshot for both sides)"
                        .to_string(),
                )),
                (base_single, cand_single) => {
                    let (base_label, base_analysis, base_exports_only) = match base_single {
                        DiffInput::SingleElf(path) => {
                            let analysis = analyze_file(&path)?;
                            (path.display().to_string(), analysis, false)
                        }
                        DiffInput::SingleSnapshot {
                            label,
                            analysis,
                            exports_only,
                        } => (label, *analysis, exports_only),
                        _ => unreachable!(),
                    };
                    let (cand_label, cand_analysis, cand_exports_only) = match cand_single {
                        DiffInput::SingleElf(path) => {
                            let analysis = analyze_file(&path)?;
                            (path.display().to_string(), analysis, false)
                        }
                        DiffInput::SingleSnapshot {
                            label,
                            analysis,
                            exports_only,
                        } => (label, *analysis, exports_only),
                        _ => unreachable!(),
                    };
                    let diff = if base_exports_only || cand_exports_only {
                        diff_exported_abi_only(&base_analysis, &cand_analysis, options)
                    } else {
                        diff_analyses_with_options(&base_analysis, &cand_analysis, options)
                    };
                    if !(quiet && diff.passed && out.is_none()) {
                        let rendered = render_diff(format, &base_label, &cand_label, &diff);
                        emit_output(&rendered, out.as_deref())?;
                    }
                    Ok(if diff.passed { 0 } else { 1 })
                }
            }
        }
        Command::Exports {
            paths,
            format,
            theme,
            filter,
            summary,
            out,
            recursive,
            excludes,
        } => {
            if summary {
                let filter_ref = filter.as_deref();
                if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                    let path = &paths[0];
                    let analysis = analyze_file_for_exports(path, false)?;
                    let mut acc = ExportsSummaryAccumulator::new(filter_ref);
                    acc.add_analysis(&analysis);
                    let report = acc.finish(0, 0);
                    let rendered = render_exports_summary(format, &report)?;
                    emit_output(&rendered, out.as_deref())?;
                    return Ok(0);
                }

                let collected = collect_candidate_files(
                    &paths,
                    &DiscoverOptions {
                        recursive,
                        excludes,
                    },
                )?;
                let (partials, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                    let maybe_analysis = if cand.explicit {
                        Some(analyze_file_for_exports(&cand.path, false)?)
                    } else {
                        try_analyze_elf64_file_for_exports(&cand.path, false)?
                    };
                    match maybe_analysis {
                        Some(analysis) => {
                            let mut acc = ExportsSummaryAccumulator::new(filter_ref);
                            acc.add_analysis(&analysis);
                            Ok(Some(acc))
                        }
                        None => Ok(None),
                    }
                })?;
                if partials.is_empty() {
                    return Err(no_elf_targets_error(
                        skipped_non_elf,
                        collected.excluded,
                        recursive,
                    ));
                }
                let mut merged = ExportsSummaryAccumulator::new(filter_ref);
                for part in partials {
                    merged.merge(part);
                }
                let report = merged.finish(skipped_non_elf, collected.excluded);
                let rendered = render_exports_summary(format, &report)?;
                emit_output(&rendered, out.as_deref())?;
                return Ok(0);
            }

            let need_hardening = matches!(format, OutputFormat::Json);
            let report_opts = ExportReportOptions {
                filter: filter.as_deref(),
                theme,
            };
            if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                let path = &paths[0];
                let analysis = analyze_file_for_exports(path, need_hardening)?;
                let rendered =
                    render_exports(format, &path.display().to_string(), &analysis, report_opts)?;
                emit_output(&rendered, out.as_deref())?;
                return Ok(0);
            }

            let collected = collect_candidate_files(
                &paths,
                &DiscoverOptions {
                    recursive,
                    excludes,
                },
            )?;
            if matches!(
                format,
                OutputFormat::Text
                    | OutputFormat::Json
                    | OutputFormat::Markdown
                    | OutputFormat::Csv
            ) {
                let filter_ref = filter.as_deref();
                let (chunks, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                    let maybe_analysis = if cand.explicit {
                        Some(analyze_file_for_exports(&cand.path, need_hardening)?)
                    } else {
                        try_analyze_elf64_file_for_exports(&cand.path, need_hardening)?
                    };
                    match maybe_analysis {
                        Some(analysis) => {
                            let label = cand.path.display().to_string();
                            let chunk = format_export_chunk(format, &label, &analysis, filter_ref)?;
                            Ok(Some(chunk))
                        }
                        None => Ok(None),
                    }
                })?;
                if chunks.is_empty() {
                    return Err(no_elf_targets_error(
                        skipped_non_elf,
                        collected.excluded,
                        recursive,
                    ));
                }
                emit_stream(out.as_deref(), |w| {
                    write_formatted_export_chunks(
                        w,
                        format,
                        &chunks,
                        skipped_non_elf,
                        collected.excluded,
                        filter_ref,
                    )
                })?;
                return Ok(0);
            }

            let (entries, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                let maybe_analysis = if cand.explicit {
                    Some(analyze_file_for_exports(&cand.path, need_hardening)?)
                } else {
                    try_analyze_elf64_file_for_exports(&cand.path, need_hardening)?
                };
                Ok(maybe_analysis.map(|analysis| BatchExportEntry {
                    path: cand.path.display().to_string(),
                    analysis,
                }))
            })?;
            if entries.is_empty() {
                return Err(no_elf_targets_error(
                    skipped_non_elf,
                    collected.excluded,
                    recursive,
                ));
            }
            let rendered = render_batch_exports(
                format,
                &entries,
                skipped_non_elf,
                collected.excluded,
                report_opts,
            )?;
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Tree {
            path,
            options,
            fail_on_missing,
            format,
            out,
            quiet,
        } => {
            let tree = resolve_dependency_tree(&path, &options)?;
            let missing = tree.summary.missing_count > 0;
            let passed = !(fail_on_missing && missing);
            if !(quiet && !missing && out.is_none()) {
                let rendered = render_tree(format, &tree)?;
                emit_output(&rendered, out.as_deref())?;
            }
            Ok(if passed { 0 } else { 1 })
        }
        Command::Matrix {
            paths,
            policy,
            targets,
            host_abi,
            format,
            theme,
            out,
            recursive,
            excludes,
            tree,
            tree_options,
        } => {
            let (analyzed, metadata) = if tree {
                let (roots, skipped_non_elf, excluded) =
                    if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                        (vec![paths[0].clone()], 0usize, 0usize)
                    } else {
                        let discovered = discover_targets(
                            &paths,
                            DiscoverOptions {
                                recursive,
                                excludes,
                            },
                        )?;
                        if discovered.elf_files.is_empty() {
                            return Err(no_elf_targets_error(
                                discovered.skipped_non_elf,
                                discovered.excluded,
                                recursive,
                            ));
                        }
                        (
                            discovered.elf_files,
                            discovered.skipped_non_elf,
                            discovered.excluded,
                        )
                    };
                let collected = collect_dependency_tree_analyses(&roots, &tree_options)?;
                (
                    collected.entries,
                    MatrixMetadata {
                        skipped_non_elf,
                        excluded,
                        tree_mode: true,
                        missing_libraries: collected.missing_libraries,
                        cycle_count: collected.cycle_count,
                        depth_limited_count: collected.depth_limited_count,
                    },
                )
            } else if paths.len() == 1 && !recursive && !is_existing_dir(&paths[0]) {
                let path = &paths[0];
                let analysis = analyze_file_with_options(
                    path,
                    AnalyzeOptions {
                        include_attributed_symbols: true,
                        include_exports: false,
                    },
                )?;
                (
                    vec![(path.display().to_string(), analysis)],
                    MatrixMetadata::default(),
                )
            } else {
                let collected = collect_candidate_files(
                    &paths,
                    &DiscoverOptions {
                        recursive,
                        excludes,
                    },
                )?;
                let matrix_opts = AnalyzeOptions {
                    include_attributed_symbols: true,
                    include_exports: false,
                };
                let (entries, skipped_non_elf) = process_candidates(&collected.files, |cand| {
                    let maybe_analysis = if cand.explicit {
                        Some(analyze_file_with_options(&cand.path, matrix_opts)?)
                    } else {
                        try_analyze_elf64_file(&cand.path, matrix_opts)?
                    };
                    Ok(maybe_analysis.map(|analysis| (cand.path.display().to_string(), analysis)))
                })?;
                if entries.is_empty() {
                    return Err(no_elf_targets_error(
                        skipped_non_elf,
                        collected.excluded,
                        recursive,
                    ));
                }
                (
                    entries,
                    MatrixMetadata {
                        skipped_non_elf,
                        excluded: collected.excluded,
                        ..MatrixMetadata::default()
                    },
                )
            };

            let report = evaluate_matrix_with_host(
                &analyzed,
                &policy,
                &targets,
                host_abi.as_deref(),
                metadata,
            );
            drop(analyzed);
            let rendered = render_matrix(format, &report, MatrixRenderOptions { theme })?;
            emit_output(&rendered, out.as_deref())?;
            Ok(0)
        }
        Command::Init {
            path,
            target,
            force,
            stdout,
        } => {
            let rendered = render_starter_config(target.as_deref())?;
            if stdout {
                emit_output(&rendered, None)?;
                return Ok(0);
            }
            if force {
                fs::write(&path, rendered.as_bytes()).map_err(|source| {
                    BincompatError::WriteIo {
                        path: path.clone(),
                        source,
                    }
                })?;
            } else {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|source| {
                        if source.kind() == io::ErrorKind::AlreadyExists {
                            BincompatError::InvalidArgument(format!(
                                "refusing to overwrite existing config '{}' (pass --force to overwrite or --stdout to preview)",
                                path.display()
                            ))
                        } else {
                            BincompatError::WriteIo {
                                path: path.clone(),
                                source,
                            }
                        }
                    })?;
                file.write_all(rendered.as_bytes())
                    .map_err(|source| BincompatError::WriteIo {
                        path: path.clone(),
                        source,
                    })?;
            }
            let effective_target = target
                .as_deref()
                .map(|raw| {
                    if bincompat::is_musl_target_spec(raw) {
                        "alpine"
                    } else if let Some(b) = bincompat::lookup_distro(raw) {
                        b.id
                    } else {
                        raw
                    }
                })
                .unwrap_or(DEFAULT_INIT_TARGET);
            println!(
                "wrote starter config to {} (target = \"{}\")",
                path.display(),
                effective_target
            );
            Ok(0)
        }
    }
}

enum DiffInput {
    Dir(PathBuf),
    SingleElf(PathBuf),
    SingleSnapshot {
        label: String,
        analysis: Box<BinaryAnalysis>,
        exports_only: bool,
    },
    BatchSnapshot {
        label: String,
        entries: Vec<SnapshotEntry>,
        skipped_non_elf: usize,
        excluded: usize,
        exports_only: bool,
    },
}

fn classify_diff_input(path: &Path) -> Result<DiffInput> {
    let meta = fs::metadata(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.is_dir() {
        return Ok(DiffInput::Dir(path.to_path_buf()));
    }
    if is_json_snapshot_file(path)? {
        let label = path.display().to_string();
        let (snapshot, kind) = load_scan_snapshot_with_kind(path)?;
        let exports_only = kind == SnapshotKind::ExportsOnly;
        return match snapshot {
            ScanSnapshot::Single { analysis, .. } => Ok(DiffInput::SingleSnapshot {
                label,
                analysis,
                exports_only,
            }),
            ScanSnapshot::Batch {
                entries,
                skipped_non_elf,
                excluded,
            } => Ok(DiffInput::BatchSnapshot {
                label,
                entries,
                skipped_non_elf,
                excluded,
                exports_only,
            }),
        };
    }
    Ok(DiffInput::SingleElf(path.to_path_buf()))
}

fn parse_args(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        return Err(BincompatError::InvalidArgument(
            "missing subcommand (expected 'scan', 'check', 'matrix', 'diff', 'exports', 'tree', 'init', 'explain', 'targets', 'host', 'completions', or 'man'; run --help for usage)"
                .to_string(),
        ));
    }

    match args[0].as_str() {
        "-h" | "--help" => Ok(Command::Help(HelpTopic::Global)),
        "help" => parse_help_args(&args[1..]),
        "-V" | "--version" => Ok(Command::Version),
        "explain" => parse_explain_args(&args[1..]),
        "targets" => parse_targets_args(&args[1..]),
        "host" => parse_host_args(&args[1..]),
        "completions" => parse_completions_args(&args[1..]),
        "man" => parse_man_args(&args[1..]),
        "scan" => parse_scan_args(&args[1..]),
        "check" => parse_check_args(&args[1..]),
        "matrix" => parse_matrix_args(&args[1..]),
        "diff" => parse_diff_args(&args[1..]),
        "exports" => parse_exports_args(&args[1..]),
        "tree" => parse_tree_args(&args[1..]),
        "init" => parse_init_args(&args[1..]),
        other => Err(BincompatError::InvalidArgument(format!(
            "unknown subcommand '{other}' (expected 'scan', 'check', 'matrix', 'diff', 'exports', 'tree', 'init', 'explain', 'targets', 'host', 'completions', or 'man')"
        ))),
    }
}

fn parse_help_args(args: &[String]) -> Result<Command> {
    let Some(first) = args.first() else {
        return Ok(Command::Help(HelpTopic::Global));
    };
    let topic = match first.as_str() {
        "scan" => HelpTopic::Scan,
        "check" => HelpTopic::Check,
        "matrix" => HelpTopic::Matrix,
        "diff" => HelpTopic::Diff,
        "exports" => HelpTopic::Exports,
        "tree" => HelpTopic::Tree,
        "init" => HelpTopic::Init,
        "explain" => HelpTopic::Explain,
        "targets" => HelpTopic::Targets,
        "host" => HelpTopic::Host,
        "completions" => HelpTopic::Completions,
        "man" => HelpTopic::Man,
        other => {
            return Err(BincompatError::InvalidArgument(format!(
                "unknown subcommand '{other}' (expected 'scan', 'check', 'matrix', 'diff', 'exports', 'tree', 'init', 'explain', 'targets', 'host', 'completions', or 'man')"
            )));
        }
    };
    Ok(Command::Help(topic))
}

fn parse_exports_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Exports));
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let mut format = OutputFormat::Text;
    let mut raw_format: Option<String> = None;
    let mut theme = HtmlTheme::Auto;
    let mut filter: Option<String> = None;
    let mut summary = false;
    let mut out: Option<PathBuf> = None;
    let mut recursive = false;
    let mut excludes: Vec<String> = Vec::new();
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            paths.push(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Exports));
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--exclude" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exclude", inline, "glob pattern")?;
                excludes.push(raw.to_string());
            }
            "--filter" => {
                let raw = take_non_empty_value(args, &mut idx, "--filter", inline, "glob pattern")?;
                filter = Some(raw.to_string());
            }
            "--summary" => {
                reject_inline_value(flag, inline)?;
                summary = true;
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                raw_format = Some(raw.to_string());
            }
            "--theme" => {
                let raw = take_value(args, &mut idx, "--theme", inline)?;
                theme = HtmlTheme::parse(raw)?;
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                paths.push(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    if summary {
        if !matches!(
            format,
            OutputFormat::Text | OutputFormat::Json | OutputFormat::Markdown | OutputFormat::Csv
        ) {
            let label = raw_format.as_deref().unwrap_or(format.as_str());
            return Err(BincompatError::InvalidArgument(format!(
                "exports --summary does not support --format {label} (expected text, json, markdown, or csv)"
            )));
        }
    } else if !matches!(
        format,
        OutputFormat::Text
            | OutputFormat::Json
            | OutputFormat::Markdown
            | OutputFormat::Html
            | OutputFormat::Csv
    ) {
        let label = raw_format.as_deref().unwrap_or(format.as_str());
        return Err(BincompatError::InvalidArgument(format!(
            "exports does not support --format {label} (expected text, json, markdown, html, or csv)"
        )));
    }

    if paths.is_empty() {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat exports <path>... [-r|--recursive] [--exclude <GLOB>] [--filter <GLOB>] [--summary] [--format text|json|html|csv|markdown] [--theme auto|dark|light] [--out <FILE>]"
                .to_string(),
        ));
    }

    Ok(Command::Exports {
        paths,
        format,
        theme,
        filter,
        summary,
        out,
        recursive,
        excludes,
    })
}

fn parse_tree_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Tree));
    }

    let mut path: Option<PathBuf> = None;
    let mut options = TreeOptions::default();
    let mut fail_on_missing = false;
    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            if path.is_some() {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected extra positional argument '{arg}' for tree"
                )));
            }
            path = Some(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Tree));
            }
            "-L" | "--search-path" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "dir")?;
                options.search_paths.push(PathBuf::from(raw));
            }
            other if other.starts_with("-L") && other.len() > 2 => {
                options.search_paths.push(PathBuf::from(&other[2..]));
            }
            "--sysroot" => {
                let raw = take_non_empty_value(args, &mut idx, "--sysroot", inline, "dir")?;
                options.sysroot = Some(PathBuf::from(raw));
            }
            "--use-env" => {
                reject_inline_value(flag, inline)?;
                options.use_env = true;
            }
            "--no-default-paths" => {
                reject_inline_value(flag, inline)?;
                options.no_default_paths = true;
            }
            "--max-depth" => {
                let raw = take_value(args, &mut idx, "--max-depth", inline)?;
                let depth = raw.parse::<usize>().map_err(|_| {
                    BincompatError::InvalidArgument(format!(
                        "invalid --max-depth '{raw}' (expected a positive integer)"
                    ))
                })?;
                if depth == 0 {
                    return Err(BincompatError::InvalidArgument(
                        "--max-depth must be at least 1".to_string(),
                    ));
                }
                options.max_depth = depth;
            }
            "--fail-on-missing" => {
                reject_inline_value(flag, inline)?;
                fail_on_missing = true;
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if !matches!(
                    format,
                    OutputFormat::Text
                        | OutputFormat::Json
                        | OutputFormat::Markdown
                        | OutputFormat::Html
                        | OutputFormat::Dot
                        | OutputFormat::Csv
                        | OutputFormat::CycloneDx
                ) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "tree does not support --format {raw} (expected text, json, markdown, html, dot, csv, or cyclonedx)"
                    )));
                }
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                if path.is_some() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unexpected extra positional argument '{positional}' for tree"
                    )));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let Some(path) = path else {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat tree <binary> [--search-path <DIR>] [--sysroot <DIR>] [--use-env] [--no-default-paths] [--max-depth <N>] [--fail-on-missing] [--format text|json|markdown|html|dot|csv|cyclonedx] [--out <FILE>] [--quiet]"
                .to_string(),
        ));
    };

    Ok(Command::Tree {
        path,
        options,
        fail_on_missing,
        format,
        out,
        quiet,
    })
}

fn parse_explain_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Explain));
    }

    let mut rule_id: Option<String> = None;
    let mut list = false;
    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            if rule_id.is_some() {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected extra positional argument '{arg}' for explain"
                )));
            }
            rule_id = Some(arg.to_string());
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Explain));
            }
            "--list" => {
                reject_inline_value(flag, inline)?;
                list = true;
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if !matches!(
                    format,
                    OutputFormat::Text
                        | OutputFormat::Json
                        | OutputFormat::Markdown
                        | OutputFormat::Csv
                ) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "explain does not support --format {raw} (expected text, json, markdown, or csv)"
                    )));
                }
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                if rule_id.is_some() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unexpected extra positional argument '{positional}' for explain"
                    )));
                }
                rule_id = Some(positional.to_string());
            }
        }
        idx += 1;
    }

    if list && rule_id.is_some() {
        return Err(BincompatError::InvalidArgument(
            "cannot pass both --list and a RULE_ID to explain".to_string(),
        ));
    }
    if !list && rule_id.is_none() {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat explain <RULE_ID|--list> [--format text|json|markdown|csv] [--out <FILE>]"
                .to_string(),
        ));
    }

    Ok(Command::Explain {
        rule_id,
        list,
        format,
        out,
    })
}

fn has_help_flag_before_sentinel(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "-h" || arg == "--help")
}

fn split_long_option(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((flag, val)) = arg.split_once('=') {
            return (flag, Some(val));
        }
    }
    (arg, None)
}

fn take_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&'a str>,
) -> Result<&'a str> {
    if let Some(val) = inline {
        Ok(val)
    } else {
        *idx += 1;
        args.get(*idx).map(String::as_str).ok_or_else(|| {
            BincompatError::InvalidArgument(format!("option '{flag}' requires a value"))
        })
    }
}

fn take_non_empty_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&'a str>,
    noun: &str,
) -> Result<&'a str> {
    let raw = take_value(args, idx, flag, inline)?;
    if raw.is_empty() {
        return Err(BincompatError::InvalidArgument(format!(
            "{flag} requires a non-empty {noun}"
        )));
    }
    Ok(raw)
}

fn reject_inline_value(flag: &str, inline: Option<&str>) -> Result<()> {
    if inline.is_some() {
        return Err(BincompatError::InvalidArgument(format!(
            "option '{flag}' does not take a value"
        )));
    }
    Ok(())
}

fn parse_targets_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Targets));
    }

    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            return Err(BincompatError::InvalidArgument(format!(
                "unexpected positional argument '{arg}' for targets"
            )));
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Targets));
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if matches!(
                    format,
                    OutputFormat::Sarif
                        | OutputFormat::Junit
                        | OutputFormat::Dot
                        | OutputFormat::CycloneDx
                ) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "targets does not support --format {raw} (expected text, json, markdown, github, html, or csv)"
                    )));
                }
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected positional argument '{positional}' for targets"
                )));
            }
        }
        idx += 1;
    }

    Ok(Command::Targets { format, out })
}

fn parse_host_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Host));
    }

    let mut sysroot: Option<PathBuf> = None;
    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            return Err(BincompatError::InvalidArgument(format!(
                "unexpected positional argument '{arg}' for host"
            )));
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Host));
            }
            "--sysroot" => {
                let raw = take_non_empty_value(args, &mut idx, "--sysroot", inline, "directory")?;
                sysroot = Some(PathBuf::from(raw));
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if !matches!(
                    format,
                    OutputFormat::Text
                        | OutputFormat::Json
                        | OutputFormat::Markdown
                        | OutputFormat::Toml
                        | OutputFormat::Csv
                ) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "host does not support --format {raw} (expected text, json, markdown, toml, or csv)"
                    )));
                }
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected positional argument '{positional}' for host"
                )));
            }
        }
        idx += 1;
    }

    Ok(Command::Host {
        sysroot,
        format,
        out,
    })
}

fn parse_completions_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Completions));
    }

    let mut shell: Option<Shell> = None;
    let mut out: Option<PathBuf> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            if shell.is_some() {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected extra positional argument '{arg}' for completions"
                )));
            }
            shell = Some(Shell::parse(arg)?);
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Completions));
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                if shell.is_some() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unexpected extra positional argument '{positional}' for completions"
                    )));
                }
                shell = Some(Shell::parse(positional)?);
            }
        }
        idx += 1;
    }

    let shell = shell.ok_or_else(|| {
        BincompatError::InvalidArgument(
            "usage: bincompat completions <bash|zsh|fish> [--out <FILE>]".to_string(),
        )
    })?;
    Ok(Command::Completions { shell, out })
}

fn parse_man_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Man));
    }

    let mut out: Option<PathBuf> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            return Err(BincompatError::InvalidArgument(format!(
                "unexpected positional argument '{arg}' for man"
            )));
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Man));
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected positional argument '{positional}' for man"
                )));
            }
        }
        idx += 1;
    }

    Ok(Command::Man { out })
}

fn parse_scan_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Scan));
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let mut format = OutputFormat::Text;
    let mut raw_format: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut all_symbols = false;
    let mut summary = false;
    let mut recursive = false;
    let mut excludes: Vec<String> = Vec::new();
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            paths.push(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Scan));
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                raw_format = Some(raw.to_string());
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            "--all-symbols" => {
                reject_inline_value(flag, inline)?;
                all_symbols = true;
            }
            "--summary" => {
                reject_inline_value(flag, inline)?;
                summary = true;
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--exclude" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exclude", inline, "glob pattern")?;
                excludes.push(raw.to_string());
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                paths.push(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    if summary {
        if !matches!(
            format,
            OutputFormat::Text | OutputFormat::Json | OutputFormat::Markdown | OutputFormat::Csv
        ) {
            let label = raw_format.as_deref().unwrap_or(format.as_str());
            return Err(BincompatError::InvalidArgument(format!(
                "scan --summary does not support --format {label} (expected text, json, markdown, or csv)"
            )));
        }
    } else if matches!(format, OutputFormat::Dot | OutputFormat::Toml) {
        let label = raw_format.as_deref().unwrap_or(format.as_str());
        return Err(BincompatError::InvalidArgument(format!(
            "scan does not support --format {label} (expected text, json, markdown, sarif, github, html, junit, csv, or cyclonedx)"
        )));
    }

    if paths.is_empty() {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat scan <path>... [-r|--recursive] [--exclude <GLOB>] [--summary] [--format text|json|markdown|sarif|github|html|junit|csv|cyclonedx] [--out <FILE>] [--all-symbols]"
                .to_string(),
        ));
    }
    Ok(Command::Scan {
        paths,
        format,
        out,
        all_symbols,
        summary,
        recursive,
        excludes,
    })
}

fn parse_diff_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Diff));
    }

    let mut baseline: Option<PathBuf> = None;
    let mut candidate: Option<PathBuf> = None;
    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut recursive = false;
    let mut excludes: Vec<String> = Vec::new();
    let mut options = DiffOptions::default();
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            if baseline.is_none() {
                baseline = Some(PathBuf::from(arg));
            } else if candidate.is_none() {
                candidate = Some(PathBuf::from(arg));
            } else {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected extra positional argument '{arg}'"
                )));
            }
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Diff));
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if matches!(format, OutputFormat::Dot | OutputFormat::CycloneDx) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "diff does not support --format {raw} (expected text, json, markdown, sarif, github, html, junit, or csv)"
                    )));
                }
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--exclude" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exclude", inline, "glob pattern")?;
                excludes.push(raw.to_string());
            }
            "--ignore-needed" => {
                reject_inline_value(flag, inline)?;
                options.ignore_needed = true;
            }
            "--ignore-rpath" => {
                reject_inline_value(flag, inline)?;
                options.ignore_rpath = true;
            }
            "--ignore-interp" => {
                reject_inline_value(flag, inline)?;
                options.ignore_interp = true;
            }
            "--ignore-hardening" => {
                reject_inline_value(flag, inline)?;
                options.ignore_hardening = true;
            }
            "--check-exports" => {
                reject_inline_value(flag, inline)?;
                options.check_exports = true;
            }
            "--ignore-exports" => {
                reject_inline_value(flag, inline)?;
                options.ignore_exports = true;
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                if baseline.is_none() {
                    baseline = Some(PathBuf::from(positional));
                } else if candidate.is_none() {
                    candidate = Some(PathBuf::from(positional));
                } else {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unexpected extra positional argument '{positional}'"
                    )));
                }
            }
        }
        idx += 1;
    }

    let (Some(baseline), Some(candidate)) = (baseline, candidate) else {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat diff <baseline> <candidate> [-r|--recursive] [--exclude <GLOB>] [--ignore-needed] [--ignore-rpath] [--ignore-interp] [--ignore-hardening] [--format text|json|markdown|sarif|github|html] [--out <FILE>] [--quiet]"
                .to_string(),
        ));
    };
    Ok(Command::Diff {
        baseline,
        candidate,
        format,
        out,
        quiet,
        recursive,
        excludes,
        options,
    })
}

#[derive(Default)]
struct CliPolicyOverrides {
    targets: Vec<String>,
    explicit_max_versions: Vec<(String, Version)>,
    forbid_abi_tags: Vec<String>,
    forbid_needed: Vec<String>,
    allow_needed: Vec<String>,
    ignore_weak_symbols: bool,
    allow_symbols: Vec<String>,
    excludes: Vec<String>,
    forbid_rpath: bool,
    forbid_textrel: bool,
    require_pie: bool,
    min_relro: Option<RelroStatus>,
    require_nx: bool,
    require_canary: bool,
    require_fortify: bool,
    require_cet: bool,
    require_bti: bool,
    require_pac: bool,
    max_x86_isa: Option<u8>,
    require_hardening: bool,
    baseline: Option<PathBuf>,
    exports_baseline: Option<PathBuf>,
}

fn parse_check_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Check));
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut cli = CliPolicyOverrides::default();
    let mut format = OutputFormat::Text;
    let mut out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut all_symbols = false;
    let mut summary = false;
    let mut raw_format: Option<String> = None;
    let mut recursive = false;
    let mut fail_fast = false;
    let mut tree = false;
    let mut tree_options = TreeOptions::default();
    let mut tree_flag_used: Option<&'static str> = None;
    let mut fail_on_missing = false;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            paths.push(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Check));
            }
            "-c" | "--config" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                config_path = Some(PathBuf::from(raw));
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                raw_format = Some(raw.to_string());
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            "-q" | "--quiet" => {
                reject_inline_value(flag, inline)?;
                quiet = true;
            }
            "--all-symbols" => {
                reject_inline_value(flag, inline)?;
                all_symbols = true;
            }
            "--summary" => {
                reject_inline_value(flag, inline)?;
                summary = true;
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--fail-fast" => {
                reject_inline_value(flag, inline)?;
                fail_fast = true;
            }
            "--target" => {
                let raw = take_value(args, &mut idx, "--target", inline)?;
                cli.targets.push(raw.to_string());
            }
            "--max-glibc" => {
                let raw = take_value(args, &mut idx, "--max-glibc", inline)?;
                let ver = Version::parse(raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!("invalid GLIBC version '{raw}'"))
                })?;
                cli.explicit_max_versions.push(("GLIBC".to_string(), ver));
            }
            "--max-glibcxx" => {
                let raw = take_value(args, &mut idx, "--max-glibcxx", inline)?;
                let ver = Version::parse(raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!("invalid GLIBCXX version '{raw}'"))
                })?;
                cli.explicit_max_versions.push(("GLIBCXX".to_string(), ver));
            }
            "--max-cxxabi" => {
                let raw = take_value(args, &mut idx, "--max-cxxabi", inline)?;
                let ver = Version::parse(raw).ok_or_else(|| {
                    BincompatError::InvalidArgument(format!("invalid CXXABI version '{raw}'"))
                })?;
                cli.explicit_max_versions.push(("CXXABI".to_string(), ver));
            }
            "--max-version" => {
                let raw = take_value(args, &mut idx, "--max-version", inline)?;
                let (family, ver) = Policy::parse_max_version_spec(raw)?;
                cli.explicit_max_versions.push((family, ver));
            }
            "--forbid-abi-tag" => {
                let raw = take_non_empty_value(args, &mut idx, "--forbid-abi-tag", inline, "tag")?;
                cli.forbid_abi_tags.push(raw.to_string());
            }
            "--forbid-needed" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--forbid-needed", inline, "SONAME")?;
                cli.forbid_needed.push(raw.to_string());
            }
            "--allow-needed" => {
                let raw = take_non_empty_value(args, &mut idx, "--allow-needed", inline, "SONAME")?;
                cli.allow_needed.push(raw.to_string());
            }
            "--allow-symbol" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--allow-symbol", inline, "symbol spec")?;
                Policy::validate_allow_symbol_spec(raw)?;
                cli.allow_symbols.push(raw.to_string());
            }
            "--ignore-weak-symbols" => {
                reject_inline_value(flag, inline)?;
                cli.ignore_weak_symbols = true;
            }
            "--exclude" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exclude", inline, "glob pattern")?;
                cli.excludes.push(raw.to_string());
            }
            "--forbid-rpath" => {
                reject_inline_value(flag, inline)?;
                cli.forbid_rpath = true;
            }
            "--forbid-textrel" => {
                reject_inline_value(flag, inline)?;
                cli.forbid_textrel = true;
            }
            "--require-pie" => {
                reject_inline_value(flag, inline)?;
                cli.require_pie = true;
            }
            "--require-relro" => {
                let raw = take_value(args, &mut idx, "--require-relro", inline)?;
                let level = Policy::parse_relro_level(raw)?;
                cli.min_relro = Some(match cli.min_relro {
                    Some(existing) if existing > level => existing,
                    _ => level,
                });
            }
            "--require-nx" => {
                reject_inline_value(flag, inline)?;
                cli.require_nx = true;
            }
            "--require-canary" => {
                reject_inline_value(flag, inline)?;
                cli.require_canary = true;
            }
            "--require-fortify" => {
                reject_inline_value(flag, inline)?;
                cli.require_fortify = true;
            }
            "--require-cet" => {
                reject_inline_value(flag, inline)?;
                cli.require_cet = true;
            }
            "--require-bti" => {
                reject_inline_value(flag, inline)?;
                cli.require_bti = true;
            }
            "--require-pac" => {
                reject_inline_value(flag, inline)?;
                cli.require_pac = true;
            }
            "--max-x86-isa" => {
                let raw = take_value(args, &mut idx, "--max-x86-isa", inline)?;
                cli.max_x86_isa = Some(Policy::parse_x86_isa_level(raw)?);
            }
            "--require-hardening" => {
                reject_inline_value(flag, inline)?;
                cli.require_hardening = true;
            }
            "--baseline" => {
                let raw = take_non_empty_value(args, &mut idx, "--baseline", inline, "path")?;
                cli.baseline = Some(PathBuf::from(raw));
            }
            "--exports-baseline" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exports-baseline", inline, "path")?;
                cli.exports_baseline = Some(PathBuf::from(raw));
            }
            "--tree" => {
                reject_inline_value(flag, inline)?;
                tree = true;
            }
            "-L" | "--search-path" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "dir")?;
                tree_options.search_paths.push(PathBuf::from(raw));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--search-path");
                }
            }
            other if other.starts_with("-L") && other.len() > 2 => {
                tree_options.search_paths.push(PathBuf::from(&other[2..]));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("-L");
                }
            }
            "--sysroot" => {
                let raw = take_non_empty_value(args, &mut idx, "--sysroot", inline, "dir")?;
                tree_options.sysroot = Some(PathBuf::from(raw));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--sysroot");
                }
            }
            "--use-env" => {
                reject_inline_value(flag, inline)?;
                tree_options.use_env = true;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--use-env");
                }
            }
            "--no-default-paths" => {
                reject_inline_value(flag, inline)?;
                tree_options.no_default_paths = true;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--no-default-paths");
                }
            }
            "--max-depth" => {
                let raw = take_value(args, &mut idx, "--max-depth", inline)?;
                let depth = raw.parse::<usize>().map_err(|_| {
                    BincompatError::InvalidArgument(format!(
                        "invalid --max-depth '{raw}' (expected a positive integer)"
                    ))
                })?;
                if depth == 0 {
                    return Err(BincompatError::InvalidArgument(
                        "--max-depth must be at least 1".to_string(),
                    ));
                }
                tree_options.max_depth = depth;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--max-depth");
                }
            }
            "--fail-on-missing" => {
                reject_inline_value(flag, inline)?;
                fail_on_missing = true;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--fail-on-missing");
                }
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                paths.push(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    // Precedence: config target -> config overrides -> CLI --target -> CLI explicit overrides.
    let mut policy = Policy::default();
    let mut excludes: Vec<String> = Vec::new();
    let mut cfg_exports_baseline: Option<PathBuf> = None;
    let mut cfg_baseline: Option<PathBuf> = None;
    if let Some(cfg_path) = config_path {
        let cfg = load_policy_config(&cfg_path)?;
        excludes.extend(cfg.exclude.iter().cloned());
        cfg_exports_baseline = cfg.resolve_exports_baseline_path(&cfg_path);
        cfg_baseline = cfg.resolve_baseline_path(&cfg_path);
        cfg.apply_to_policy(&mut policy, cli.targets.is_empty())?;
    }
    excludes.extend(cli.excludes);
    if let Some(baseline_path) = cli.exports_baseline.or(cfg_exports_baseline) {
        policy.exports_baseline = Some(ExportsBaseline::load(&baseline_path)?);
    }
    if let Some(baseline_path) = cli.baseline.or(cfg_baseline) {
        policy.check_baseline = Some(CheckBaseline::load(&baseline_path)?);
    }

    if !cli.targets.is_empty() {
        let mut cli_target_policy = Policy::default();
        for target in &cli.targets {
            // Reset previous target-derived defaults so overriding e.g.
            // `--target=rhel-8 --target=alpine` (or vice versa) never leaks stale
            // glibc version floors, GLIBC_ABI_DT_RELR, or libc expectations.
            cli_target_policy = Policy::default();
            cli_target_policy.apply_distro_target(target)?;
        }
        policy.target_libc = cli_target_policy.target_libc;
        policy.require_glibc_abi = cli_target_policy.require_glibc_abi;
        if cli_target_policy.target_libc == Some(bincompat::TargetLibc::Musl) {
            policy.max_versions.remove("GLIBC");
            policy.max_versions.remove("GLIBCXX");
            policy.forbid_abi_tags.remove("GLIBC_ABI_DT_RELR");
        }
        for (family, ver) in cli_target_policy.max_versions {
            policy.set_max_version(family, ver);
        }
        for tag in cli_target_policy.forbid_abi_tags {
            policy.forbid_abi_tags.insert(tag);
        }
    }

    if cli.require_hardening {
        policy.enable_standard_hardening();
    }
    if cli.forbid_rpath {
        policy.forbid_rpath = true;
    }
    if cli.forbid_textrel {
        policy.forbid_textrel = true;
    }
    if cli.require_pie {
        policy.require_pie = true;
    }
    if let Some(level) = cli.min_relro {
        policy.min_relro = Some(if cli.require_hardening {
            match policy.min_relro {
                Some(existing) if existing > level => existing,
                _ => level,
            }
        } else {
            level
        });
    }
    if cli.require_nx {
        policy.require_nx = true;
    }
    if cli.require_canary {
        policy.require_canary = true;
    }
    if cli.require_fortify {
        policy.require_fortify = true;
    }
    if cli.require_cet {
        policy.require_cet = true;
    }
    if cli.require_bti {
        policy.require_bti = true;
    }
    if cli.require_pac {
        policy.require_pac = true;
    }
    if let Some(level) = cli.max_x86_isa {
        policy.max_x86_isa = Some(level);
    }
    for tag in cli.forbid_abi_tags {
        policy.forbid_abi_tags.insert(tag);
    }
    for lib in cli.forbid_needed {
        policy.forbid_needed.insert(lib);
    }
    for lib in cli.allow_needed {
        policy.allow_needed.insert(lib);
    }
    if cli.ignore_weak_symbols {
        policy.ignore_weak_symbols = true;
    }
    for sym in cli.allow_symbols {
        policy.allow_symbols.insert(sym);
    }
    for (family, ver) in cli.explicit_max_versions {
        policy.set_max_version(family, ver);
    }

    if summary {
        if !matches!(
            format,
            OutputFormat::Text | OutputFormat::Json | OutputFormat::Markdown | OutputFormat::Csv
        ) {
            let label = raw_format.as_deref().unwrap_or(format.as_str());
            return Err(BincompatError::InvalidArgument(format!(
                "check --summary does not support --format {label} (expected text, json, markdown, or csv)"
            )));
        }
    } else if matches!(
        format,
        OutputFormat::Dot | OutputFormat::CycloneDx | OutputFormat::Toml
    ) {
        let label = raw_format.as_deref().unwrap_or(format.as_str());
        return Err(BincompatError::InvalidArgument(format!(
            "check does not support --format {label} (expected text, json, markdown, sarif, github, html, junit, or csv)"
        )));
    }
    if !tree {
        if let Some(flag_name) = tree_flag_used {
            return Err(BincompatError::InvalidArgument(format!(
                "{flag_name} requires --tree on 'check'"
            )));
        }
    }
    if paths.is_empty() {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat check <path>... [options]".to_string(),
        ));
    }
    if policy.is_empty() && !(tree && fail_on_missing) {
        return Err(BincompatError::InvalidArgument(
            "check requires at least one constraint (--config, --target, --max-glibc, --max-glibcxx, --max-cxxabi, --max-version, --forbid-abi-tag, --forbid-needed, --allow-needed, --forbid-rpath, --forbid-textrel, --require-pie, --require-relro, --require-nx, --require-canary, --require-fortify, --require-cet, --require-bti, --require-pac, --max-x86-isa, --require-hardening, --exports-baseline, or --tree --fail-on-missing)"
                .to_string(),
        ));
    }
    Ok(Command::Check {
        paths,
        policy: Box::new(policy),
        format,
        out,
        quiet,
        all_symbols,
        summary,
        recursive,
        fail_fast,
        excludes,
        tree,
        tree_options,
        fail_on_missing,
    })
}

fn parse_matrix_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Matrix));
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut target_specs: Vec<String> = Vec::new();
    let mut include_host = false;
    let mut cli = CliPolicyOverrides::default();
    let mut format = OutputFormat::Text;
    let mut theme = HtmlTheme::Auto;
    let mut out: Option<PathBuf> = None;
    let mut recursive = false;
    let mut tree = false;
    let mut tree_options = TreeOptions::default();
    let mut tree_flag_used: Option<&'static str> = None;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            paths.push(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Matrix));
            }
            "-c" | "--config" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                config_path = Some(PathBuf::from(raw));
            }
            "--targets" => {
                let raw = take_non_empty_value(args, &mut idx, "--targets", inline, "target list")?;
                target_specs.push(raw.to_string());
            }
            "--include-host" => {
                reject_inline_value(flag, inline)?;
                include_host = true;
            }
            "--format" => {
                let raw = take_value(args, &mut idx, "--format", inline)?;
                format = OutputFormat::parse(raw)?;
                if !matches!(
                    format,
                    OutputFormat::Text
                        | OutputFormat::Json
                        | OutputFormat::Markdown
                        | OutputFormat::Html
                        | OutputFormat::Csv
                ) {
                    return Err(BincompatError::InvalidArgument(format!(
                        "matrix does not support --format {raw} (expected text, json, markdown, html, or csv)"
                    )));
                }
            }
            "--theme" => {
                let raw = take_value(args, &mut idx, "--theme", inline)?;
                theme = HtmlTheme::parse(raw)?;
            }
            "-o" | "--out" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "path")?;
                out = Some(PathBuf::from(raw));
            }
            "-r" | "--recursive" => {
                reject_inline_value(flag, inline)?;
                recursive = true;
            }
            "--exclude" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--exclude", inline, "glob pattern")?;
                cli.excludes.push(raw.to_string());
            }
            "--forbid-abi-tag" => {
                let raw = take_non_empty_value(args, &mut idx, "--forbid-abi-tag", inline, "tag")?;
                cli.forbid_abi_tags.push(raw.to_string());
            }
            "--forbid-needed" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--forbid-needed", inline, "SONAME")?;
                cli.forbid_needed.push(raw.to_string());
            }
            "--allow-needed" => {
                let raw = take_non_empty_value(args, &mut idx, "--allow-needed", inline, "SONAME")?;
                cli.allow_needed.push(raw.to_string());
            }
            "--allow-symbol" => {
                let raw =
                    take_non_empty_value(args, &mut idx, "--allow-symbol", inline, "symbol spec")?;
                Policy::validate_allow_symbol_spec(raw)?;
                cli.allow_symbols.push(raw.to_string());
            }
            "--ignore-weak-symbols" => {
                reject_inline_value(flag, inline)?;
                cli.ignore_weak_symbols = true;
            }
            "--forbid-rpath" => {
                reject_inline_value(flag, inline)?;
                cli.forbid_rpath = true;
            }
            "--forbid-textrel" => {
                reject_inline_value(flag, inline)?;
                cli.forbid_textrel = true;
            }
            "--require-pie" => {
                reject_inline_value(flag, inline)?;
                cli.require_pie = true;
            }
            "--require-relro" => {
                let raw = take_value(args, &mut idx, "--require-relro", inline)?;
                let level = Policy::parse_relro_level(raw)?;
                cli.min_relro = Some(match cli.min_relro {
                    Some(existing) if existing > level => existing,
                    _ => level,
                });
            }
            "--require-nx" => {
                reject_inline_value(flag, inline)?;
                cli.require_nx = true;
            }
            "--require-canary" => {
                reject_inline_value(flag, inline)?;
                cli.require_canary = true;
            }
            "--require-fortify" => {
                reject_inline_value(flag, inline)?;
                cli.require_fortify = true;
            }
            "--require-cet" => {
                reject_inline_value(flag, inline)?;
                cli.require_cet = true;
            }
            "--require-bti" => {
                reject_inline_value(flag, inline)?;
                cli.require_bti = true;
            }
            "--require-pac" => {
                reject_inline_value(flag, inline)?;
                cli.require_pac = true;
            }
            "--max-x86-isa" => {
                let raw = take_value(args, &mut idx, "--max-x86-isa", inline)?;
                cli.max_x86_isa = Some(Policy::parse_x86_isa_level(raw)?);
            }
            "--require-hardening" => {
                reject_inline_value(flag, inline)?;
                cli.require_hardening = true;
            }
            "--tree" => {
                reject_inline_value(flag, inline)?;
                tree = true;
            }
            "-L" | "--search-path" => {
                let raw = take_non_empty_value(args, &mut idx, flag, inline, "dir")?;
                tree_options.search_paths.push(PathBuf::from(raw));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--search-path");
                }
            }
            other if other.starts_with("-L") && other.len() > 2 => {
                tree_options.search_paths.push(PathBuf::from(&other[2..]));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("-L");
                }
            }
            "--sysroot" => {
                let raw = take_non_empty_value(args, &mut idx, "--sysroot", inline, "dir")?;
                tree_options.sysroot = Some(PathBuf::from(raw));
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--sysroot");
                }
            }
            "--use-env" => {
                reject_inline_value(flag, inline)?;
                tree_options.use_env = true;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--use-env");
                }
            }
            "--no-default-paths" => {
                reject_inline_value(flag, inline)?;
                tree_options.no_default_paths = true;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--no-default-paths");
                }
            }
            "--max-depth" => {
                let raw = take_value(args, &mut idx, "--max-depth", inline)?;
                let depth = raw.parse::<usize>().map_err(|_| {
                    BincompatError::InvalidArgument(format!(
                        "invalid --max-depth '{raw}' (expected a positive integer)"
                    ))
                })?;
                if depth == 0 {
                    return Err(BincompatError::InvalidArgument(
                        "--max-depth must be at least 1".to_string(),
                    ));
                }
                tree_options.max_depth = depth;
                if tree_flag_used.is_none() {
                    tree_flag_used = Some("--max-depth");
                }
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                paths.push(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let targets_want_host = target_specs
        .iter()
        .any(|spec| spec.split(',').any(|item| is_host_target_spec(item.trim())));
    let wants_host = include_host || targets_want_host;

    if !tree {
        if let Some(flag_name) = tree_flag_used {
            if !(flag_name == "--sysroot" && wants_host) {
                let msg = if flag_name == "--sysroot" {
                    "--sysroot requires --tree, --include-host, or --targets host on 'matrix'"
                        .to_string()
                } else {
                    format!("{flag_name} requires --tree on 'matrix'")
                };
                return Err(BincompatError::InvalidArgument(msg));
            }
        }
    }

    let host_abi = if wants_host {
        Some(Box::new(match tree_options.sysroot.as_deref() {
            Some(root) => detect_host_from_sysroot(root, env::consts::ARCH)?,
            None => detect_host()?,
        }))
    } else {
        None
    };

    let mut targets = if target_specs.is_empty() {
        all_matrix_targets()
    } else {
        parse_matrix_targets_with_host(&target_specs, host_abi.as_deref())?
    };
    if include_host {
        if let Some(ref host) = host_abi {
            if !targets.iter().any(|t| t.id.as_ref() == HOST_TARGET_ID) {
                targets.push(MatrixTarget::from_host_abi(host));
            }
        }
    }

    let mut policy = Policy::default();
    let mut excludes: Vec<String> = Vec::new();
    if let Some(cfg_path) = config_path {
        let cfg = load_policy_config(&cfg_path)?;
        excludes.extend(cfg.exclude.iter().cloned());
        cfg.apply_to_policy(&mut policy, false)?;
    }
    excludes.extend(cli.excludes);

    if cli.require_hardening {
        policy.enable_standard_hardening();
    }
    if cli.forbid_rpath {
        policy.forbid_rpath = true;
    }
    if cli.forbid_textrel {
        policy.forbid_textrel = true;
    }
    if cli.require_pie {
        policy.require_pie = true;
    }
    if let Some(level) = cli.min_relro {
        policy.min_relro = Some(if cli.require_hardening {
            match policy.min_relro {
                Some(existing) if existing > level => existing,
                _ => level,
            }
        } else {
            level
        });
    }
    if cli.require_nx {
        policy.require_nx = true;
    }
    if cli.require_canary {
        policy.require_canary = true;
    }
    if cli.require_fortify {
        policy.require_fortify = true;
    }
    if cli.require_cet {
        policy.require_cet = true;
    }
    if cli.require_bti {
        policy.require_bti = true;
    }
    if cli.require_pac {
        policy.require_pac = true;
    }
    if let Some(level) = cli.max_x86_isa {
        policy.max_x86_isa = Some(level);
    }
    for tag in cli.forbid_abi_tags {
        policy.forbid_abi_tags.insert(tag);
    }
    for lib in cli.forbid_needed {
        policy.forbid_needed.insert(lib);
    }
    for lib in cli.allow_needed {
        policy.allow_needed.insert(lib);
    }
    if cli.ignore_weak_symbols {
        policy.ignore_weak_symbols = true;
    }
    for sym in cli.allow_symbols {
        policy.allow_symbols.insert(sym);
    }

    if paths.is_empty() {
        return Err(BincompatError::InvalidArgument(
            "usage: bincompat matrix <path>... [--targets <t1,t2,...>] [--config <FILE>] [--allow-symbol <SPEC>] [--ignore-weak-symbols] [--require-hardening] [-r|--recursive] [--exclude <GLOB>] [--tree] [--format text|json|markdown|html|csv] [--theme auto|dark|light] [--out <FILE>]"
                .to_string(),
        ));
    }

    Ok(Command::Matrix {
        paths,
        policy: Box::new(policy),
        targets,
        host_abi,
        format,
        theme,
        out,
        recursive,
        excludes,
        tree,
        tree_options,
    })
}

fn parse_init_args(args: &[String]) -> Result<Command> {
    if has_help_flag_before_sentinel(args) {
        return Ok(Command::Help(HelpTopic::Init));
    }

    let mut explicit_path: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut force = false;
    let mut stdout = false;
    let mut after_sentinel = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !after_sentinel && arg == "--" {
            after_sentinel = true;
            idx += 1;
            continue;
        }
        if after_sentinel {
            if explicit_path.is_some() {
                return Err(BincompatError::InvalidArgument(format!(
                    "unexpected extra positional argument '{arg}' for init"
                )));
            }
            explicit_path = Some(PathBuf::from(arg));
            idx += 1;
            continue;
        }

        let (flag, inline) = split_long_option(arg);
        match flag {
            "-h" | "--help" => {
                reject_inline_value(flag, inline)?;
                return Ok(Command::Help(HelpTopic::Init));
            }
            "--target" => {
                let raw = take_non_empty_value(args, &mut idx, "--target", inline, "distro")?;
                target = Some(raw.to_string());
            }
            "--force" => {
                reject_inline_value(flag, inline)?;
                force = true;
            }
            "--stdout" => {
                reject_inline_value(flag, inline)?;
                stdout = true;
            }
            other if other.starts_with('-') => {
                return Err(BincompatError::InvalidArgument(format!(
                    "unknown option '{arg}'"
                )));
            }
            positional => {
                if explicit_path.is_some() {
                    return Err(BincompatError::InvalidArgument(format!(
                        "unexpected extra positional argument '{positional}' for init"
                    )));
                }
                explicit_path = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    if stdout && explicit_path.is_some() {
        return Err(BincompatError::InvalidArgument(
            "cannot combine --stdout with an output file path on 'init'".to_string(),
        ));
    }

    Ok(Command::Init {
        path: explicit_path.unwrap_or_else(|| PathBuf::from("bincompat.toml")),
        target,
        force,
        stdout,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincompat::TargetLibc;

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_help_and_version_commands() {
        assert_eq!(
            parse_args(&strs(&["--help"])).unwrap(),
            Command::Help(HelpTopic::Global)
        );
        assert_eq!(
            parse_args(&strs(&["-h"])).unwrap(),
            Command::Help(HelpTopic::Global)
        );
        assert_eq!(
            parse_args(&strs(&["help"])).unwrap(),
            Command::Help(HelpTopic::Global)
        );
        assert_eq!(
            parse_args(&strs(&["help", "scan"])).unwrap(),
            Command::Help(HelpTopic::Scan)
        );
        assert_eq!(
            parse_args(&strs(&["help", "check"])).unwrap(),
            Command::Help(HelpTopic::Check)
        );
        assert_eq!(
            parse_args(&strs(&["help", "diff"])).unwrap(),
            Command::Help(HelpTopic::Diff)
        );
        assert_eq!(
            parse_args(&strs(&["help", "targets"])).unwrap(),
            Command::Help(HelpTopic::Targets)
        );
        assert_eq!(
            parse_args(&strs(&["help", "completions"])).unwrap(),
            Command::Help(HelpTopic::Completions)
        );
        assert_eq!(
            parse_args(&strs(&["help", "man"])).unwrap(),
            Command::Help(HelpTopic::Man)
        );
        assert_eq!(
            parse_args(&strs(&["help", "explain"])).unwrap(),
            Command::Help(HelpTopic::Explain)
        );
        assert_eq!(
            parse_args(&strs(&["help", "tree"])).unwrap(),
            Command::Help(HelpTopic::Tree)
        );
        assert_eq!(
            parse_args(&strs(&["help", "exports"])).unwrap(),
            Command::Help(HelpTopic::Exports)
        );
        assert_eq!(
            parse_args(&strs(&["help", "matrix"])).unwrap(),
            Command::Help(HelpTopic::Matrix)
        );
        assert_eq!(
            parse_args(&strs(&["matrix", "--help"])).unwrap(),
            Command::Help(HelpTopic::Matrix)
        );
        assert_eq!(
            parse_args(&strs(&["help", "init"])).unwrap(),
            Command::Help(HelpTopic::Init)
        );
        assert_eq!(
            parse_args(&strs(&["init", "--help"])).unwrap(),
            Command::Help(HelpTopic::Init)
        );
        assert_eq!(
            parse_args(&strs(&["init"])).unwrap(),
            Command::Init {
                path: PathBuf::from("bincompat.toml"),
                target: None,
                force: false,
                stdout: false,
            }
        );
        assert_eq!(
            parse_args(&strs(&[
                "init",
                "ci/policy.toml",
                "--target=ubuntu-22.04",
                "--force",
            ]))
            .unwrap(),
            Command::Init {
                path: PathBuf::from("ci/policy.toml"),
                target: Some("ubuntu-22.04".to_string()),
                force: true,
                stdout: false,
            }
        );
        assert_eq!(
            parse_args(&strs(&["init", "--target", "alpine", "--stdout"])).unwrap(),
            Command::Init {
                path: PathBuf::from("bincompat.toml"),
                target: Some("alpine".to_string()),
                force: false,
                stdout: true,
            }
        );
        assert_eq!(
            parse_args(&strs(&[
                "exports",
                "-r",
                "--exclude=*.debug",
                "--filter=foo_*",
                "--format=html",
                "--theme=dark",
                "-o",
                "abi.html",
                "--",
                "-libfoo.so"
            ]))
            .unwrap(),
            Command::Exports {
                paths: vec![PathBuf::from("-libfoo.so")],
                format: OutputFormat::Html,
                theme: HtmlTheme::Dark,
                filter: Some("foo_*".to_string()),
                summary: false,
                out: Some(PathBuf::from("abi.html")),
                recursive: true,
                excludes: vec!["*.debug".to_string()],
            }
        );
        assert_eq!(
            parse_args(&strs(&[
                "exports",
                "-r",
                "--summary",
                "--format=markdown",
                "/usr/lib"
            ]))
            .unwrap(),
            Command::Exports {
                paths: vec![PathBuf::from("/usr/lib")],
                format: OutputFormat::Markdown,
                theme: HtmlTheme::Auto,
                filter: None,
                summary: true,
                out: None,
                recursive: true,
                excludes: Vec::new(),
            }
        );
        assert_eq!(
            parse_args(&strs(&["exports", "--format=csv", "libfoo.so"])).unwrap(),
            Command::Exports {
                paths: vec![PathBuf::from("libfoo.so")],
                format: OutputFormat::Csv,
                theme: HtmlTheme::Auto,
                filter: None,
                summary: false,
                out: None,
                recursive: false,
                excludes: Vec::new(),
            }
        );
        assert!(parse_args(&strs(&[
            "exports",
            "--summary",
            "--format=html",
            "libfoo.so"
        ]))
        .is_err());
        assert!(parse_args(&strs(&["exports", "--format=markdown", "libfoo.so"])).is_ok());
        assert!(parse_args(&strs(&["exports", "--format=sarif", "libfoo.so"])).is_err());
        assert_eq!(
            parse_args(&strs(&["exports", "--help"])).unwrap(),
            Command::Help(HelpTopic::Exports)
        );
        assert_eq!(
            parse_args(&strs(&[
                "tree",
                "--search-path=/opt/a",
                "--search-path",
                "/opt/b",
                "--sysroot=/rootfs",
                "--use-env",
                "--no-default-paths",
                "--max-depth=4",
                "--fail-on-missing",
                "--format=html",
                "-o",
                "deps.html",
                "-q",
                "--",
                "-app.elf"
            ]))
            .unwrap(),
            Command::Tree {
                path: PathBuf::from("-app.elf"),
                options: TreeOptions {
                    search_paths: vec![PathBuf::from("/opt/a"), PathBuf::from("/opt/b")],
                    sysroot: Some(PathBuf::from("/rootfs")),
                    use_env: true,
                    no_default_paths: true,
                    max_depth: 4,
                },
                fail_on_missing: true,
                format: OutputFormat::Html,
                out: Some(PathBuf::from("deps.html")),
                quiet: true,
            }
        );
        assert_eq!(
            parse_args(&strs(&["tree", "--help"])).unwrap(),
            Command::Help(HelpTopic::Tree)
        );
        assert_eq!(
            parse_args(&strs(&["explain", "BC001"])).unwrap(),
            Command::Explain {
                rule_id: Some("BC001".to_string()),
                list: false,
                format: OutputFormat::Text,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&strs(&[
                "explain",
                "--list",
                "--format=json",
                "--out=rules.json"
            ]))
            .unwrap(),
            Command::Explain {
                rule_id: None,
                list: true,
                format: OutputFormat::Json,
                out: Some(PathBuf::from("rules.json")),
            }
        );
        assert_eq!(
            parse_args(&strs(&["explain", "--help"])).unwrap(),
            Command::Help(HelpTopic::Explain)
        );
        assert_eq!(
            parse_args(&strs(&["targets", "--format=html"])).unwrap(),
            Command::Targets {
                format: OutputFormat::Html,
                out: None,
            }
        );
        assert_eq!(
            parse_args(&strs(&["scan", "--format=html", "app"])).unwrap(),
            Command::Scan {
                paths: vec![PathBuf::from("app")],
                format: OutputFormat::Html,
                out: None,
                all_symbols: false,
                summary: false,
                recursive: false,
                excludes: Vec::new(),
            }
        );
        assert_eq!(
            parse_args(&strs(&["scan", "--summary", "--format=csv", "app"])).unwrap(),
            Command::Scan {
                paths: vec![PathBuf::from("app")],
                format: OutputFormat::Csv,
                out: None,
                all_symbols: false,
                summary: true,
                recursive: false,
                excludes: Vec::new(),
            }
        );
        assert_eq!(
            parse_args(&strs(&["tree", "--format=dot", "app"])).unwrap(),
            Command::Tree {
                path: PathBuf::from("app"),
                options: TreeOptions::default(),
                fail_on_missing: false,
                format: OutputFormat::Dot,
                out: None,
                quiet: false,
            }
        );
        assert_eq!(
            parse_args(&strs(&["tree", "--format=csv", "app"])).unwrap(),
            Command::Tree {
                path: PathBuf::from("app"),
                options: TreeOptions::default(),
                fail_on_missing: false,
                format: OutputFormat::Csv,
                out: None,
                quiet: false,
            }
        );
        assert_eq!(
            parse_args(&strs(&["man"])).unwrap(),
            Command::Man { out: None }
        );
        assert_eq!(
            parse_args(&strs(&["man", "--out=bincompat.1"])).unwrap(),
            Command::Man {
                out: Some(PathBuf::from("bincompat.1")),
            }
        );
        assert_eq!(
            parse_args(&strs(&["man", "--help"])).unwrap(),
            Command::Help(HelpTopic::Man)
        );
        assert!(parse_args(&strs(&["man", "extra"])).is_err());
        assert!(parse_args(&strs(&["man", "--out="])).is_err());
        assert_eq!(parse_args(&strs(&["--version"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&strs(&["-V"])).unwrap(), Command::Version);
        assert!(parse_args(&strs(&["help", "nonexistent"])).is_err());
    }

    #[test]
    fn parses_scan_options_multi_paths_eq_flags_and_double_dash() {
        let cmd = parse_args(&strs(&[
            "scan",
            "-r",
            "--exclude=*.debug",
            "--exclude",
            "tests/*",
            "--format=markdown",
            "--out=report.md",
            "--all-symbols",
            "--",
            "-leading-dash.elf",
            "second.elf",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::Scan {
                paths: vec![
                    PathBuf::from("-leading-dash.elf"),
                    PathBuf::from("second.elf"),
                ],
                format: OutputFormat::Markdown,
                out: Some(PathBuf::from("report.md")),
                all_symbols: true,
                summary: false,
                recursive: true,
                excludes: vec!["*.debug".to_string(), "tests/*".to_string()],
            }
        );

        assert_eq!(
            parse_args(&strs(&["scan", "--help"])).unwrap(),
            Command::Help(HelpTopic::Scan)
        );
        assert!(parse_args(&strs(&["scan"])).is_err());
        assert!(parse_args(&strs(&["scan", "--recursive=true", "app"])).is_err());
        assert!(parse_args(&strs(&["scan", "--all-symbols=1", "app"])).is_err());
        assert!(parse_args(&strs(&["scan", "--exclude=", "app"])).is_err());
        assert!(parse_args(&strs(&["scan", "--out=", "app"])).is_err());
    }

    #[test]
    fn parses_check_flags_policy_rules_config_and_sentinel() {
        let dir = std::env::temp_dir().join(format!("bincompat_main_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_file = dir.join("gate.toml");
        fs::write(
            &cfg_file,
            "target = \"rhel-8\"\nmax_glibc = \"2.31\"\nforbid_rpath = true\nexclude = [\"*.debug\"]\nallow_symbols = [\"foo@GLIBC_2.34\"]\n",
        )
        .unwrap();

        let cmd = parse_args(&strs(&[
            "check",
            "-c",
            cfg_file.to_str().unwrap(),
            "--max-glibc=2.34",
            "--max-glibcxx=3.4.30",
            "--max-cxxabi",
            "1.3.11",
            "--max-version=GCC=4.2.0",
            "--forbid-abi-tag=GLIBC_ABI_DT_RELR",
            "--forbid-needed=libssl.so.1.1",
            "--allow-needed=libc.so.6",
            "--allow-symbol=arc4random@GLIBC_2.36",
            "--ignore-weak-symbols",
            "--exclude=**/build/**",
            "--forbid-textrel",
            "--require-pie",
            "--require-relro=full",
            "--require-nx",
            "--require-canary",
            "--require-fortify",
            "--require-cet",
            "--require-bti",
            "--require-pac",
            "--max-x86-isa=v3",
            "-r",
            "--fail-fast",
            "--all-symbols",
            "-q",
            "--format=sarif",
            "-o",
            "gate.sarif",
            "--",
            "-weird.elf",
        ]))
        .unwrap();

        let Command::Check {
            paths,
            policy,
            format,
            out,
            quiet,
            all_symbols,
            summary,
            recursive,
            fail_fast,
            excludes,
            tree,
            tree_options,
            fail_on_missing,
        } = cmd
        else {
            panic!("expected Command::Check");
        };
        assert!(!summary);
        assert!(!tree);
        assert!(!fail_on_missing);
        assert_eq!(tree_options, TreeOptions::default());
        assert_eq!(paths, vec![PathBuf::from("-weird.elf")]);
        assert_eq!(format, OutputFormat::Sarif);
        assert_eq!(out, Some(PathBuf::from("gate.sarif")));
        assert!(quiet);
        assert!(all_symbols);
        assert!(recursive);
        assert!(fail_fast);
        assert_eq!(
            excludes,
            vec!["*.debug".to_string(), "**/build/**".to_string()]
        );
        assert_eq!(
            policy.max_versions.get("GLIBC"),
            Version::parse("2.34").as_ref()
        );
        assert_eq!(
            policy.max_versions.get("GLIBCXX"),
            Version::parse("3.4.30").as_ref()
        );
        assert_eq!(
            policy.max_versions.get("CXXABI"),
            Version::parse("1.3.11").as_ref()
        );
        assert_eq!(
            policy.max_versions.get("GCC"),
            Version::parse("4.2.0").as_ref()
        );
        assert_eq!(policy.effective_target_libc(), Some(TargetLibc::Glibc));
        assert!(policy.forbid_rpath);
        assert!(policy.forbid_textrel);
        assert!(policy.require_pie);
        assert_eq!(policy.min_relro, Some(RelroStatus::Full));
        assert!(policy.require_nx);
        assert!(policy.require_canary);
        assert!(policy.require_fortify);
        assert!(policy.require_cet);
        assert!(policy.require_bti);
        assert!(policy.require_pac);
        assert_eq!(policy.max_x86_isa, Some(3));
        assert!(policy.forbid_needed.contains("libssl.so.1.1"));
        assert!(policy.allow_needed.contains("libc.so.6"));
        assert!(policy.ignore_weak_symbols);
        assert!(policy.allow_symbols.contains("foo@GLIBC_2.34"));
        assert!(policy.allow_symbols.contains("arc4random@GLIBC_2.36"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_diff_targets_and_completions_commands() {
        let diff_cmd = parse_args(&strs(&[
            "diff",
            "-r",
            "--exclude=*.debug",
            "--exclude",
            "tests/*",
            "--ignore-needed",
            "--ignore-rpath",
            "--ignore-interp",
            "--ignore-hardening",
            "--check-exports",
            "--format=github",
            "-q",
            "--out=diff.txt",
            "--",
            "-base.elf",
            "-cand.elf",
        ]))
        .unwrap();
        assert_eq!(
            diff_cmd,
            Command::Diff {
                baseline: PathBuf::from("-base.elf"),
                candidate: PathBuf::from("-cand.elf"),
                format: OutputFormat::Github,
                out: Some(PathBuf::from("diff.txt")),
                quiet: true,
                recursive: true,
                excludes: vec!["*.debug".to_string(), "tests/*".to_string()],
                options: DiffOptions {
                    ignore_needed: true,
                    ignore_rpath: true,
                    ignore_interp: true,
                    ignore_hardening: true,
                    check_exports: true,
                    ignore_exports: false,
                },
            }
        );

        let targets_cmd = parse_args(&strs(&["targets", "--format=json", "--out=t.json"])).unwrap();
        assert_eq!(
            targets_cmd,
            Command::Targets {
                format: OutputFormat::Json,
                out: Some(PathBuf::from("t.json")),
            }
        );

        let comp_cmd = parse_args(&strs(&["completions", "ZSH", "-o", "_bincompat"])).unwrap();
        assert_eq!(
            comp_cmd,
            Command::Completions {
                shell: Shell::Zsh,
                out: Some(PathBuf::from("_bincompat")),
            }
        );
        for alias in ["powershell", "pwsh", "ps", "ps1", "PowerShell"] {
            assert_eq!(
                parse_args(&strs(&["completions", alias])).unwrap(),
                Command::Completions {
                    shell: Shell::PowerShell,
                    out: None,
                }
            );
        }
        assert_eq!(
            parse_args(&strs(&["completions", "--help"])).unwrap(),
            Command::Help(HelpTopic::Completions)
        );

        let tree_check_cmd = parse_args(&strs(&[
            "check",
            "--tree",
            "--target=rhel-8",
            "-L",
            "/opt/a",
            "-L/opt/b",
            "--search-path=/opt/c",
            "--sysroot=/rootfs",
            "--use-env",
            "--no-default-paths",
            "--max-depth=5",
            "--fail-on-missing",
            "app",
        ]))
        .unwrap();
        let Command::Check {
            tree,
            tree_options,
            fail_on_missing,
            ..
        } = tree_check_cmd
        else {
            panic!("expected Command::Check");
        };
        assert!(tree);
        assert!(fail_on_missing);
        assert_eq!(
            tree_options,
            TreeOptions {
                search_paths: vec![
                    PathBuf::from("/opt/a"),
                    PathBuf::from("/opt/b"),
                    PathBuf::from("/opt/c"),
                ],
                sysroot: Some(PathBuf::from("/rootfs")),
                use_env: true,
                no_default_paths: true,
                max_depth: 5,
            }
        );
    }

    #[test]
    fn rejects_invalid_cli_arguments_cleanly() {
        let invalid_cases: &[&[&str]] = &[
            &[],
            &["bogus"],
            &["scan", "--unknown-flag", "app"],
            &["scan", "--format"],
            &["scan", "--format=yaml", "app"],
            &["check", "app"],             // empty policy
            &["check", "--target=rhel-8"], // missing path
            &["check", "--config=", "app"],
            &["check", "--fail-fast=1", "--target=rhel-8", "app"],
            &["check", "--forbid-textrel=1", "app"],
            &["check", "--quiet=1", "--target=rhel-8", "app"],
            &["check", "--require-relro=invalid", "app"],
            &["check", "--require-cet=1", "app"],
            &["check", "--require-bti=true", "app"],
            &["check", "--require-pac=true", "app"],
            &["check", "--max-x86-isa=v5", "app"],
            &["check", "--max-x86-isa"],
            &["check", "--ignore-weak-symbols", "app"], // modifier alone is empty policy
            &["check", "--allow-symbol=arc4random", "app"], // modifier alone is empty policy
            &[
                "check",
                "--ignore-weak-symbols=true",
                "--target=rhel-8",
                "app",
            ],
            &["check", "--allow-symbol=", "--target=rhel-8", "app"],
            &[
                "check",
                "--allow-symbol=@GLIBC_2.36",
                "--target=rhel-8",
                "app",
            ],
            &[
                "check",
                "--allow-symbol=arc4random@",
                "--target=rhel-8",
                "app",
            ],
            &["check", "--exclude=", "--target=rhel-8", "app"],
            &["diff", "only-one.elf"],
            &["diff", "a.elf", "b.elf", "c.elf"],
            &["diff", "--recursive=true", "a", "b"],
            &["diff", "--exclude=", "a", "b"],
            &["diff", "--ignore-needed=1", "a", "b"],
            &["diff", "--ignore-rpath=true", "a", "b"],
            &["diff", "--ignore-interp=1", "a", "b"],
            &["diff", "--ignore-hardening=true", "a", "b"],
            &["targets", "--format=sarif"],
            &["targets", "--format=junit"],
            &["targets", "unexpected-arg"],
            &["completions"],
            &["completions", "nushell"],
            &["completions", "bash", "extra"],
            &["completions", "--unknown", "bash"],
            &["check", "--sysroot=/rootfs", "--target=rhel-8", "app"],
            &["check", "-L", "/opt/lib", "--target=rhel-8", "app"],
            &["check", "--fail-on-missing", "--target=rhel-8", "app"],
            &["check", "--tree=true", "--target=rhel-8", "app"],
            &["check", "--tree", "--max-depth=0", "--target=rhel-8", "app"],
            &["check", "--tree", "app"],
            &["check", "--exports-baseline=", "app"],
            &["tree", "--format=junit", "a.elf"],
            &["exports", "--format=junit", "lib.so"],
            &["explain", "--format=junit", "BC001"],
            &["matrix"],
            &["matrix", "--format=sarif", "a.elf"],
            &["matrix", "--format=junit", "a.elf"],
            &["matrix", "--targets=nonexistent-os", "a.elf"],
            &["matrix", "-L", "/opt/lib", "a.elf"],
            &["matrix", "--sysroot=/rootfs", "a.elf"],
            &["matrix", "--tree", "--max-depth=0", "a.elf"],
            &["exports", "--summary=true", "lib.so"],
            &["exports", "--summary", "--format=html", "lib.so"],
            &["exports", "--summary", "--format=sarif", "lib.so"],
            &["scan", "--summary=true", "a.elf"],
            &["scan", "--summary", "--format=sarif", "a.elf"],
            &["scan", "--summary", "--format=html", "a.elf"],
            &["scan", "--format=dot", "a.elf"],
            &["check", "--target=rhel-8", "--summary=true", "a.elf"],
            &[
                "check",
                "--target=rhel-8",
                "--summary",
                "--format=junit",
                "a.elf",
            ],
            &[
                "check",
                "--target=rhel-8",
                "--summary",
                "--format=html",
                "a.elf",
            ],
            &["check", "--target=rhel-8", "--format=dot", "a.elf"],
            &["diff", "--format=dot", "a.elf", "b.elf"],
            &["matrix", "--format=dot", "a.elf"],
            &["exports", "--format=dot", "lib.so"],
            &["targets", "--format=dot"],
            &["explain", "--format=dot", "BC001"],
            &["init", "a.toml", "b.toml"],
            &["init", "--stdout", "a.toml"],
            &["init", "--force=true"],
            &["init", "--stdout=true"],
            &["init", "--target="],
            &["init", "--unknown"],
            &["explain"],
            &["explain", "--list", "BC001"],
            &["explain", "BC001", "BC002"],
            &["explain", "--list=true"],
            &["explain", "--format=html", "BC001"],
            &["explain", "--out=", "--list"],
            &["explain", "--unknown", "BC001"],
            &["tree"],
            &["tree", "a.elf", "b.elf"],
            &["tree", "--search-path=", "a.elf"],
            &["tree", "--sysroot=", "a.elf"],
            &["tree", "--use-env=true", "a.elf"],
            &["tree", "--no-default-paths=1", "a.elf"],
            &["tree", "--fail-on-missing=true", "a.elf"],
            &["tree", "--max-depth=0", "a.elf"],
            &["tree", "--max-depth=abc", "a.elf"],
            &["tree", "--format=sarif", "a.elf"],
            &["tree", "--format=github", "a.elf"],
            &["tree", "--out=", "a.elf"],
            &["exports"],
            &["exports", "--filter=", "lib.so"],
            &["exports", "--exclude=", "lib.so"],
            &["exports", "--format=sarif", "lib.so"],
            &["exports", "--theme=neon", "lib.so"],
            &["exports", "--recursive=true", "lib.so"],
            &["exports", "--out=", "lib.so"],
            &["diff", "--check-exports=true", "a.so", "b.so"],
            &["diff", "--ignore-exports=1", "a.so", "b.so"],
        ];

        for case in invalid_cases {
            assert!(
                parse_args(&strs(case)).is_err(),
                "expected invalid CLI args to error: {case:?}"
            );
        }
    }

    #[test]
    fn overriding_target_between_glibc_and_alpine_resets_stale_constraints() {
        let cmd_to_alpine = parse_args(&strs(&[
            "check",
            "--target=rhel-8",
            "--target=alpine",
            "app",
        ]))
        .unwrap();
        let Command::Check { policy, .. } = cmd_to_alpine else {
            panic!("expected Command::Check");
        };
        assert_eq!(policy.effective_target_libc(), Some(TargetLibc::Musl));
        assert!(!policy.require_glibc_abi);
        assert!(policy.max_versions.is_empty());
        assert!(policy.forbid_abi_tags.is_empty());

        let cmd_to_glibc = parse_args(&strs(&[
            "check",
            "--target=alpine",
            "--target=rhel-8",
            "app",
        ]))
        .unwrap();
        let Command::Check { policy, .. } = cmd_to_glibc else {
            panic!("expected Command::Check");
        };
        assert_eq!(policy.effective_target_libc(), Some(TargetLibc::Glibc));
        assert!(policy.require_glibc_abi);
        assert_eq!(
            policy.max_versions.get("GLIBC"),
            Version::parse("2.28").as_ref()
        );
        assert!(policy.forbid_abi_tags.contains("GLIBC_ABI_DT_RELR"));

        // Invalid earlier target must still error even if followed by a valid target
        assert!(parse_args(&strs(&[
            "check",
            "--target=bogus-os",
            "--target=alpine",
            "app"
        ]))
        .is_err());

        // Config glibc target/max_glibc overridden by CLI --target=alpine drops stale glibc rules
        let dir =
            std::env::temp_dir().join(format!("bincompat_target_reset_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_file = dir.join("rhel8.toml");
        fs::write(
            &cfg_file,
            "target = \"rhel-8\"\nmax_glibc = \"2.28\"\nforbid_rpath = true\n",
        )
        .unwrap();
        let cmd_cfg_alpine = parse_args(&strs(&[
            "check",
            "-c",
            cfg_file.to_str().unwrap(),
            "--target=alpine",
            "app",
        ]))
        .unwrap();
        let Command::Check { policy, .. } = cmd_cfg_alpine else {
            panic!("expected Command::Check");
        };
        assert_eq!(policy.effective_target_libc(), Some(TargetLibc::Musl));
        assert!(policy.max_versions.is_empty());
        assert!(policy.forbid_abi_tags.is_empty());
        assert!(policy.forbid_rpath);
        let _ = fs::remove_dir_all(&dir);
    }
}

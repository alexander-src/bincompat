# Changelog

All notable changes to `bincompat` are documented in this file.

## [0.17.0] - 2027-01-01

### Markdown export for `bincompat exports` and RFC 4180 CSV export for `bincompat host`
- Added `OutputFormat::Markdown` (`markdown` / `md`) across single-binary, batch, and parallel streaming `bincompat exports` (`render_exports`, `render_batch_exports`, `write_batch_exports`, `format_export_chunk`, `write_formatted_export_chunks` in `src/exports.rs`, reusing `report::md_code`), emitting `DT_VERDEF` and exported-symbol Markdown tables with safe backtick and pipe escaping.
- Added strict RFC 4180 `OutputFormat::Csv` (`render_host_csv` in `src/host.rs`) to `bincompat host`, completing CSV parity across all nine `bincompat` analysis subcommands (`scan`, `check`, `matrix`, `diff`, `tree`, `exports`, `explain`, `targets`, `host`).
- Updated CLI usage, shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat(1)` man page (`2027-01-01`), `README.md`, and integration tests (`tests/csv_and_exports_summary.rs`, `tests/host_detection.rs`).

## [0.16.0] - 2026-12-29

### Native Linux host ABI target column in `bincompat matrix`
- Added `MatrixTarget::from_host_abi`, `parse_matrix_targets_with_host`, and `evaluate_matrix_with_host` (`src/matrix.rs`, `src/lib.rs`), switching `MatrixTarget` and `MatrixTargetResult` labels to `Cow<'static, str>` so detected host targets require zero allocations for static distro presets.
- Enabled `host` (alias `native`) inside `bincompat matrix --targets` and added `--include-host` (plus `--sysroot <DIR>` support without requiring `--tree`) across `text`, `json`, `markdown`, `html`, and `csv` outputs (`src/main.rs`).
- Updated `MATRIX_USAGE`, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat(1)` man page (`2026-12-29`), `README.md`, and integration tests (`tests/host_detection.rs`).

## [0.15.0] - 2026-12-24

### Strict RFC 4180 CSV export for `bincompat tree`
- Added `render_tree_csv` (`src/tree.rs`) supporting `bincompat tree --format csv`, completing RFC 4180 CSV parity across all 8 `bincompat` analysis subcommands (`scan`, `check`, `matrix`, `diff`, `tree`, `exports`, `explain`, `targets`).
- Emits deterministic root and DFS dependency-edge rows (`root,parent,depth,needed,status,source,resolved_path,soname,max_versions,rpath,runpath,cycle`) preserving `--fail-on-missing`, `--quiet`, `--max-depth`, `-L`/`--search-path`, `--sysroot`, and `-o`/`--out`.
- Updated `TREE_USAGE`, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat(1)` man page (`2026-12-24`), `README.md`, `action.yml`, and tests (`tests/init_and_matrix_csv.rs`, `tests/tree_csv.rs`).

## [0.14.0] - 2026-12-21

### Portable host ABI policy export (`bincompat host --format toml`)
- Added `OutputFormat::Toml` (`render_host_toml` in `src/host.rs`) so `bincompat host --format toml` (including `--sysroot <DIR> --format toml -o bincompat.toml`) exports a ready-to-use `bincompat.toml` policy pinned to the inspected Linux host's `max_glibc`, `max_glibcxx`, `max_cxxabi`, `forbid_abi_tags` (`GLIBC_ABI_DT_RELR` when unsupported), and `[max_versions]` ceilings (or `target = "alpine"` on musl hosts).
- Updated `PolicyConfig::apply_to_policy` (`src/config.rs`) to enforce `TargetLibc::Glibc` when `max_glibc` or `[max_versions].GLIBC` is configured without a `target` preset, ensuring `bincompat host --format toml` round-trips identically to `apply_host_abi_to_policy`.
- Updated CLI help, shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat man` (date `2026-12-21`), Linux CI smoke check, `README.md`, `action.yml`, and `tests/host_detection.rs`.

## [0.13.0] - 2026-12-17

### Native Linux host ABI detection (`bincompat host` and `--target host`)
- Added `bincompat host` (`src/host.rs`, `detect_host`, `detect_host_from_sysroot`, `apply_host_abi_to_policy`, `extract_verdef_abi`, `parse_os_release`, `parse_kernel_release`, `render_host`) to inspect the running Linux host or an extracted `--sysroot <DIR>` root filesystem directly from `etc/os-release`, `proc/sys/kernel/osrelease`, and ELF64 `.gnu.version_d` tables in `libc.so.6`, `libstdc++.so.6`, and `libgcc_s.so.1` (or `ld-musl-*.so.1`) without spawning external tools, with `text`, `json`, and `markdown` output (`-o`/`--out`).
- Added `--target host` (alias `native`) across `bincompat check`, `bincompat init`, and `target = "host"` in `bincompat.toml` (`Policy::apply_distro_target` tightens every detected version family ceiling and forbids `GLIBC_ABI_DT_RELR` when the host lacks `DT_RELR`, or mirrors `alpine` on musl hosts; non-Linux hosts return an error pointing to `--sysroot`).
- Updated CLI help, all 4 shell completion scripts (`bash`, `zsh`, `fish`, `powershell`), `bincompat man` (date `2026-12-17`), `action.yml`, Linux CI smoke check, `README.md`, and integration tests (`tests/host_detection.rs`).

## [0.12.0] - 2026-12-14

### Baseline violation suppression on `bincompat check`
- Added support for `--baseline <FILE>` and `baseline` in `bincompat.toml`, allowing users to baseline the set of `BC001`..`BC016` issues found by a previous `scan` or `check` JSON report and only fail CI if there are additional issues, a higher minimum symbol version, new symbols at existing version tags, reduced `RELRO` or `x86-64` ISA level, or additional binaries. Updated CLI help, shell completions, man page, GitHub Actions `baseline` input, and integration tests (`tests/check_baseline.rs`).

## [0.11.0] - 2026-12-05

### CycloneDX 1.5 JSON SBOM export for `scan` and `tree`
- Added CycloneDX 1.5 JSON SBOM output (`--format cyclonedx`, aliases `cdx` and `sbom`) for the `bincompat scan` and `bincompat tree` commands, including SHA-256 component hashes, ELF ABI and hardening properties, and `DT_NEEDED` dependency lists, along with updated help texts, completions, man pages, and integration tests (#38).
- Switched macOS CI and release builds to `macos-15-intel` runners (#38).

## [0.10.0] - 2026-11-30

### RFC 4180 CSV Export for `diff` and Machine-Readable `explain` and `targets` Catalogs
- Added strict RFC 4180 `--format csv` on `bincompat diff` (`render_diff_csv`, `render_batch_diff_csv` in `src/report.rs`) covering single-binary comparisons, saved `scan`/`exports` JSON snapshots, exported DSO ABI checks (`--check-exports`, `BC201`..`BC203`), and `-r` recursive directory sweeps, emitting deterministic sorted rows with header `path,baseline,candidate,status,change_kind,rule_id,subject,detail` and exact RFC 4180 quoting (#36).
- Added `--format markdown` (alias `md`) and strict RFC 4180 `--format csv` on `bincompat explain` (`src/explain.rs`) for both single-rule lookups and full 26-rule (`BC001`..`BC016`, `BC101`..`BC107`, `BC201`..`BC203`) `--list` catalog exports (`id,category,name,summary,elf_surface,why,remediation,cli_flags`) (#36).
- Added strict RFC 4180 `--format csv` on `bincompat targets` (`render_targets_csv` in `src/report.rs`, backed by `target_aliases` in `src/distro.rs`) exporting all 15 built-in Linux targets (14 glibc baselines plus `alpine`/musl) with header `id,display_name,libc,glibc,glibcxx,supports_dt_relr,aliases`, wired across CLI help, all 4 shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat man`, `README.md`, and integration tests in `tests/diff_csv_and_catalogs.rs` (#36).

## [0.9.0] - 2026-11-30

### RFC 4180 CSV Output for `scan`, `check`, and `exports`, plus `exports --summary`
- Added strict RFC 4180 `--format csv` across `bincompat scan` and `bincompat check` (`src/report.rs`, sharing `push_csv_field` with `src/matrix.rs`) across single files, `-r` directory sweeps, and `--tree` transitive closures (including streaming writers and synthetic missing-library rows under `--tree`), emitting `path,arch,kind,soname,max_glibc,max_glibcxx,status,errors,warnings,diagnostics` (#33).
- Added strict RFC 4180 `--format csv` on `bincompat exports` (`src/exports.rs`) across single binaries and parallel streaming `-r` directory sweeps, emitting `path,soname,symbol,version,visibility,symbol_type,default_version,weak` with exact parity against `exports --format json` (#33).
- Added `bincompat exports --summary` (`ExportsSummary`, `ExportVersionSummary`, `ExportsSummaryAccumulator`, `summarize_exports`, `render_exports_summary`) aggregating total binaries, DSOs, exported symbols, versioned vs unversioned counts, symbol types/bindings/visibility, and per-version-tag symbol counts in `text`, `json`, `markdown`, and `csv`, wired into CLI help, all 4 shell completions, `bincompat man`, `README.md`, and `tests/csv_and_exports_summary.rs` (#33).

### Graphviz DOT Dependency Graphs (`tree --format dot`) and Fleet-Wide `scan`/`check --summary`
- Added zero-dependency Graphviz DOT export via `bincompat tree --format dot` (alias `graphviz`, `OutputFormat::Dot`, `src/tree.rs`) emitting deterministic `digraph bincompat { ... }` graphs with DOT string escaping (`\"`, `\\`, `\n`, `\r`, `\t`, control bytes), distinct styling for root binaries, resolved shared libraries, deduplicated missing libraries (red dashed nodes and edges), cyclic back-edges (amber dashed), and depth-limited nodes and edges (dotted) (#34).
- Added fleet-wide `bincompat scan --summary` and `bincompat check --summary` (`FleetSummary`, `FleetSummaryMode`, `SummaryCountBucket`, `summarize_scan`, `summarize_check`, `summarize_tree_check`, `render_fleet_summary` in `src/report.rs`) aggregating single, `-r` recursive, and `--tree` sweeps into architecture and ELF kind breakdowns, pass/warn/fail totals, descending `GLIBC` and `GLIBCXX` ceiling histograms, diagnostic rule counts (`BC001`..`BC016`, `BC201`..`BC203`), and top offending symbols and binaries across `text`, `json`, `markdown`, and strict RFC 4180 `csv` (preserving `check` exit code 1 on violations), wired into all 4 shell completions, `bincompat man` (0 warnings under `groff -rLL=65n`), `README.md`, and `tests/tree_dot_and_fleet_summary.rs` (#34).

## [0.8.0] - 2026-11-30

### Starter Config Generator (`bincompat init`) and Matrix RFC 4180 CSV Output
- Added `bincompat init [PATH]` (`src/config.rs`, `src/main.rs`) to write an annotated starter `bincompat.toml` (default `./bincompat.toml`, `--target <DISTRO>` with alias normalization, `--stdout` to preview without writing, and atomic `OpenOptions::create_new(true)` overwrite protection bypassed only by `--force`), documenting hardening checks, symbol suppressions, directory excludes, `exports_baseline`, and `[max_versions]` overrides (#30).
- Added strict RFC 4180 CSV output (`--format csv`) for `bincompat matrix` (`src/matrix.rs`, `src/report.rs`, `src/main.rs`) emitting `path,arch,oldest_glibc_target,<target_ids...>` with exact field quoting for `,`, `"`, `\r`, and `\n` and `PASS` / `FAIL:<rules>` cells, while rejecting `--format csv` with a clear diagnostic on non-matrix subcommands (#30).
- Wired `init` and `matrix --format csv` into all 4 shell completion scripts (`bash`, `zsh`, `fish`, `powershell`), `bincompat man` roff documentation, `README.md`, and integration tests in `tests/init_and_matrix_csv.rs` (#30).

### Shared Transitive Dependency Parse Cache (`TreeParseCache`) and 2,000-Case Fuzz Suite
- Added a canonical-path `TreeParseCache` (`src/tree.rs`, re-exported in `src/lib.rs` alongside `resolve_dependency_tree_with_cache`, `check_dependency_trees_with_cache`, and `collect_dependency_tree_analyses_with_cache`) caching canonical paths, directory existence checks, ELF64 header probes, lightweight `CachedDeps` edge lists, and full `Arc<BinaryAnalysis>` instances across dependency-tree traversals (#31).
- Added a zero-duplicate-RSS `ClosureWalker` used by `check_dependency_trees_with_cache` and `collect_dependency_tree_analyses_with_cache` so shared DSOs across multi-binary `--tree` sweeps are parsed at most once with owned `BinaryAnalysis` moves, zero `.clone()` duplication, and borrowed search-dir probes, plus immediate release of analyzed inputs in `bincompat matrix` after evaluation, verified with `oa compare` across 833 `/usr/bin` (`g*`, `l*`, `s*`) ELF64s (9 interleaved pairs, 2 warmups, identical stdout SHA-256, Mann-Whitney `p = 0.0004`, `#31`):
  - `matrix --tree --format csv`: `464.43 ms -> 101.73 ms` (`4.66x`, peak RSS `47,012 KiB -> 45,896 KiB`, `-2.4%`, SHA-256 `4cf583516a65dc81..`).
  - `check --tree --max-glibc 2.99 --format json`: `454.38 ms -> 100.17 ms` (`4.51x`, peak RSS `46,288 KiB -> 42,780 KiB`, `-7.6%`, SHA-256 `0a366e2fe8838fdc..`).
  - 40 `/usr/bin` ELF64s `matrix --tree --format csv`: `20.00 ms -> 17.77 ms` (`1.13x`, peak RSS `22,924 KiB -> 22,904 KiB`, `-0.1%`, SHA-256 `d399412c26833111..`).
- Added a 2,000-case deterministic adversarial test suite (`tests/fuzz_verdef_and_matrix.rs`) covering 1,200 `.gnu.version_d` / LLD-mold shared `Elf64_Verdaux` / stripped `PT_DYNAMIC` mutations, 800 hostile filename/SONAME/symbol renders across all 5 `matrix` formats (strict RFC 4180 CSV round-trip, strict RFC 8259 JSON validation, and HTML XSS assertions), all 15 `init` targets plus 22 aliases, and `TreeParseCache` deduplication and cycle parity (#31).

## [0.7.0] - 2026-11-30

### Single-Pass Multi-Distro Compatibility Matrix (`bincompat matrix`)
- Added `bincompat matrix <PATH...>` (`src/matrix.rs`, `src/html.rs`, `src/tree.rs`, `src/main.rs`) to parse each ELF64 binary once (single file, `-r` directory tree with `--exclude`, or `--tree` transitive `DT_NEEDED` dependency closure with `-L`/`--search-path`, `--sysroot`, `--use-env`, `--no-default-paths`, and `--max-depth`) and evaluate compatibility across all 15 built-in Linux targets (14 glibc baselines plus `alpine`/musl) or a filtered `--targets <t1,t2,...>` subset (#28).
- Honors `-c`/`--config`, `--allow-symbol`, `--ignore-weak-symbols`, and hardening or linker modifiers (`--require-hardening`, `--require-pie`, `--require-relro`, `--require-nx`, `--require-canary`, `--require-fortify`, `--require-cet`, `--require-bti`, `--require-pac`, `--max-x86-isa`, `--forbid-rpath`, `--forbid-textrel`, `--forbid-needed`, `--allow-needed`, `--forbid-abi-tag`) across every target cell, reporting per-binary and overall `supported_targets`, `oldest_glibc_target`, and blocking rule codes (`BC001`..`BC016`) with offending symbol floors and missing hardening controls (#28).
- Added `--format text|json|markdown|html` (`--theme auto|dark|light`, `-o`/`--out`) including an offline zero-JS dark/light HTML compatibility grid with full HTML entity escaping, plus shell completions (`bash`, `zsh`, `fish`, `powershell`), `bincompat man` roff documentation, and integration tests in `tests/matrix_command.rs` (#28).

### Unified Exports Baseline Gate and JUnit XML Reports
- Added `--exports-baseline <FILE>` on `bincompat check` (and `exports_baseline` in `bincompat.toml`, resolved relative to the config directory) to enforce exported DSO ABI rules (`BC201`..`BC203`) alongside runtime portability and hardening rules (`BC001`..`BC016`) in a single command across single files, `-r` directory batches, and `--tree` transitive closures, matching binaries by `DT_SONAME` first and filename basename second (#27).
- Added strict XML 1.0 JUnit output (`--format junit` / `junit-xml`) across single and batch `scan`, `check`, `check --tree`, and `diff` (escaping XML entities and stripping illegal XML 1.0 control characters), wired `format: junit` into `action.yml`, shell completions, and `bincompat man`, and added tests in `tests/exports_baseline_and_junit.rs` (#27).

### LLD/mold `DT_VERDEF` Fix and `bincompat exports` Performance
- Fixed a false cycle error in `SHT_GNU_VERDEF` / `DT_VERDEF` parsing (`src/elf.rs`) on libraries linked with LLD or mold that deduplicate identical `Elf64_Verdaux` records across distinct `Elf64_Verdef` entries (verified on system `libgallium`, `libjansson`, and `libjson-glib` plus sectioned and stripped synthetic regression tests) (#28).
- Optimized `bincompat exports` parsing and rendering (`src/elf.rs`, `src/exports.rs`, `src/report.rs`, `src/main.rs`) with lean export-only ELF64 analysis, zero-allocation text and JSON symbol formatting, LUT JSON escaping, compiled ASCII wildcard globs, and per-worker parallel chunk formatting with immediate `BinaryAnalysis` release, verified with `oa compare` across 1,844 `/usr/lib` ELF64 DSOs (9 interleaved pairs, 2 warmups, identical stdout SHA-256, Mann-Whitney `p = 0.0004`, `#28`):
  - Unfiltered text (190.9 MB stdout): `527.54 ms -> 150.78 ms` (`3.47x`, peak RSS `378,868 KiB -> 219,876 KiB`, `-42.0%`).
  - Unfiltered JSON (205.4 MB stdout): `424.13 ms -> 173.69 ms` (`2.40x`, peak RSS `377,740 KiB -> 287,516 KiB`, `-23.9%`).
  - Filtered text (`--filter '*init*'`): `527.95 ms -> 59.84 ms` (`8.96x`, peak RSS `133,552 KiB -> 47,352 KiB`, `-64.5%`).

## [0.6.0] - 2026-11-30

### Exported Shared-Library ABI Auditing (`DT_VERDEF` and `bincompat exports`)
- Added a zero-dependency, safe-Rust (`#![forbid(unsafe_code)]`) `.gnu.version_d` (`SHT_GNU_VERDEF` / `DT_VERDEF`) and exported dynamic symbol parser (`src/elf.rs`, `BincompatError::CorruptVerdef`) supporting both sectioned binaries and section-header-stripped `PT_DYNAMIC` (`DT_VERDEF`/`DT_VERDEFNUM`) libraries, with bounds checks, visited-offset cycle detection, and duplicate `vd_ndx` rejection (#24).
- Extracts defined `STB_GLOBAL`, `STB_WEAK`, and `STB_GNU_UNIQUE` symbols (`STV_DEFAULT` and `STV_PROTECTED`), pairs them with `SHT_GNU_VERSYM` to distinguish default `@@VER` exports from hidden compatibility `@VER` symbols and unversioned `VER_NDX_GLOBAL` exports, and skips `STV_HIDDEN`, `STV_INTERNAL`, `VER_NDX_LOCAL`, and synthetic `SHN_ABS` version markers; verified 100% 1-to-1 parity against GNU `nm -D --defined-only` and `readelf --version-info` on system `libz.so.1`, `libm.so.6`, `libc.so.6`, and `libstdc++.so.6` (#24).
- Added `bincompat exports <PATH...>` (`src/exports.rs`, `src/html.rs`) to inspect SONAMEs, `DT_VERDEF` parent inheritance chains, and exported symbols across single libraries and recursive directories (`-r`/`--recursive`, `--exclude`), with `--filter <GLOB>`, `--format text|json|html`, `--theme auto|dark|light`, and `-o`/`--out` (#24).
- Extended `bincompat diff` (`src/diff.rs`, `src/report.rs`, `src/snapshot.rs`) to detect exported DSO ABI breaks automatically when both sides are shared libraries (or via `--check-exports`, skippable with `--ignore-exports`) and across saved `scan`/`exports` JSON snapshots, emitting `BC201` (removed exported symbol), `BC202` (removed or changed `DT_VERDEF` node or parent chain), and `BC203` (incompatible type, visibility, or `@@VER -> @VER` demotion) across all 6 formats while registering all 26 rules in `bincompat explain` and adding 1,600+ deterministic `DT_VERDEF` fuzz stress cases in `tests/fuzz_corpus.rs` (#24).

### Transitive Policy Gating (`check --tree`), PowerShell Completions, and GitHub Action
- Added transitive dependency-tree policy gating via `bincompat check --tree` (`src/tree.rs`, `src/report.rs`, `src/html.rs`, `src/main.rs`) with `-L` / `--search-path <DIR>` (also accepted on `tree`), `--sysroot <DIR>`, `--use-env`, `--no-default-paths`, `--max-depth <N>`, and `--fail-on-missing`, resolving and deduplicating every unique transitive `DT_NEEDED` shared library with cycle safety and full symbol attribution across all 6 output formats (`text`, `json`, `markdown`, `sarif`, `github`, `html`) (#25).
- Added native PowerShell completions (`bincompat completions powershell`, aliases `pwsh`, `ps`, `ps1`) using `Register-ArgumentCompleter` covering all subcommands, dynamic distro targets, all 26 rule IDs, inline `--flag=value` values, and all flags, and updated `bash`, `zsh`, `fish`, and `bincompat man` (#25).
- Added a security-hardened composite GitHub Action (`action.yml`) with zero `${{ ... }}` interpolation inside any `run:` block (all inputs passed solely via `env:`), downloading and SHA-256-verifying release archives against `SHA256SUMS.txt` on Linux, macOS, and Windows, running `check`/`scan`/`diff`/`tree`/`exports`, and exporting `exit-code`, `status`, `sarif-file`, `html-file`, `json-file`, and `binary-path`, verified by static and live end-to-end tests in `tests/check_tree_and_action.rs` (#25).

## [0.5.0] - 2026-11-30

### Performance and Memory Optimization
- Profile-guided optimization of the ELF64 parser, directory walker, report emitters, and batch execution paths verified with `oa compare` (bit-for-bit identical stdout SHA-256 across 11 interleaved pairs, `#20`):
  - `scan /usr/bin /usr/lib` text (4,958 ELFs): `197.11 ms -> 46.74 ms` (`4.21x`, peak RSS `77,096 KiB -> 47,480 KiB`, `-38.4%`).
  - `scan /usr/bin /usr/lib --format json` (4,958 ELFs): `309.68 ms -> 93.96 ms` (`3.27x`, peak RSS `156,524 KiB -> 86,560 KiB`, `-44.7%`).
  - `check /usr/lib --target rhel-9` (1,847 ELFs): `3.27x` text (peak RSS `-25.9%`) and `3.00x` JSON (peak RSS `-37.6%`).
  - `diff /usr/lib /usr/lib` text (1,847 pairs): `123.38 ms -> 33.61 ms` (`3.75x`).
- Added 16 KiB stack head-buffer caching and `pread64` (`FileExt::read_at`) in `FileSource`, fused single-pass `.dynsym` scanning with zero-allocation hardening matchers, direct-indexed `VerIndexMap`, inline `SmallVisited` cycle sets, fused single-open `try_analyze_elf64_file`, inline 4-part `Version` storage, `OnceLock`-cached distro baselines, zero-`lstat` `DirEntry::file_type` traversal with pre-compiled globs, 256-byte LUT JSON escaping with windowed streaming batch writers, and bounded `std::thread::scope` batch parallelism (#20).

### JSON Snapshot Diff, Self-Contained HTML Reports, and Rule Reference
- Added a zero-dependency, panic-free RFC 8259 JSON snapshot parser (`src/snapshot.rs`, bounded depth 64, full `\uXXXX` and UTF-16 surrogate pair unescaping) so `bincompat diff <OLD> <NEW>` accepts saved `bincompat scan --format json` snapshots (single-binary, batch `"results"`, or bare JSON array) on either or both sides alongside live ELF64 binaries and directories, with joint prefix-overlap relative path matching and `--exclude` filtering (#21).
- Added standalone HTML reports (`--format html`, `src/html.rs`) across single and batch `scan`, single and batch `check`, single and batch `diff`, `tree`, and `targets`: zero-JS, CSP-friendly markup with `prefers-color-scheme: dark` and light CSS themes, summary cards, hardening badges, distribution compatibility tables, inline remediation hints, and full HTML entity escaping (`&`, `<`, `>`, `"`, `'`) (#21).
- Added `bincompat explain <RULE_ID>` (case-insensitive) and `bincompat explain --list` (`src/explain.rs`, `--format text|json`, `-o`/`--out`) documenting all 23 check (`BC001`..`BC016`) and diff (`BC101`..`BC107`) rules with ELF surface details, impact, and `gcc`/`clang`/`rustc`/`ld` fix flags (#21).
- Added 2,200+ deterministic mutated, truncated, and deeply-nested JSON snapshot fuzz stress cases in `tests/fuzz_corpus.rs` and cross-platform snapshot round-trip, HTML XSS escaping, and `explain` tests in `tests/snapshot_html_explain.rs` (#21).

### Static ELF64 Dependency Tree (`bincompat tree`)
- Added `bincompat tree <BINARY>` (`src/tree.rs`) as a static, non-executing alternative to `ldd` that resolves recursive `DT_NEEDED` dependency graphs using ELF loader search semantics: direct `/` paths, object and inherited ancestor `DT_RPATH` (disabled when `DT_RUNPATH` is present), repeatable `--search-path <DIR>`, opt-in `--use-env` `LD_LIBRARY_PATH` (disabled by default for deterministic CI), object `DT_RUNPATH`, and architecture-aware system library directories (rebased under `--sysroot <DIR>` and skippable with `--no-default-paths`) (#22).
- Added `$ORIGIN`/`${ORIGIN}` and `$LIB`/`${LIB}` token expansion (with Windows verbatim `\\?\` prefix stripping and lexical path normalization), fast 20-byte ELF64 class/endianness/`e_machine` validation (skipping ELF32, wrong-architecture ELF64, and GNU ld scripts), `[cycle]` detection, `[seen]` subtree deduplication, `--max-depth <N>` (default 32), `--fail-on-missing` (exit code 1), `-q`/`--quiet`, and `--format text|json|markdown|html` (#22).
- Added an aggregated transitive ABI summary merging maximum required symbol versions, ABI tags, `DT_RELR`, and Linux distribution compatibility across the root binary and all resolved dependencies, plus updated `bash`/`zsh`/`fish` completions, `bincompat man` roff page, and cross-platform tests in `tests/dependency_tree.rs` (#22).

## [0.4.0] - 2026-11-30

### ELF64 Parsing, Stripped Binaries, and GNU Property Notes
- Added `PT_DYNAMIC` and `PT_LOAD` fallback parsing for section-header-stripped ELF64 binaries (`e_shoff == 0`), recovering `DT_NEEDED`, search paths, `DT_RELR`, `DT_TEXTREL`, stack canaries, `_FORTIFY_SOURCE` symbols, and GNU symbol version attribution via SYSV `DT_HASH` or GNU `DT_GNU_HASH` (#15).
- Added `PT_GNU_PROPERTY` and `.note.gnu.property` (`SHT_NOTE` fallback for `ET_REL` objects) parsing for Intel CET (`IBT`, `SHSTK`), ARM64 `BTI`/`PAC`, and `GNU_PROPERTY_X86_ISA_1_NEEDED` (`x86-64-v1`..`v4`) across little- and big-endian ELF64 inputs (#16).
- Added `Policy` rules `--require-cet` (`BC013`), `--require-bti` (`BC014`), `--require-pac` (`BC015`), and `--max-x86-isa <v1|v2|v3|v4>` (`BC016`), matching TOML keys (`require_cet`, `require_bti`, `require_pac`, `max_x86_isa`), and `diff` tracking for CET/BTI/PAC (`BC105`) and x86-64 ISA bumps (`BC107`) (#16).

### Symbol Suppressions, Walk Excludes, and Directory Diff
- Added symbol suppression rules `--ignore-weak-symbols` and `--allow-symbol <SYM|SYM@TAG>` (with `*`/`?` glob matching and TOML `ignore_weak_symbols`/`allow_symbols`) plus `PolicyEvaluation::suppressed_symbols` audit output across report formats; zero-symbol ABI tags like `GLIBC_ABI_DT_RELR` are never suppressed (#17).
- Added zero-dependency `*`/`?`/`**` glob exclusions (`--exclude <GLOB>` and TOML `exclude`) in directory walks (`src/walk.rs`) across `scan`, `check`, and `diff`, pruning excluded directories before descending (#17).
- Added selective `diff` ignore flags (`--ignore-needed`, `--ignore-rpath`, `--ignore-interp`, `--ignore-hardening`) and flat/recursive directory-to-directory diffs (`bincompat diff [-r] <DIR_A> <DIR_B>`) reporting matched pairs, added/removed binaries, and excluded counts across all 5 output formats (#18).
- Fixed CLI target-override state reset when switching between glibc presets and `alpine`, removed invalid `none` from shell completions for `--require-relro`, and aligned batch `--all-symbols` behavior across text and Markdown output (#15).

### Manpage, Fuzz Stress Suite, and Release Hardening
- Added built-in Unix `man(1)` roff generator (`bincompat man [-o|--out <FILE>]`) covering all subcommands, flags, TOML keys, target presets, SARIF rules (`BC001`..`BC016`, `BC101`..`BC107`), and exit codes, bundled as `bincompat.1` in every release archive (#19).
- Added deterministic zero-dependency Xorshift64 fuzz stress suite (`tests/fuzz_corpus.rs`) exercising 5,200+ mutated/truncated/boundary ELF64 buffers and 2,200+ mutated TOML policy configs (#19).
- Scoped `.github/workflows/release.yml` to least-privilege permissions (`contents: read` top-level, `contents: write` on `publish` only) and updated bash, zsh, and fish completions for all `v0.4.0` commands and flags (#19).

## v0.3.0

### ELF64 Parsing and Streaming I/O
- Replaced full-file reads in `analyze_file` with targeted `File` seek and `read_exact` reads bounded against file length before allocation, caching linked `SHT_STRTAB` slices and skipping `SHT_SYMTAB` when stack canaries are already present in `.dynsym`.
- Added `DT_TEXTREL` (`22`) and `DF_TEXTREL` (`0x4`) detection (`BinaryAnalysis::has_textrel`).
- Added `DT_RELR` (`36`) and `DT_RELRSZ` (`35`) detection (`BinaryAnalysis::has_dt_relr`).
- Added `_FORTIFY_SOURCE` checked-symbol detection (`__*_chk` undefined dynamic symbols in `BinaryAnalysis::fortified_symbols`).
- Added `PN_XNUM` (`e_phnum == 0xffff`) resolution from section 0 `sh_info`, validation for `SHT_DYNAMIC`/`SHT_GNU_VERSYM` entry sizes and `sh_link`, duplicate `Elf64_Vernaux` `vna_other` rejection, and static-PIE classification.
- Made `Version` `Hash`, `Eq`, and `Ord` consistent across trailing-zero forms (for example `2.34` and `2.34.0`).

### Policy, Distro Targets, and Config Files
- Added zero-dependency TOML-subset policy config parsing (`src/config.rs`) and `-c`/`--config <FILE>` on `check` with deterministic precedence (`config target -> config overrides -> CLI --target -> CLI explicit overrides`) and 1-based line numbers on errors.
- Added `--forbid-needed <SONAME>`, `--allow-needed <SONAME>`, `--require-fortify`, and `--forbid-textrel` policy rules (`BC009`..`BC012`).
- Added `amazon-linux-2` (`al2`), `amazon-linux-2023` (`al2023`), `fedora-42` (`f42`), `ubuntu-26.04` (`resolute`), and `manylinux_2_35`/`manylinux_2_36` aliases.
- Added `TargetLibc` and `--target alpine` (`musl`, `alpine-linux`) to accept static and pure musl binaries while rejecting glibc-linked binaries (`BC008`), and flagged dynamic musl binaries as incompatible on glibc distro targets.

### Recursive Multi-Binary Mode, Diff, Reports, and CLI
- Added safe non-symlink-following directory discovery (`src/walk.rs`) with 5-byte ELF64 header sniffing, deterministic lexicographic sorting, multi-path arguments, `-r`/`--recursive`, and `--fail-fast` on `scan` and `check`.
- Added batch renderers (`render_batch_scan`, `render_batch_check`, and `*_with_options`) across `text`, `json`, `markdown`, `sarif`, and `github` while keeping single-file output unchanged.
- Added `--format github` workflow annotations, SARIF 2.1.0 `invocations` and RFC 3986 URI normalization, `diff` SARIF `baseline` properties, aligned distro compatibility tables, and hardened Markdown table escaping.
- Expanded `diff` to catch colon-separated `DT_RPATH`/`DT_RUNPATH` additions (including empty CWD segments), `PT_INTERP` changes, `DT_RELR` dynamic tags, `_FORTIFY_SOURCE` drops, and `textrel` additions.
- Added `--flag=value` syntax for long options, `--` end-of-options sentinel, order-independent `--target` vs `--max-*` overrides, `--all-symbols` on `scan` and `check`, `-q`/`--quiet` on `check` and `diff`, per-subcommand `--help`, and `bincompat completions <bash|zsh|fish>`.

### CI and Release Engineering
- Expanded release builds to 6 targets (`x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`) with sorted `SHA256SUMS.txt`.
- Added MSRV Rust 1.75.0, doc-test, and `rustdoc -D warnings` checks in CI.

## v0.2.0

- Added `-o`/`--out <FILE>` report output across subcommands.
- Added `bincompat targets` subcommand in `text`, `json`, and `markdown` formats.
- Added `centos-7` (`manylinux2014`) and `rhel-10` distro baselines.
- Added GitHub Actions release workflow and initial prebuilt binaries.

## v0.1.0

- Initial release with zero-dependency safe Rust ELF64 parser (`#![forbid(unsafe_code)]`), GNU symbol version attribution, hardening checks (`PIE`, `RELRO`, `NX`, stack canaries), distro compatibility matrix, `scan`/`check`/`diff` subcommands, and `text`/`json`/`markdown`/`sarif` output formats.

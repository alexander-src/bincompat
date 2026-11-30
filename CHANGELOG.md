# Changelog

All notable changes to `bincompat` are documented in this file.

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

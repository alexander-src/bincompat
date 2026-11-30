# Changelog

All notable changes to `bincompat` are documented in this file.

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

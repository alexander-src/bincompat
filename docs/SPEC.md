# bincompat Specification

## 1. Problem Statement

Shipping prebuilt Linux binaries (Rust, C, C++, Go with cgo) fails at runtime on older enterprise or LTS distributions when a symbol pulls in a newer version floor or linker feature:

```text
./app: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required by ./app)
```

Release builds can also silently drop hardening flags (`-fPIE`, `-z now`, `-fstack-protector-strong`, `_FORTIFY_SOURCE`), introduce `DT_TEXTREL` text relocations, leak build-host `DT_RPATH`/`DT_RUNPATH` entries (including empty CWD segments), or switch dynamic linkers (`PT_INTERP`).

`bincompat` is a zero-dependency, `#![forbid(unsafe_code)]` Rust CLI and library that statically parses ELF64 binaries and enforces portability, hardening, and binary-to-binary regression gates in CI.

## 2. Hard Invariants

- Zero external runtime or build crates: `[dependencies]` in `Cargo.toml` stays empty, preserving offline builds and MSRV Rust 1.75.0 compatibility.
- Safe Rust only: `#![forbid(unsafe_code)]` across library and binary targets.
- Total bounds, memory, and cycle safety: every ELF offset, count, string table lookup, `Elf64_Verneed.vn_next`, and `Elf64_Vernaux.vna_next` traversal validates bounds against `file_len` before allocating and rejects cycles or duplicate `vna_other` indices with structured errors.
- Safe directory traversal: directory walks use `fs::symlink_metadata` and never descend into symlinks.
- Deterministic output: directory walks, symbol tables, version groups, violations, and diffs are sorted deterministically across runs and platforms.
- Semantic exit codes: `0` when scan succeeds, policy check passes, or diff finds no regressions; `1` on policy violations or diff regressions; `2` on usage errors, I/O errors, no ELF64 binaries discovered, or invalid/unsupported ELF input.

## 3. ELF64 Coverage

- Headers and program headers: ELF64 little-endian and big-endian (`ET_REL`, `ET_EXEC`, `ET_DYN`, `ET_CORE`), `e_machine`, `e_entry`, extended `e_shnum` (`sh0.sh_size`), `PN_XNUM` (`sh0.sh_info`), `PT_INTERP`, `PT_GNU_RELRO`, and `PT_GNU_STACK`.
- Dynamic metadata (`SHT_DYNAMIC`): `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`, `DT_TEXTREL`, `DT_BIND_NOW`, `DT_FLAGS` (`DF_TEXTREL`, `DF_BIND_NOW`), `DT_FLAGS_1` (`DF_1_NOW`, `DF_1_PIE`), `DT_RELR`, and `DT_RELRSZ`.
- GNU symbol versioning: `SHT_DYNSYM` + linked `SHT_STRTAB`, `SHT_GNU_VERSYM` (`0x6fffffff`, masking the `0x8000` hidden bit), and `SHT_GNU_VERNEED` (`0x6ffffffe`). Preserves zero-symbol ABI feature tags (`GLIBC_ABI_DT_RELR`, `GLIBC_PRIVATE`) alongside numeric versioned tags (`GLIBC_2.38`, `GLIBCXX_3.4.30`, `CXXABI_1.3.13`, `GCC_3.3`).
- Hardening posture: `PIE` (including static-PIE vs DSO vs non-PIE), `RELRO` (`none`, `partial`, `full`), `NX` (`enabled`, `disabled`, `missing`), stack canaries (`.dynsym` with `.symtab` fallback), `_FORTIFY_SOURCE` (`__*_chk` undefined dynamic symbols), and text relocations (`DT_TEXTREL`/`DF_TEXTREL`).

## 4. Distro Targets and Policy Config

Built-in glibc baselines in `DISTRO_BASELINES`: `centos-7` (`2.17`), `amazon-linux-2` (`2.26`), `rhel-8` (`2.28`), `ubuntu-20.04` (`2.31`), `debian-11` (`2.31`), `rhel-9` (`2.34`), `amazon-linux-2023` (`2.34`), `ubuntu-22.04` (`2.35`, `manylinux_2_35`), `debian-12` (`2.36`, `manylinux_2_36`, `DT_RELR`), `ubuntu-24.04` (`2.39`), `rhel-10` (`2.39`), `debian-13` (`2.41`), `fedora-42` (`2.41`), and `ubuntu-26.04` (`2.43`).

Alpine and musl targets (`--target alpine`, `musl`, `alpine-linux`) accept static binaries and pure dynamic musl binaries (`ld-musl-*`) and fail binaries with glibc or libstdc++ dependencies (`BC008`).

TOML-subset policy config files (`-c` / `--config <FILE>`) support `#` comments, scalar/boolean rules, single- and multi-line string arrays (`forbid_abi_tags`, `forbid_needed`, `allow_needed`), and `[max_versions]` tables, reporting 1-based line numbers on syntax or schema errors.

## 5. CLI and Output Formats

```text
bincompat scan <path>... [-r|--recursive] [--all-symbols] [--format <FMT>] [-o <FILE>]
bincompat check <path>... [-c <FILE>] [--target <DISTRO>] [policy flags] [-r] [--fail-fast] [-q] [--all-symbols] [--format <FMT>] [-o <FILE>]
bincompat diff <baseline> <candidate> [-q] [--format <FMT>] [-o <FILE>]
bincompat targets [--format text|json|markdown|github] [-o <FILE>]
bincompat completions <bash|zsh|fish> [-o <FILE>]
```

All report commands support `text`, `json` (RFC 8259), `markdown`, `sarif` (SARIF 2.1.0 with `invocations`, normalized URIs, `BC001`..`BC012` for `check`, `BC101`..`BC106` for `diff`), and `github` (GitHub Actions workflow annotations). Long options accept both `--flag value` and `--flag=value`, and `--` terminates option parsing.

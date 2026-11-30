# bincompat Architecture

## Module Layout

```text
src/
  error.rs        Structured error taxonomy (I/O, ELF validation, CLI usage)
  version.rs      Dotted numeric version parsing, family extraction, Eq/Ord/Hash
  elf.rs          Zero-dependency bounds-checked ELF64 streaming/slice parser
  distro.rs       Built-in Linux distro baselines, aliases, and glibc/musl detection
  policy.rs       Portability, DT_NEEDED, ABI tag, and hardening policy evaluator
  config.rs       Zero-dependency TOML-subset policy config parser
  diff.rs         Baseline vs candidate regression and improvement comparator
  walk.rs         Safe non-symlink-following directory walker with ELF64 sniffing
  report.rs       Single-file and batch formatters (text, JSON, Markdown, SARIF, GitHub)
  completions.rs  Shell completion script generator (bash, zsh, fish)
  lib.rs          Public library API re-exports
  main.rs         Zero-dependency CLI parser, precedence resolver, and exit-code driver
```

## Parsing Pipeline

`analyze_bytes(&[u8])` and `analyze_file(&Path)` share the same `ElfSource` parser pipeline. `analyze_bytes` borrows slices zero-copy, while `analyze_file` reads only headers and relevant metadata sections via `File::seek` and `Read::read_exact` after checking bounds against `file_len`. Linked `SHT_STRTAB` sections are cached per section index, and `SHT_SYMTAB` is only read when `.dynsym` does not already contain a stack canary symbol.

```text
ElfSource (SliceSource or FileSource)
  -> ELF64 Header (magic, class, endianness, e_type, e_machine, e_entry, phoff/shoff)
  -> Section Headers (handles e_shnum == 0 via section 0 sh_size; captures sh0.sh_info)
  -> Program Headers (handles PN_XNUM via sh0.sh_info; reads PT_INTERP, PT_GNU_RELRO, PT_GNU_STACK)
  -> SHT_DYNAMIC (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_TEXTREL, DT_BIND_NOW,
                  DT_FLAGS/DF_TEXTREL/DF_BIND_NOW, DT_FLAGS_1/DF_1_NOW/DF_1_PIE, DT_RELR/DT_RELRSZ)
  -> SHT_GNU_VERNEED (vna_other & 0x7fff -> (library, raw_tag, parsed VersionTag))
  -> SHT_DYNSYM + SHT_GNU_VERSYM (SHN_UNDEF version attribution, stack canary, __*_chk fortify)
  -> Optional SHT_SYMTAB (fallback stack canary check when not found in .dynsym)
  -> BinaryAnalysis (sorted requirements, max_versions per family, abi_tags, hardening posture)
```

## Multi-Binary Discovery and Policy Resolution

When `scan` or `check` receives a directory, multiple paths, or `-r`/`--recursive`, `walk::discover_targets` traverses directories sorted lexicographically using `fs::symlink_metadata`. Symlinks (directory cycles, file aliases, and dangling links) are never followed. Regular files inside walked directories are sniffed by reading the first 5 bytes (`\x7fELF\x02`), skipping scripts, docs, and ELF32 binaries into `skipped_non_elf`. Explicit single file arguments bypass magic sniffing and keep strict single-file output and error reporting.

For `check`, policy rules merge in deterministic order: config file `target`, then config file overrides, then CLI `--target`, then explicit CLI flags.

## Safety and Verification Strategy

- Endian-aware checked readers slice explicitly with `get(off..end)` and convert via `from_le_bytes` / `from_be_bytes`. `#![forbid(unsafe_code)]` is enforced on both library and binary crates.
- All section offsets, table lengths, and `Elf64_Verneed`/`Elf64_Vernaux` relative chains use checked arithmetic, bounds validation against `file_len` prior to allocation, visited-offset cycle guards, and duplicate `vna_other` checks.
- Pure-Rust synthetic ELF64 fixtures in `tests/synthetic_elf.rs`, `tests/diff_and_formats.rs`, `tests/cli_batch.rs`, and `tests/cli_e2e.rs` cover LE/BE parsing, `PN_XNUM`, extended `e_shnum`, static-PIE, `DT_RELR`, `DT_TEXTREL`/`DF_TEXTREL`, `_FORTIFY_SOURCE`, streaming vs in-memory parity on 4 MiB padded and corrupt fixtures, byte-by-byte truncation, TOML config parsing, recursive walks with symlink cycles, all 5 output formats, and shell completions.
- Live Linux ground-truth tests in `tests/readelf_ground_truth.rs` compare `bincompat` directly against GNU `readelf` on system binaries and freshly compiled `g++` binaries.

use std::fmt::Write;

use crate::distro::DISTRO_BASELINES;

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const RELEASE_DATE: &str = "2027-01-01";

/// Renders a complete Unix `man(1)` roff manual page for `bincompat`.
pub fn render_manpage() -> String {
    let mut out = String::with_capacity(12 * 1024);

    let _ = writeln!(
        out,
        ".TH BINCOMPAT 1 \"{RELEASE_DATE}\" \"bincompat {VERSION_STR}\" \"User Commands\""
    );
    let _ = writeln!(out, ".SH NAME");
    let _ = writeln!(
        out,
        "bincompat \\- zero-dependency ELF64 Linux binary portability and hardening CI gate"
    );

    let _ = writeln!(out, ".SH SYNOPSIS");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B scan\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR..."
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B check\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR..."
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B matrix\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR..."
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B diff\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIBASELINE\\fR \\fICANDIDATE\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B exports\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIPATH\\fR..."
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B tree\n[\\fIOPTIONS\\fR] [\\fB\\-\\-\\fR] \\fIBINARY\\fR"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B init\n[\\fIPATH\\fR] [\\fB\\-\\-target\\fR \\fIDISTRO\\fR] [\\fB\\-\\-force\\fR] [\\fB\\-\\-stdout\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B explain\n\\fIRULE_ID\\fR | \\fB\\-\\-list\\fR [\\fB\\-\\-format\\fR \\fItext|json\\fR] [\\fB\\-o\\fR \\fIFILE\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B targets\n[\\fB\\-\\-format\\fR \\fIFMT\\fR] [\\fB\\-o\\fR \\fIFILE\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B host\n[\\fB\\-\\-sysroot\\fR \\fIDIR\\fR] [\\fB\\-\\-format\\fR \\fIFMT\\fR] [\\fB\\-o\\fR \\fIFILE\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        ".B completions\n\\fIbash|zsh|fish|powershell\\fR [\\fB\\-o\\fR \\fIFILE\\fR]"
    );
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(out, ".B man\n[\\fB\\-o\\fR \\fIFILE\\fR]");
    let _ = writeln!(out, ".br");
    let _ = writeln!(out, ".B bincompat");
    let _ = writeln!(
        out,
        "\\fB\\-h\\fR | \\fB\\-\\-help\\fR | \\fB\\-V\\fR | \\fB\\-\\-version\\fR"
    );

    let _ = writeln!(out, ".SH DESCRIPTION");
    let _ = writeln!(
        out,
        ".B bincompat\n\
        is a static ELF64 analyzer built in zero-dependency safe Rust (#![forbid(unsafe_code)]). \
        It inspects dynamic linker paths (PT_INTERP), shared library dependencies (DT_NEEDED), \
        runtime search paths (DT_RPATH and DT_RUNPATH), GNU symbol version requirements \
        (SHT_GNU_VERNEED and SHT_GNU_VERSYM, masking the 0x8000 hidden bit), non-numeric linker \
        ABI tags (such as GLIBC_ABI_DT_RELR and DT_RELR), binary hardening posture \
        (PIE, RELRO, NX stack, stack canaries, _FORTIFY_SOURCE, DT_TEXTREL/DF_TEXTREL), and \
        PT_GNU_PROPERTY/.note.gnu.property hardware security and microarchitecture metadata \
        (Intel CET IBT/SHSTK, ARM64 BTI/PAC, and x86\\-64 ISA levels v1 through v4)."
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "Section-header-stripped ELF64 binaries (e_shoff == 0) are parsed automatically via \
        PT_DYNAMIC and PT_LOAD address translation using SYSV DT_HASH or GNU DT_GNU_HASH symbol \
        counts. File analysis uses bounded seek/read streaming I/O rather than loading full \
        executable code segments into memory."
    );
    let _ = writeln!(out, ".PP");
    let _ = writeln!(
        out,
        "All value-taking long options accept both \\fB\\-\\-flag value\\fR and \
        \\fB\\-\\-flag=value\\fR syntax. Use \\fB\\-\\-\\fR to end option parsing before paths \
        starting with '\\-'."
    );

    let _ = writeln!(out, ".SH SUBCOMMANDS");

    let _ = writeln!(out, ".SS scan");
    let _ = writeln!(
        out,
        "Inspect one or more ELF64 binaries or directories and report metadata, symbol version \
        requirements, hardening flags, GNU properties, and Linux distribution compatibility."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Descend recursively into subdirectories (never follows symlinked directories)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude files or directories matching \\fIGLOB\\fR (*, ?, **) during directory scans (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-all\\-symbols");
    let _ = writeln!(
        out,
        "List all versioned and fortified symbols without sample truncation."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-summary");
    let _ = writeln!(
        out,
        "Aggregate fleet-wide architecture, ELF kind, and max GLIBC/GLIBCXX histograms (supports \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, and \\fBcsv\\fR)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" FMT\"");
    let _ = writeln!(
        out,
        "Output format: \\fBtext\\fR (default), \\fBjson\\fR, \\fBmarkdown\\fR (or \\fBmd\\fR), \\fBsarif\\fR, \\fBgithub\\fR, \\fBhtml\\fR (self-contained dark/light zero-JS HTML report), \\fBjunit\\fR (JUnit XML 1.0 test report), \\fBcsv\\fR (strict RFC 4180 table), or \\fBcyclonedx\\fR (CycloneDX 1.5 JSON SBOM with SHA-256 hashes, hardening metadata, and DT_NEEDED dependency graph)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-o \", \" \\-\\-out \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Write the rendered report to \\fIFILE\\fR instead of stdout."
    );

    let _ = writeln!(out, ".SS check");
    let _ = writeln!(
        out,
        "Evaluate one or more ELF64 binaries or directories against portability and hardening \
        policy constraints. Exits 0 on pass and 1 on policy violations."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-c \", \" \\-\\-config \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Load policy rules from a TOML config file. Precedence: config target, config overrides, CLI \\-\\-target, CLI explicit overrides."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-target \" DISTRO\"");
    let _ = writeln!(
        out,
        "Apply a built-in Linux distribution baseline (see TARGET PRESETS)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-glibc \" VER\"");
    let _ = writeln!(
        out,
        "Fail if any imported symbol requires GLIBC newer than \\fIVER\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-glibcxx \" VER\"");
    let _ = writeln!(
        out,
        "Fail if any imported symbol requires GLIBCXX newer than \\fIVER\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-cxxabi \" VER\"");
    let _ = writeln!(
        out,
        "Fail if any imported symbol requires CXXABI newer than \\fIVER\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-version \" PREFIX=VER\"");
    let _ = writeln!(
        out,
        "Fail if version family \\fIPREFIX\\fR exceeds \\fIVER\\fR (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-forbid\\-abi\\-tag \" TAG\"");
    let _ = writeln!(
        out,
        "Fail if non-numeric ABI tag \\fITAG\\fR (for example GLIBC_ABI_DT_RELR or DT_RELR) is present (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-forbid\\-needed \" SONAME\"");
    let _ = writeln!(
        out,
        "Fail if any DT_NEEDED entry matches exact \\fISONAME\\fR or unversioned .so prefix (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-allow\\-needed \" SONAME\"");
    let _ = writeln!(
        out,
        "Fail if any DT_NEEDED entry is outside the configured allowlist (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-allow\\-symbol \" SPEC\"");
    let _ = writeln!(
        out,
        "Suppress matching symbol(s) from version ceiling checks using \\fISYM\\fR or \\fISYM@TAG\\fR with * and ? globs (repeatable). Never suppresses zero-symbol ABI tags."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-weak\\-symbols");
    let _ = writeln!(
        out,
        "Suppress weak undefined symbols (STB_WEAK) from version ceiling violations."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-forbid\\-rpath");
    let _ = writeln!(out, "Fail if DT_RPATH or DT_RUNPATH is present.");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-forbid\\-textrel");
    let _ = writeln!(
        out,
        "Fail if DT_TEXTREL or DF_TEXTREL text relocations are present."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-pie");
    let _ = writeln!(
        out,
        "Fail if the binary is not position-independent (PIE or DSO)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-require\\-relro \" partial|full\"");
    let _ = writeln!(
        out,
        "Fail if RELRO protection is below the requested level."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-nx");
    let _ = writeln!(out, "Fail if PT_GNU_STACK is missing or executable.");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-canary");
    let _ = writeln!(out, "Fail if no stack canary symbol reference is found.");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-fortify");
    let _ = writeln!(
        out,
        "Fail if a dynamic glibc binary imports no _FORTIFY_SOURCE __*_chk symbols."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-cet");
    let _ = writeln!(
        out,
        "Fail if an x86\\-64 binary lacks Intel CET IBT and SHSTK GNU properties."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-bti");
    let _ = writeln!(
        out,
        "Fail if an AArch64 binary lacks the ARM64 BTI GNU property."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-pac");
    let _ = writeln!(
        out,
        "Fail if an AArch64 binary lacks the ARM64 PAC GNU property."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-x86\\-isa \" v1|v2|v3|v4\"");
    let _ = writeln!(
        out,
        "Fail if GNU_PROPERTY_X86_ISA_1_NEEDED exceeds the given x86\\-64 microarchitecture level."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-hardening");
    let _ = writeln!(
        out,
        "Enable PIE, full RELRO, NX stack, and stack canary checks."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-baseline \" FILE\"");
    let _ = writeln!(
        out,
        "Suppress pre-existing BC001\\-BC016 violations already present in a saved \\fBscan\\fR or \\fBcheck\\fR JSON snapshot, failing CI only on new rule violations, higher symbol version floors, newly introduced offending symbols, weaker hardening levels, or new binaries."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exports\\-baseline \" FILE\"");
    let _ = writeln!(
        out,
        "Compare shared-library exported symbols and DT_VERDEF version definitions against a saved \\fBexports\\fR or \\fBscan\\fR JSON snapshot, enforcing BC201\\-BC203 alongside portability and hardening checks (matches by SONAME first, then filename basename)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-tree");
    let _ = writeln!(
        out,
        "Resolve all transitive DT_NEEDED shared libraries statically (reusing \\fBtree\\fR resolution) and evaluate the policy against the root binary and every unique resolved library."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-L \", \" \\-\\-search\\-path \" \" \\fIDIR\\fR");
    let _ = writeln!(
        out,
        "Additional library search directory for \\fB\\-\\-tree\\fR (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-sysroot \" DIR\"");
    let _ = writeln!(
        out,
        "Prefix absolute DT_RPATH/DT_RUNPATH entries and standard system library dirs with \\fIDIR\\fR during \\fB\\-\\-tree\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-use\\-env");
    let _ = writeln!(
        out,
        "Also search LD_LIBRARY_PATH during \\fB\\-\\-tree\\fR resolution."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-no\\-default\\-paths");
    let _ = writeln!(
        out,
        "Skip standard system library search directories during \\fB\\-\\-tree\\fR resolution."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-depth \" N\"");
    let _ = writeln!(
        out,
        "Maximum transitive resolution depth for \\fB\\-\\-tree\\fR (default: 32)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-fail\\-on\\-missing");
    let _ = writeln!(
        out,
        "Fail a \\fB\\-\\-tree\\fR check (exit 1) if any DT_NEEDED dependency cannot be resolved."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Descend recursively into subdirectories (never follows symlinks)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude matching files or directories during directory checks (repeatable; merges with config exclude)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-fail\\-fast");
    let _ = writeln!(out, "Stop a batch check after the first failing binary.");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-all\\-symbols");
    let _ = writeln!(
        out,
        "List all offending and fortified symbols without truncation."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-summary");
    let _ = writeln!(
        out,
        "Aggregate fleet-wide pass/warn/fail totals, arch/kind and GLIBC/GLIBCXX histograms, rule violation counts, and top offending symbols/DSOs (supports \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, and \\fBcsv\\fR; preserves exit code 1 on violations)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-q \", \" \\-\\-quiet");
    let _ = writeln!(
        out,
        "Suppress stdout report when the policy check passes (exit 0)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" FMT\" \" , \" \\-o \" \" FILE");
    let _ = writeln!(out, "Select output format and optional output file.");

    let _ = writeln!(out, ".SS matrix");
    let _ = writeln!(
        out,
        "Parse each ELF64 binary (single file, \\fB\\-r\\fR directory tree, or \\fB\\-\\-tree\\fR \
        transitive dependency closure) once and evaluate compatibility against all 15 built-in \
        Linux distribution baselines (14 glibc distros plus \\fBalpine\\fR/musl) or a filtered \
        subset via \\fB\\-\\-targets\\fR. Reports per-binary and overall supported targets, \
        oldest compatible glibc target, and exact blocking rule codes (BC001\\-BC016) with \
        offending symbol floors or missing hardening controls."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-targets \" LIST\"");
    let _ = writeln!(
        out,
        "Comma-separated list of distribution target IDs or aliases (including \\fBhost\\fR / \\fBnative\\fR) to evaluate (repeatable; default: all 15 built-in targets)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-include\\-host");
    let _ = writeln!(
        out,
        "Append the detected Linux host (or \\fB\\-\\-sysroot\\fR) ABI as a \\fBhost\\fR column alongside the selected or default distro targets."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-c \", \" \\-\\-config \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Load shared policy modifiers (hardening rules, \\fBallow_symbols\\fR, \\fBignore_weak_symbols\\fR, \\fBexclude\\fR) applied across every evaluated matrix target."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-allow\\-symbol \" SPEC\"");
    let _ = writeln!(
        out,
        "Suppress matching symbol(s) from version ceiling checks across all targets (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-weak\\-symbols");
    let _ = writeln!(
        out,
        "Suppress weak undefined symbols (STB_WEAK) from version ceiling checks across all targets."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-require\\-hardening");
    let _ = writeln!(
        out,
        "Require PIE, full RELRO, NX stack, and stack canary across all targets (individual \\fB\\-\\-require\\-*\\fR, \\fB\\-\\-forbid\\-*\\fR, \\fB\\-\\-allow\\-needed\\fR, and \\fB\\-\\-max\\-x86\\-isa\\fR flags are also supported)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-tree");
    let _ = writeln!(
        out,
        "Resolve all transitive DT_NEEDED shared libraries statically (honoring \\fB\\-L\\fR/\\fB\\-\\-search\\-path\\fR, \\fB\\-\\-sysroot\\fR, \\fB\\-\\-use\\-env\\fR, \\fB\\-\\-no\\-default\\-paths\\fR, and \\fB\\-\\-max\\-depth\\fR) and evaluate the full closure. \\fB\\-\\-sysroot\\fR may also be passed without \\fB\\-\\-tree\\fR when \\fB\\-\\-include\\-host\\fR or \\fB\\-\\-targets host\\fR is active."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Descend recursively into subdirectories (never follows symlinked directories)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude files or directories matching \\fIGLOB\\fR during directory scans (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" text|json|markdown|html|csv\"");
    let _ = writeln!(
        out,
        "Output format: \\fBtext\\fR (default), \\fBjson\\fR, \\fBmarkdown\\fR, \\fBhtml\\fR (zero-JS offline compatibility grid), or \\fBcsv\\fR (RFC 4180 table with path, arch, oldest_glibc_target, and per-target PASS/FAIL:<rules> cells)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-theme \" auto|dark|light\"");
    let _ = writeln!(
        out,
        "Color theme for \\fB\\-\\-format html\\fR: \\fBauto\\fR (default), \\fBdark\\fR, or \\fBlight\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-o \", \" \\-\\-out \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Write the rendered matrix report to \\fIFILE\\fR instead of stdout."
    );

    let _ = writeln!(out, ".SS diff");
    let _ = writeln!(
        out,
        "Compare baseline and candidate ELF64 binaries, directory trees, or saved \
        \\fBbincompat scan \\-\\-format json\\fR snapshots for regressions and improvements. \
        Either side may be a live ELF64 binary, directory, or JSON snapshot (single-binary or \
        batch). When both sides are directories or batch snapshots, ELF64 files are paired by \
        normalized relative path; exit 1 is returned if any matched binary has regressions, while \
        added and removed binaries are listed as inventory changes."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Descend recursively into subdirectories when diffing two directories."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude files or directories matching \\fIGLOB\\fR during directory diffs (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-needed");
    let _ = writeln!(
        out,
        "Ignore DT_NEEDED library additions and removals (BC101)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-rpath");
    let _ = writeln!(out, "Ignore DT_RPATH and DT_RUNPATH changes (BC104).");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-interp");
    let _ = writeln!(out, "Ignore PT_INTERP dynamic linker path changes (BC106).");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-hardening");
    let _ = writeln!(
        out,
        "Ignore hardening (BC105) and GNU_PROPERTY_X86_ISA_1_NEEDED (BC107) changes."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-check\\-exports");
    let _ = writeln!(
        out,
        "Explicitly audit exported dynamic symbols and DT_VERDEF nodes (BC201\\-BC203) even when inputs are not both shared libraries."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-ignore\\-exports");
    let _ = writeln!(
        out,
        "Skip automatic exported ABI auditing (BC201\\-BC203) when comparing shared libraries."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-q \", \" \\-\\-quiet");
    let _ = writeln!(
        out,
        "Suppress stdout report when diff finds zero regressions (exit 0)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" FMT\" \" , \" \\-o \" \" FILE");
    let _ = writeln!(
        out,
        "Select output format (\\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, \\fBsarif\\fR, \\fBgithub\\fR, \\fBhtml\\fR, \\fBjunit\\fR, or \\fBcsv\\fR) and optional output file."
    );

    let _ = writeln!(out, ".SS exports");
    let _ = writeln!(
        out,
        "Inspect exported ELF64 dynamic symbols and GNU symbol version definitions \
        (SHT_GNU_VERDEF / DT_VERDEF, including section-header-stripped binaries via PT_DYNAMIC). \
        Pairs defined global, weak, and unique symbols (STV_DEFAULT and STV_PROTECTED) with \
        SHT_GNU_VERSYM to distinguish default @@VER exports from hidden compatibility @VER symbols."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-r \", \" \\-\\-recursive");
    let _ = writeln!(
        out,
        "Descend recursively into subdirectories (never follows symlinked directories)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-exclude \" GLOB\"");
    let _ = writeln!(
        out,
        "Exclude files or directories matching \\fIGLOB\\fR (*, ?, **) during directory scans (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-filter \" GLOB\"");
    let _ = writeln!(
        out,
        "Only display exported symbols whose bare or version-qualified name matches \\fIGLOB\\fR (*, ?)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-summary");
    let _ = writeln!(
        out,
        "Aggregate exported ABI inventory across one or more binaries by version tag, symbol type, binding, and visibility (supports \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, and \\fBcsv\\fR)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" FMT\"");
    let _ = writeln!(
        out,
        "Output format: \\fBtext\\fR (default), \\fBjson\\fR, \\fBmarkdown\\fR (\\fBmd\\fR), \\fBhtml\\fR, or \\fBcsv\\fR (RFC 4180 per-symbol table); with \\fB\\-\\-summary\\fR, accepts \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, or \\fBcsv\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-theme \" auto|dark|light\"");
    let _ = writeln!(
        out,
        "Color theme for \\fB\\-\\-format html\\fR reports (default: \\fBauto\\fR)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-o \", \" \\-\\-out \" \" \\fIFILE\\fR");
    let _ = writeln!(
        out,
        "Write the rendered report to \\fIFILE\\fR instead of stdout."
    );

    let _ = writeln!(out, ".SS tree");
    let _ = writeln!(
        out,
        "Statically resolve the recursive ELF64 DT_NEEDED dependency tree for \\fIBINARY\\fR without \
        executing the target binary or dynamic linker (safe alternative to \\fBldd\\fR(1)). \
        Search order matches ELF loader semantics: DT_RPATH (inherited when no DT_RUNPATH is set), \
        \\fB\\-\\-search\\-path\\fR, optional LD_LIBRARY_PATH (\\fB\\-\\-use\\-env\\fR), DT_RUNPATH, \
        and standard system directories. Expands $ORIGIN/${{ORIGIN}} and $LIB/${{LIB}}, validates \
        matching ELF64 class, endianness, and e_machine, detects dependency cycles, and computes a \
        merged transitive symbol-version and distribution compatibility summary."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-L \", \" \\-\\-search\\-path \" \" \\fIDIR\\fR");
    let _ = writeln!(
        out,
        "Additional library search directory checked after DT_RPATH (repeatable)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-sysroot \" DIR\"");
    let _ = writeln!(
        out,
        "Prefix absolute DT_RPATH/DT_RUNPATH entries and standard system library directories with \\fIDIR\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-use\\-env");
    let _ = writeln!(
        out,
        "Also search directories listed in LD_LIBRARY_PATH (disabled by default for deterministic CI runs)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-no\\-default\\-paths");
    let _ = writeln!(
        out,
        "Skip standard system library search directories (/lib64, /usr/lib64, multiarch dirs, /lib, /usr/lib)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-max\\-depth \" N\"");
    let _ = writeln!(
        out,
        "Maximum transitive resolution depth (default: 32; must be at least 1)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-fail\\-on\\-missing");
    let _ = writeln!(
        out,
        "Exit with status 1 if any DT_NEEDED library cannot be resolved."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BR \\-q \", \" \\-\\-quiet");
    let _ = writeln!(
        out,
        "Suppress stdout report when no dependencies are missing."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-format \" FMT\" \" , \" \\-o \" \" FILE");
    let _ = writeln!(
        out,
        "Select output format (\\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR, \\fBhtml\\fR, Graphviz \\fBdot\\fR, strict RFC 4180 \\fBcsv\\fR, or CycloneDX 1.5 \\fBcyclonedx\\fR) and optional output file."
    );

    let _ = writeln!(out, ".SS init");
    let _ = writeln!(
        out,
        "Generate an annotated, ready-to-use starter \\fIbincompat.toml\\fR policy configuration \
        (default path: \\fI./bincompat.toml\\fR). Refuses to overwrite an existing file unless \
        \\fB\\-\\-force\\fR is passed."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".BI \\-\\-target \" DISTRO\"");
    let _ = writeln!(
        out,
        "Set the starter target Linux distribution baseline (default: \\fBrhel\\-8\\fR; accepts any built-in target or alias from \\fBbincompat targets\\fR)."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-force");
    let _ = writeln!(out, "Overwrite the output file if it already exists.");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B \\-\\-stdout");
    let _ = writeln!(
        out,
        "Write the starter configuration to stdout instead of creating a file on disk."
    );

    let _ = writeln!(out, ".SS explain");
    let _ = writeln!(
        out,
        "Print the ELF surface, portability/security impact, and gcc/clang/rustc/ld remediation \
        flags for any check, diff, or exported ABI rule ID (\\fBBC001\\fR..=\\fBBC016\\fR, \
        \\fBBC101\\fR..=\\fBBC107\\fR, \\fBBC201\\fR..=\\fBBC203\\fR, case-insensitive), or pass \
        \\fB\\-\\-list\\fR to show all 26 rules in \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR \
        (\\fBmd\\fR), or \\fBcsv\\fR format."
    );

    let _ = writeln!(out, ".SS targets");
    let _ = writeln!(
        out,
        "List built-in Linux distribution compatibility baselines in \\fBtext\\fR, \\fBjson\\fR, \
        \\fBmarkdown\\fR (\\fBmd\\fR), \\fBgithub\\fR, \\fBhtml\\fR, or \\fBcsv\\fR format."
    );

    let _ = writeln!(out, ".SS host");
    let _ = writeln!(
        out,
        "Detect the running Linux host (or an extracted root filesystem via \\fB\\-\\-sysroot\\fR \
        \\fIDIR\\fR) runtime ABI by reading \\fI/etc/os-release\\fR, \\fI/proc/sys/kernel/osrelease\\fR, \
        and ELF64 \\fB.gnu.version_d\\fR tables in \\fIlibc.so.6\\fR, \\fIlibstdc++.so.6\\fR, and \
        \\fIlibgcc_s.so.1\\fR (or \\fIld-musl-*.so.1\\fR) without spawning external tools. Supports \
        \\fB\\-\\-format\\fR \\fBtext\\fR, \\fBjson\\fR, \\fBmarkdown\\fR (\\fBmd\\fR), \\fBtoml\\fR (exporting a portable \\fIbincompat.toml\\fR policy pinned to the host ABI), or strict RFC 4180 \\fBcsv\\fR."
    );

    let _ = writeln!(out, ".SS completions");
    let _ = writeln!(
        out,
        "Generate a shell completion script for \\fBbash\\fR, \\fBzsh\\fR, \\fBfish\\fR, or \\fBpowershell\\fR (aliases: \\fBpwsh\\fR, \\fBps\\fR, \\fBps1\\fR)."
    );

    let _ = writeln!(out, ".SS man");
    let _ = writeln!(
        out,
        "Write this Unix \\fBman\\fR(1) roff manual page to stdout or \\fB\\-o\\fR/\\fB\\-\\-out\\fR \\fIFILE\\fR."
    );

    let _ = writeln!(out, ".SH TARGET PRESETS");
    let _ = writeln!(
        out,
        "Built-in \\fB\\-\\-target\\fR glibc distribution presets:"
    );
    for d in DISTRO_BASELINES {
        let relr = if d.supports_dt_relr { "yes" } else { "no" };
        let _ = writeln!(out, ".TP");
        let _ = writeln!(out, ".B {}", roff_escape(d.id));
        let _ = writeln!(
            out,
            "{} (GLIBC {}, GLIBCXX {}, DT_RELR: {}).",
            roff_escape(d.display_name),
            roff_escape(d.glibc),
            roff_escape(d.glibcxx),
            relr
        );
    }
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B alpine");
    let _ = writeln!(
        out,
        "Alpine / musl target (aliases: \\fBmusl\\fR, \\fBalpine\\-linux\\fR). Allows static and pure musl binaries while rejecting dynamic glibc dependencies."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B host");
    let _ = writeln!(
        out,
        "Native Linux host target (alias: \\fBnative\\fR). Detects the running Linux host ABI (or musl runtime) at check time from ELF64 version tables."
    );

    let _ = writeln!(out, ".SH CONFIGURATION FILE");
    let _ = writeln!(
        out,
        "Pass \\fB\\-c\\fR/\\fB\\-\\-config\\fR \\fIbincompat.toml\\fR to \\fBcheck\\fR to load \
        policy rules from a TOML file. Supported root keys:"
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(
        out,
        ".BR target \", \" max_glibc \", \" max_glibcxx \", \" max_cxxabi \", \" max_x86_isa \", \" baseline \", \" exports_baseline"
    );
    let _ = writeln!(
        out,
        "String baseline target, version/ISA ceilings, and optional paths to a violation-suppression baseline or JSON exports ABI baseline."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(
        out,
        ".BR forbid_abi_tags \", \" forbid_needed \", \" allow_needed \", \" allow_symbols \", \" exclude"
    );
    let _ = writeln!(
        out,
        "String arrays for ABI tags, SONAME rules, symbol suppressions, and walk exclude globs."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(
        out,
        ".BR forbid_rpath \", \" forbid_textrel \", \" require_pie \", \" require_nx \", \" require_canary \", \" require_fortify \", \" require_cet \", \" require_bti \", \" require_pac \", \" require_hardening \", \" ignore_weak_symbols"
    );
    let _ = writeln!(out, "Boolean flags (\\fBtrue\\fR or \\fBfalse\\fR).");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B require_relro");
    let _ = writeln!(
        out,
        "String value: \\fB\"none\"\\fR, \\fB\"partial\"\\fR, or \\fB\"full\"\\fR."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B [max_versions]");
    let _ = writeln!(
        out,
        "Table mapping arbitrary version families (such as \\fBGCC\\fR or \\fBCXXABI\\fR) to dotted version strings."
    );

    let _ = writeln!(out, ".SH SARIF RULE CODES");
    let _ = writeln!(out, ".SS Policy Check Rules (BC001\\-BC016)");
    for (id, name, desc) in [
        ("BC001", "SymbolVersionExceeded", "Imported versioned symbol exceeds configured version ceiling."),
        ("BC002", "ForbiddenAbiTag", "Binary requires a forbidden non-numeric ABI tag (such as GLIBC_ABI_DT_RELR or DT_RELR)."),
        ("BC003", "ForbiddenRpath", "Binary contains a forbidden DT_RPATH or DT_RUNPATH entry."),
        ("BC004", "MissingPie", "Binary is not compiled as a position-independent executable or DSO."),
        ("BC005", "InsufficientRelro", "Binary does not meet the required RELRO level."),
        ("BC006", "MissingNx", "Binary lacks a non-executable PT_GNU_STACK segment."),
        ("BC007", "MissingStackCanary", "Binary has no stack canary symbol reference."),
        ("BC008", "IncompatibleLibc", "Dynamic C library (glibc vs musl) does not match the target distribution."),
        ("BC009", "ForbiddenNeededLibrary", "Binary declares a forbidden DT_NEEDED shared library dependency."),
        ("BC010", "DisallowedNeededLibrary", "Binary declares a DT_NEEDED dependency outside the allowlist."),
        ("BC011", "MissingFortify", "Dynamic glibc binary imports no _FORTIFY_SOURCE __*_chk symbols."),
        ("BC012", "ForbiddenTextrel", "Binary contains text relocations (DT_TEXTREL or DF_TEXTREL)."),
        ("BC013", "MissingCet", "x86-64 binary lacks Intel CET IBT and SHSTK GNU property flags."),
        ("BC014", "MissingBti", "AArch64 binary lacks the ARM64 BTI GNU property flag."),
        ("BC015", "MissingPac", "AArch64 binary lacks the ARM64 PAC GNU property flag."),
        ("BC016", "X86IsaNoteExceeded", "GNU_PROPERTY_X86_ISA_1_NEEDED exceeds the configured x86-64 ISA ceiling."),
    ] {
        let _ = writeln!(out, ".TP");
        let _ = writeln!(out, ".B {id} ({name})");
        let _ = writeln!(out, "{}", roff_escape(desc));
    }

    let _ = writeln!(
        out,
        ".SS Diff Regression Rules (BC101\\-BC107, BC201\\-BC203)"
    );
    for (id, name, desc) in [
        ("BC101", "AddedNeededLibrary", "Candidate binary introduced a new DT_NEEDED shared library dependency."),
        ("BC102", "SymbolVersionBumped", "Candidate binary raised a required symbol version floor."),
        ("BC103", "AddedAbiTag", "Candidate binary introduced a new non-numeric ABI tag or DT_RELR."),
        ("BC104", "AddedRpath", "Candidate binary introduced a DT_RPATH or DT_RUNPATH entry."),
        ("BC105", "HardeningRegressed", "Candidate binary weakened a binary hardening control (PIE, RELRO, NX, stack canary, fortify, textrel, CET, BTI, or PAC)."),
        ("BC106", "InterpreterChanged", "Candidate binary changed its PT_INTERP dynamic linker path."),
        ("BC107", "X86IsaNoteBumped", "Candidate binary raised its required GNU_PROPERTY_X86_ISA_1_NEEDED microarchitecture level."),
        ("BC201", "RemovedExportedSymbol", "Candidate shared library removed a previously exported dynamic symbol."),
        ("BC202", "ExportedVersionDefChanged", "Candidate shared library removed or altered an exported DT_VERDEF symbol version definition."),
        ("BC203", "IncompatibleExportChange", "Candidate shared library changed an exported symbol type, visibility, or default @@VER status."),
    ] {
        let _ = writeln!(out, ".TP");
        let _ = writeln!(out, ".B {id} ({name})");
        let _ = writeln!(out, "{}", roff_escape(desc));
    }

    let _ = writeln!(out, ".SH EXIT STATUS");
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 0");
    let _ = writeln!(
        out,
        "Scan, matrix, exports, tree, init, explain, targets, completions, or manpage succeeded; policy check passed; or diff found zero regressions."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 1");
    let _ = writeln!(
        out,
        "Policy check reported one or more violations, diff detected one or more regressions, or tree \\-\\-fail\\-on\\-missing found unresolved dependencies."
    );
    let _ = writeln!(out, ".TP");
    let _ = writeln!(out, ".B 2");
    let _ = writeln!(
        out,
        "Usage error, invalid config file, I/O error, no ELF64 binaries found, or corrupt/unsupported ELF file."
    );

    let _ = writeln!(out, ".SH EXAMPLES");
    let _ = writeln!(out, ".EX");
    let _ = writeln!(out, "bincompat scan /usr/bin/env");
    let _ = writeln!(
        out,
        "bincompat check \\-r ./dist \\-\\-config=bincompat.toml \\-\\-exclude='*.debug'"
    );
    let _ = writeln!(
        out,
        "bincompat check ./app \\-\\-target=rhel\\-8 \\-\\-require\\-hardening \\-\\-require\\-cet \\-\\-max\\-x86\\-isa=v2"
    );
    let _ = writeln!(
        out,
        "bincompat matrix \\-r ./dist \\-\\-targets=centos\\-7,rhel\\-8,ubuntu\\-22.04,alpine \\-\\-format=html \\-o matrix.html"
    );
    let _ = writeln!(
        out,
        "bincompat matrix \\-r ./dist \\-\\-format=csv \\-o matrix.csv"
    );
    let _ = writeln!(out, "bincompat init \\-\\-target=rhel\\-8");
    let _ = writeln!(
        out,
        "bincompat diff \\-r ./releases/v1 ./releases/v2 \\-\\-ignore\\-rpath \\-\\-format=sarif \\-o diff.sarif"
    );
    let _ = writeln!(
        out,
        "bincompat diff baseline.json ./build/app \\-\\-format=html \\-o diff-report.html"
    );
    let _ = writeln!(
        out,
        "bincompat check \\-\\-tree ./build/app \\-\\-target=rhel\\-8 \\-L ./dist/lib \\-\\-fail\\-on\\-missing"
    );
    let _ = writeln!(
        out,
        "bincompat tree ./build/app \\-\\-sysroot=/mnt/rootfs \\-\\-fail\\-on\\-missing"
    );
    let _ = writeln!(
        out,
        "bincompat tree ./build/app \\-\\-format=dot \\-o deps.dot"
    );
    let _ = writeln!(
        out,
        "bincompat tree ./build/app \\-L ./dist/lib \\-\\-format=cyclonedx \\-o sbom.cdx.json"
    );
    let _ = writeln!(
        out,
        "bincompat check \\-r ./dist \\-\\-target=rhel\\-8 \\-\\-summary \\-\\-format=csv"
    );
    let _ = writeln!(
        out,
        "bincompat exports /usr/lib/libz.so.1 \\-\\-filter='deflate*' \\-\\-format=html \\-\\-theme=dark \\-o exports.html"
    );
    let _ = writeln!(
        out,
        "bincompat exports \\-r /usr/lib \\-\\-summary \\-\\-format=csv \\-o exports-summary.csv"
    );
    let _ = writeln!(out, "bincompat explain BC002");
    let _ = writeln!(out, "bincompat explain \\-\\-list \\-\\-format=csv");
    let _ = writeln!(out, "bincompat targets \\-\\-format=csv");
    let _ = writeln!(out, "bincompat host \\-\\-format=json");
    let _ = writeln!(out, "bincompat host \\-\\-format=toml \\-o bincompat.toml");
    let _ = writeln!(out, "bincompat check ./build/app \\-\\-target=host");
    let _ = writeln!(
        out,
        "bincompat man \\-o /usr/local/share/man/man1/bincompat.1"
    );
    let _ = writeln!(out, ".EE");

    let _ = writeln!(out, ".SH SEE ALSO");
    let _ = writeln!(out, ".BR readelf (1),");
    let _ = writeln!(out, ".BR ldd (1),");
    let _ = writeln!(out, ".BR ld.so (8)");

    out
}

fn roff_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\e"),
            '-' => out.push_str("\\-"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_complete_deterministic_manpage_with_all_commands_rules_and_targets() {
        let first = render_manpage();
        let second = render_manpage();
        assert_eq!(first, second);

        assert!(first.starts_with(".TH BINCOMPAT 1 "));
        assert!(first.contains(VERSION_STR));

        for section in [
            ".SH NAME",
            ".SH SYNOPSIS",
            ".SH DESCRIPTION",
            ".SH SUBCOMMANDS",
            ".SH TARGET PRESETS",
            ".SH CONFIGURATION FILE",
            ".SH SARIF RULE CODES",
            ".SH EXIT STATUS",
            ".SH EXAMPLES",
            ".SH SEE ALSO",
        ] {
            assert!(first.contains(section), "manpage missing {section}");
        }

        for sub in [
            "scan",
            "check",
            "matrix",
            "diff",
            "exports",
            "tree",
            "init",
            "explain",
            "targets",
            "host",
            "completions",
            "man",
        ] {
            assert!(
                first.contains(&format!(".SS {sub}")),
                "manpage missing subcommand section .SS {sub}"
            );
        }

        for code in [
            "BC001", "BC002", "BC003", "BC004", "BC005", "BC006", "BC007", "BC008", "BC009",
            "BC010", "BC011", "BC012", "BC013", "BC014", "BC015", "BC016", "BC101", "BC102",
            "BC103", "BC104", "BC105", "BC106", "BC107", "BC201", "BC202", "BC203",
        ] {
            assert!(first.contains(code), "manpage missing rule code {code}");
        }

        for key in [
            "target",
            "max_glibc",
            "max_glibcxx",
            "max_cxxabi",
            "max_x86_isa",
            "forbid_abi_tags",
            "forbid_needed",
            "allow_needed",
            "allow_symbols",
            "ignore_weak_symbols",
            "exclude",
            "baseline",
            "exports_baseline",
            "require_cet",
            "require_bti",
            "require_pac",
            "require_relro",
            "[max_versions]",
        ] {
            assert!(first.contains(key), "manpage missing config key {key}");
        }

        for d in DISTRO_BASELINES {
            assert!(
                first.contains(&roff_escape(d.id)),
                "manpage missing distro target {}",
                d.id
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn manpage_renders_cleanly_with_groff_when_available() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let Ok(mut child) = Command::new("groff")
            .args(["-Tutf8", "-man", "-ww"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        let page = render_manpage();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(page.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "groff failed");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.trim().is_empty(),
            "groff emitted warnings:\n{stderr}"
        );
    }
}

use std::fmt::Write;

use crate::error::{BincompatError, Result};
use crate::report::{md_escape, push_csv_field, OutputFormat};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const EXPLAIN_CSV_HEADER: &str = "id,category,name,summary,elf_surface,why,remediation,cli_flags\n";

/// Structured engineering documentation for a `bincompat` check or diff rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleDoc {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub elf_surface: &'static str,
    pub why: &'static str,
    pub remediation: &'static str,
    pub cli_flags: &'static str,
}

/// Complete catalog of all policy check (`BC001..BC016`), diff (`BC101..BC107`),
/// and exported ABI (`BC201..BC203`) rules.
pub const RULE_DOCS: &[RuleDoc] = &[
    RuleDoc {
        id: "BC001",
        name: "SymbolVersionExceeded",
        category: "check",
        summary: "Binary imports a versioned symbol newer than the configured version floor.",
        elf_surface: "SHT_GNU_VERNEED (Elf64_Verneed/Elf64_Vernaux), SHT_GNU_VERSYM (masking 0x8000 hidden bit), SHT_DYNSYM (or PT_DYNAMIC fallback)",
        why: "The dynamic linker refuses to start a binary on older Linux distributions when any imported symbol version (for example GLIBC_2.38 or GLIBCXX_3.4.30) is absent from the host runtime library.",
        remediation: "Build inside a container or sysroot matching the oldest target distro (such as manylinux_2_28 / RHEL 8), link with zig cc --target=x86_64-linux-gnu.2.28, avoid newer libc calls, or explicitly suppress an intentional dlopen/runtime-guarded symbol with --allow-symbol <SYM@TAG>.",
        cli_flags: "--target, --max-glibc, --max-glibcxx, --max-cxxabi, --max-version, --allow-symbol, --ignore-weak-symbols",
    },
    RuleDoc {
        id: "BC002",
        name: "ForbiddenAbiTag",
        category: "check",
        summary: "Binary requires a forbidden non-numeric linker ABI tag (such as GLIBC_ABI_DT_RELR or DT_RELR).",
        elf_surface: "SHT_GNU_VERNEED non-numeric vna_name tags, SHT_DYNAMIC DT_RELR (36) and DT_RELRSZ (35)",
        why: "Linker ABI tags like GLIBC_ABI_DT_RELR or DT_RELR require glibc 2.36+ even when every imported function symbol is from an older glibc version, causing immediate startup failure on RHEL 8/9 or Ubuntu 20.04/22.04.",
        remediation: "Pass -Wl,-z,nopack-relative-relocs to gcc/clang (or RUSTFLAGS='-C link-arg=-Wl,-z,nopack-relative-relocs' for rustc) so ld/lld emits classic RELA relocations instead of DT_RELR.",
        cli_flags: "--forbid-abi-tag, --target (automatically forbids GLIBC_ABI_DT_RELR / DT_RELR on pre-2.36 distros)",
    },
    RuleDoc {
        id: "BC003",
        name: "ForbiddenRpath",
        category: "check",
        summary: "Binary embeds a DT_RPATH or DT_RUNPATH library search path.",
        elf_surface: "SHT_DYNAMIC / PT_DYNAMIC tags DT_RPATH (15) and DT_RUNPATH (29)",
        why: "Hardcoded build-machine paths or empty CWD segments in RPATH/RUNPATH break relocatable packaging and create library hijacking risks when the binary runs in another directory or privilege context.",
        remediation: "Remove -Wl,-rpath,... flags from your build system, avoid empty colon entries (::, leading :, trailing :), or strip paths during packaging with patchelf --remove-rpath.",
        cli_flags: "--forbid-rpath (TOML: forbid_rpath = true)",
    },
    RuleDoc {
        id: "BC004",
        name: "MissingPie",
        category: "check",
        summary: "Executable is not compiled as a Position-Independent Executable (PIE) or DSO.",
        elf_surface: "Elf64_Ehdr.e_type (ET_DYN vs ET_EXEC), e_entry, PT_INTERP, DT_SONAME, DT_FLAGS_1 (DF_1_PIE)",
        why: "Non-PIE ET_EXEC binaries load at fixed virtual addresses, disabling full ASLR for executable code and simplifying return-oriented programming exploits.",
        remediation: "Compile and link with -fPIE -pie (gcc/clang) or -C relocation-model=pic with default PIE linking (rustc); avoid -no-pie / -fno-pie.",
        cli_flags: "--require-pie, --require-hardening (TOML: require_pie = true)",
    },
    RuleDoc {
        id: "BC005",
        name: "InsufficientRelro",
        category: "check",
        summary: "Binary does not meet the configured RELRO protection level (partial or full).",
        elf_surface: "Program header PT_GNU_RELRO (0x6474e552) and eager-binding dynamic tags DT_BIND_NOW (24), DF_BIND_NOW (0x8), DF_1_NOW (0x1)",
        why: "Without full RELRO, the Global Offset Table (GOT) remains writable after startup, allowing arbitrary memory write bugs to overwrite function pointers.",
        remediation: "Link with -Wl,-z,relro for partial RELRO or -Wl,-z,relro,-z,now for full RELRO (rustc: RUSTFLAGS='-C link-arg=-Wl,-z,relro,-z,now').",
        cli_flags: "--require-relro <partial|full>, --require-hardening (TOML: require_relro = \"full\")",
    },
    RuleDoc {
        id: "BC006",
        name: "MissingNx",
        category: "check",
        summary: "Binary lacks a non-executable PT_GNU_STACK segment (missing or PF_X set).",
        elf_surface: "Program header PT_GNU_STACK (0x6474e551) p_flags PF_X bit (0x1)",
        why: "An executable stack lets shellcode written onto the stack run directly; missing PT_GNU_STACK may default to executable on some architectures or older kernels.",
        remediation: "Link with -Wl,-z,noexecstack (gcc/clang/rustc) and ensure assembly source files include .section .note.GNU-stack,\"\",@progbits.",
        cli_flags: "--require-nx, --require-hardening (TOML: require_nx = true)",
    },
    RuleDoc {
        id: "BC007",
        name: "MissingStackCanary",
        category: "check",
        summary: "Binary contains no stack protector canary symbol reference.",
        elf_surface: "SHT_DYNSYM (and fallback SHT_SYMTAB) for __stack_chk_fail, __stack_chk_fail_local, __stack_chk_guard, or __intel_security_cookie",
        why: "Stack canaries detect contiguous stack buffer overflows before a corrupted return address is executed.",
        remediation: "Compile C/C++ sources with -fstack-protector-strong (or -fstack-protector-all) in gcc/clang; for Rust on nightly/supported targets pass -Z stack-protector=strong.",
        cli_flags: "--require-canary, --require-hardening (TOML: require_canary = true)",
    },
    RuleDoc {
        id: "BC008",
        name: "IncompatibleLibc",
        category: "check",
        summary: "Dynamic C library (glibc vs musl) does not match the target distribution.",
        elf_surface: "PT_INTERP (ld-linux* vs ld-musl-*), DT_NEEDED (libc.so.6 vs libc.musl-*), and GLIBC/GLIBCXX version requirements",
        why: "A dynamically linked glibc binary fails to execute inside Alpine/musl containers, and a dynamically linked musl binary fails on standard glibc Linux hosts without musl installed.",
        remediation: "For --target alpine, build statically with a musl target (rustc --target x86_64-unknown-linux-musl -C target-feature=+crt-static or musl-gcc -static). For glibc targets, build with the system/target GNU toolchain.",
        cli_flags: "--target <DISTRO|alpine> (TOML: target = \"alpine\")",
    },
    RuleDoc {
        id: "BC009",
        name: "ForbiddenNeededLibrary",
        category: "check",
        summary: "Binary declares a DT_NEEDED shared library matching a forbidden soname rule.",
        elf_surface: "SHT_DYNAMIC / PT_DYNAMIC DT_NEEDED (1) entries resolved via linked SHT_STRTAB / DT_STRTAB",
        why: "Accidental runtime links to disallowed libraries (such as legacy OpenSSL 1.1, libstdc++ in a C-only deliverable, or non-standard vendor libraries) break deployment portability or compliance.",
        remediation: "Remove the unwanted -l<lib> flag, pass -Wl,--as-needed to drop unused DT_NEEDED edges, or statically vendor the dependency (for example vendored rustls/openssl).",
        cli_flags: "--forbid-needed <SONAME> (TOML: forbid_needed = [\"libssl.so\"])",
    },
    RuleDoc {
        id: "BC010",
        name: "DisallowedNeededLibrary",
        category: "check",
        summary: "Binary declares a DT_NEEDED shared library outside the configured allowlist.",
        elf_surface: "SHT_DYNAMIC / PT_DYNAMIC DT_NEEDED (1) entries resolved via linked SHT_STRTAB / DT_STRTAB",
        why: "Strict distribution contracts often allow linking only against a minimal base set (such as libc.so.6, libm.so.6, libgcc_s.so.1) so binaries run across minimal container images.",
        remediation: "Statically link non-base libraries, link with -Wl,--as-needed to prune unused dependencies, or add intentional system libraries to --allow-needed.",
        cli_flags: "--allow-needed <SONAME> (TOML: allow_needed = [\"libc.so.6\"])",
    },
    RuleDoc {
        id: "BC011",
        name: "MissingFortify",
        category: "check",
        summary: "Dynamic glibc binary imports no _FORTIFY_SOURCE checked (__*_chk) symbols.",
        elf_surface: "Undefined SHT_DYNSYM symbols matching __*_chk (excluding stack canary symbols)",
        why: "_FORTIFY_SOURCE replaces eligible libc buffer operations (memcpy, sprintf, read, etc.) with bounds-checked __*_chk variants at compile time.",
        remediation: "Compile optimized C/C++ builds with -O2 -D_FORTIFY_SOURCE=2 (or -D_FORTIFY_SOURCE=3 on glibc 2.34+/gcc 12+/clang 16+).",
        cli_flags: "--require-fortify (TOML: require_fortify = true)",
    },
    RuleDoc {
        id: "BC012",
        name: "ForbiddenTextrel",
        category: "check",
        summary: "Binary contains text relocations (DT_TEXTREL or DF_TEXTREL).",
        elf_surface: "SHT_DYNAMIC / PT_DYNAMIC tag DT_TEXTREL (22) or DT_FLAGS DF_TEXTREL bit (0x4)",
        why: "Text relocations force the loader to make executable code pages writable at load time, violating W^X, breaking SELinux/seccomp policies, and preventing shared page deduplication.",
        remediation: "Recompile all object files and static archives linked into the binary/DSO with -fPIC (or -fPIE for executables) and fix non-PIC hand-written assembly.",
        cli_flags: "--forbid-textrel (TOML: forbid_textrel = true)",
    },
    RuleDoc {
        id: "BC013",
        name: "MissingCet",
        category: "check",
        summary: "x86-64 binary lacks Intel CET (IBT and SHSTK) GNU property flags.",
        elf_surface: "PT_GNU_PROPERTY / .note.gnu.property GNU_PROPERTY_X86_FEATURE_1_AND (0xc0000002) bits IBT (0x1) and SHSTK (0x2)",
        why: "Intel CET Indirect Branch Tracking (IBT) and Shadow Stack (SHSTK) harden indirect calls and return addresses at the CPU level; a single object file built without CET strips the property from the whole linked binary.",
        remediation: "Compile all C/C++ objects with -fcf-protection=full (gcc/clang) and ensure assembly files emit the GNU property note. For rustc on nightly/supported toolchains, pass -Z cf-protection=full.",
        cli_flags: "--require-cet (TOML: require_cet = true)",
    },
    RuleDoc {
        id: "BC014",
        name: "MissingBti",
        category: "check",
        summary: "AArch64 binary lacks the ARM64 Branch Target Identification (BTI) GNU property flag.",
        elf_surface: "PT_GNU_PROPERTY / .note.gnu.property GNU_PROPERTY_AARCH64_FEATURE_1_AND (0xc0000000) bit BTI (0x1)",
        why: "ARMv8.5-A BTI restricts indirect branches to valid landing pads; omitting BTI in any linked object drops BTI protection for the entire executable or DSO.",
        remediation: "Compile all AArch64 C/C++ objects with -mbranch-protection=standard (or -mbranch-protection=bti) and link with -Wl,-z,force-bti to catch missing assembly annotations.",
        cli_flags: "--require-bti (TOML: require_bti = true)",
    },
    RuleDoc {
        id: "BC015",
        name: "MissingPac",
        category: "check",
        summary: "AArch64 binary lacks the ARM64 Pointer Authentication (PAC) GNU property flag.",
        elf_surface: "PT_GNU_PROPERTY / .note.gnu.property GNU_PROPERTY_AARCH64_FEATURE_1_AND (0xc0000000) bit PAC (0x2)",
        why: "ARMv8.3-A PAC cryptographically signs return addresses before storing them on the stack, mitigating ROP attacks on AArch64.",
        remediation: "Compile all AArch64 objects with -mbranch-protection=standard (enables both BTI and PAC) or -mbranch-protection=pac-ret.",
        cli_flags: "--require-pac (TOML: require_pac = true)",
    },
    RuleDoc {
        id: "BC016",
        name: "X86IsaNoteExceeded",
        category: "check",
        summary: "x86-64 binary requires a higher GNU_PROPERTY_X86_ISA_1_NEEDED microarchitecture level than allowed.",
        elf_surface: "PT_GNU_PROPERTY / .note.gnu.property GNU_PROPERTY_X86_ISA_1_NEEDED (0xc0008002) bits 0x1..0x8 (x86-64-v1 through x86-64-v4)",
        why: "glibc 2.33+ checks GNU_PROPERTY_X86_ISA_1_NEEDED at load time and refuses to run binaries requiring AVX2 (v3) or AVX-512 (v4) on older CPUs.",
        remediation: "Compile with an explicit baseline architecture flag such as -march=x86-64 (v1) or -march=x86-64-v2 (gcc/clang) or -C target-cpu=x86-64 (rustc) instead of -march=native.",
        cli_flags: "--max-x86-isa <v1|v2|v3|v4> (TOML: max_x86_isa = \"v2\")",
    },
    RuleDoc {
        id: "BC101",
        name: "AddedNeededLibrary",
        category: "diff",
        summary: "Candidate binary introduced a new DT_NEEDED shared library dependency compared to baseline.",
        elf_surface: "SHT_DYNAMIC / PT_DYNAMIC DT_NEEDED (1) diff between baseline and candidate",
        why: "Introducing a new shared library dependency can break deployment environments that do not have that package installed.",
        remediation: "Verify whether the new runtime dependency is intentional, link with -Wl,--as-needed to drop unused edges, statically vendor the library, or ignore DT_NEEDED diffs with --ignore-needed.",
        cli_flags: "bincompat diff --ignore-needed",
    },
    RuleDoc {
        id: "BC102",
        name: "SymbolVersionBumped",
        category: "diff",
        summary: "Candidate binary raised a required symbol version floor compared to baseline.",
        elf_surface: "SHT_GNU_VERNEED / SHT_GNU_VERSYM max_versions per family (for example GLIBC or GLIBCXX) diff",
        why: "Raising the minimum GLIBC or GLIBCXX symbol version silently drops support for older Linux releases that previously ran the baseline binary.",
        remediation: "Inspect the attributed offending symbols reported by diff, replace newer libc calls or upgrade your build container/sysroot intentionally, and pin a matching baseline toolchain.",
        cli_flags: "bincompat diff <baseline> <candidate>",
    },
    RuleDoc {
        id: "BC103",
        name: "AddedAbiTag",
        category: "diff",
        summary: "Candidate binary introduced a new non-numeric ABI tag or DT_RELR dynamic tag.",
        elf_surface: "SHT_GNU_VERNEED non-numeric ABI tags and SHT_DYNAMIC DT_RELR/DT_RELRSZ diff",
        why: "New linker ABI tags (such as GLIBC_ABI_DT_RELR) raise the minimum runtime dynamic linker requirement even if function symbol versions stayed flat.",
        remediation: "Pass -Wl,-z,nopack-relative-relocs to suppress DT_RELR or confirm all target hosts run glibc >= 2.36.",
        cli_flags: "bincompat diff <baseline> <candidate>",
    },
    RuleDoc {
        id: "BC104",
        name: "AddedRpath",
        category: "diff",
        summary: "Candidate binary introduced a new DT_RPATH or DT_RUNPATH search path entry.",
        elf_surface: "Colon-separated DT_RPATH (15) and DT_RUNPATH (29) entries (including empty CWD segments)",
        why: "Unintended RPATH/RUNPATH additions leak build paths or alter runtime shared library resolution order.",
        remediation: "Check recent linker flag or build-script changes (-Wl,-rpath), strip with patchelf --remove-rpath if unintentional, or pass --ignore-rpath when search paths differ across build roots.",
        cli_flags: "bincompat diff --ignore-rpath",
    },
    RuleDoc {
        id: "BC105",
        name: "HardeningRegressed",
        category: "diff",
        summary: "Candidate binary weakened a hardening control (PIE, RELRO, NX, canary, fortify, textrel, CET, BTI, or PAC).",
        elf_surface: "Elf64_Ehdr, PT_GNU_RELRO, PT_GNU_STACK, DT_FLAGS/DT_FLAGS_1, DT_TEXTREL, SHT_DYNSYM/SHT_SYMTAB, and PT_GNU_PROPERTY",
        why: "Compiler or linker flag changes during refactors can quietly turn off binary hardening defenses without breaking functional tests.",
        remediation: "Restore the missing compiler/linker hardening flags (-fPIE -pie, -Wl,-z,relro,-z,now, -Wl,-z,noexecstack, -fstack-protector-strong, -D_FORTIFY_SOURCE=2, -fcf-protection=full, -mbranch-protection=standard), or pass --ignore-hardening if comparing debug vs release builds.",
        cli_flags: "bincompat diff --ignore-hardening",
    },
    RuleDoc {
        id: "BC106",
        name: "InterpreterChanged",
        category: "diff",
        summary: "Candidate binary changed its PT_INTERP dynamic linker path compared to baseline.",
        elf_surface: "Program header PT_INTERP (3) path string diff",
        why: "Changing PT_INTERP (for example from /lib64/ld-linux-x86-64.so.2 to a Nix store or musl loader path) makes the binary fail with ENOENT on hosts lacking that exact interpreter path.",
        remediation: "Verify the build toolchain and --dynamic-linker flags, or pass --ignore-interp when intentionally comparing cross-environment builds.",
        cli_flags: "bincompat diff --ignore-interp",
    },
    RuleDoc {
        id: "BC107",
        name: "X86IsaNoteBumped",
        category: "diff",
        summary: "Candidate binary raised its required GNU_PROPERTY_X86_ISA_1_NEEDED microarchitecture level.",
        elf_surface: "PT_GNU_PROPERTY / .note.gnu.property GNU_PROPERTY_X86_ISA_1_NEEDED (0xc0008002) diff",
        why: "Bumping the x86-64 ISA requirement (for example from v2 to v3) causes runtime rejection or SIGILL on older x86-64 CPUs.",
        remediation: "Pin -march=x86-64 / -march=x86-64-v2 (or rustc -C target-cpu=x86-64) across all C/C++/Rust objects and dependencies, or pass --ignore-hardening.",
        cli_flags: "bincompat diff --ignore-hardening",
    },
    RuleDoc {
        id: "BC201",
        name: "RemovedExportedSymbol",
        category: "diff",
        summary: "Candidate shared library removed a previously exported dynamic symbol.",
        elf_surface: "SHT_DYNSYM defined GLOBAL/WEAK/UNIQUE symbols (STV_DEFAULT/STV_PROTECTED) paired with SHT_GNU_VERSYM and SHT_GNU_VERDEF / DT_VERDEF",
        why: "Removing an exported symbol (or changing its version tag without keeping a backward-compatible @VER entry) breaks existing executables and libraries at dynamic link time with undefined symbol errors.",
        remediation: "Restore the symbol or keep a compatibility wrapper under the original version node via a linker version script (-Wl,--version-script=exports.map) and .symver directive, or bump the library SONAME (for example libfoo.so.1 -> libfoo.so.2).",
        cli_flags: "bincompat diff --check-exports, bincompat diff --ignore-exports, bincompat exports",
    },
    RuleDoc {
        id: "BC202",
        name: "ExportedVersionDefChanged",
        category: "diff",
        summary: "Candidate shared library removed or altered an exported DT_VERDEF symbol version definition.",
        elf_surface: "SHT_GNU_VERDEF (0x6ffffffd) / DT_VERDEF (0x6ffffffc) Elf64_Verdef and Elf64_Verdaux parent chains",
        why: "Consumers bound against a removed version tag fail to start with 'version not found' errors even when symbol names still exist, and breaking parent version inheritance alters linker version resolution.",
        remediation: "Preserve all published version nodes and their parent inheritance lines in your linker version script (-Wl,--version-script=exports.map), or bump the shared library SONAME when making a breaking major release.",
        cli_flags: "bincompat diff --check-exports, bincompat diff --ignore-exports, bincompat exports",
    },
    RuleDoc {
        id: "BC203",
        name: "IncompatibleExportChange",
        category: "diff",
        summary: "Candidate shared library changed an exported symbol's type, visibility, or default @@VER status.",
        elf_surface: "Elf64_Sym st_info (STT_FUNC/STT_OBJECT/STT_TLS/STT_GNU_IFUNC), st_other (STV_DEFAULT/STV_PROTECTED), and SHT_GNU_VERSYM 0x8000 hidden bit",
        why: "Changing a symbol's ELF type (such as FUNC to OBJECT), altering DEFAULT/PROTECTED visibility, or demoting a default @@VER export to a hidden @VER entry breaks downstream ABI contracts and relocations.",
        remediation: "Restore the original symbol signature, visibility attribute (__attribute__((visibility(\"default\")))), or default @@VER binding in your version script, or introduce a new version node while keeping the old compatibility symbol intact.",
        cli_flags: "bincompat diff --check-exports, bincompat diff --ignore-exports, bincompat exports",
    },
];

/// Looks up a rule explanation by rule ID (case-insensitive, for example `BC001` or `bc201`).
pub fn lookup_rule(id: &str) -> Option<&'static RuleDoc> {
    let normalized = id.trim();
    RULE_DOCS
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(normalized))
}

/// Returns all canonical rule IDs (`BC001..BC016`, `BC101..BC107`, `BC201..BC203`).
pub fn all_rule_ids() -> Vec<&'static str> {
    RULE_DOCS.iter().map(|r| r.id).collect()
}

/// Renders a detailed explanation for a single rule in `text`, `json`, `markdown`, or `csv` format.
pub fn render_explain_rule(format: OutputFormat, rule: &RuleDoc) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_rule_text(rule)),
        OutputFormat::Json => Ok(render_rule_json(rule)),
        OutputFormat::Markdown => Ok(render_rule_markdown(rule)),
        OutputFormat::Csv => Ok(render_rule_csv(rule)),
        other => Err(BincompatError::InvalidArgument(format!(
            "explain does not support --format {} (expected text, json, markdown, or csv)",
            format_name(other)
        ))),
    }
}

/// Renders the catalog of all 26 rules in `text`, `json`, `markdown`, or `csv` format.
pub fn render_explain_list(format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(render_list_text()),
        OutputFormat::Json => Ok(render_list_json()),
        OutputFormat::Markdown => Ok(render_list_markdown()),
        OutputFormat::Csv => Ok(render_list_csv()),
        other => Err(BincompatError::InvalidArgument(format!(
            "explain does not support --format {} (expected text, json, markdown, or csv)",
            format_name(other)
        ))),
    }
}

fn format_name(format: OutputFormat) -> &'static str {
    format.as_str()
}

fn render_rule_text(rule: &RuleDoc) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "{} ({}) [{}]", rule.id, rule.name, rule.category);
    let _ = writeln!(out);
    let _ = writeln!(out, "Summary:");
    let _ = writeln!(out, "  {}", rule.summary);
    let _ = writeln!(out);
    let _ = writeln!(out, "ELF Surface:");
    let _ = writeln!(out, "  {}", rule.elf_surface);
    let _ = writeln!(out);
    let _ = writeln!(out, "Why It Matters:");
    let _ = writeln!(out, "  {}", rule.why);
    let _ = writeln!(out);
    let _ = writeln!(out, "How To Fix:");
    let _ = writeln!(out, "  {}", rule.remediation);
    let _ = writeln!(out);
    let _ = writeln!(out, "Related CLI Flags:");
    let _ = writeln!(out, "  {}", rule.cli_flags);
    out
}

fn render_list_text() -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "bincompat rule catalog ({} rules):", RULE_DOCS.len());
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {:<6}  {:<6}  {:<25}  SUMMARY",
        "RULE", "KIND", "NAME"
    );
    let _ = writeln!(out, "  {}", "-".repeat(96));
    for r in RULE_DOCS {
        let _ = writeln!(
            out,
            "  {:<6}  {:<6}  {:<25}  {}",
            r.id, r.category, r.name, r.summary
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Run `bincompat explain <RULE_ID>` (for example `bincompat explain BC001`) for details and compiler/linker fixes."
    );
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

fn push_rule_json_obj(out: &mut String, indent: &str, rule: &RuleDoc) {
    let _ = writeln!(out, "{indent}{{");
    for (k, v, comma) in [
        ("id", rule.id, true),
        ("name", rule.name, true),
        ("category", rule.category, true),
        ("summary", rule.summary, true),
        ("elf_surface", rule.elf_surface, true),
        ("why", rule.why, true),
        ("remediation", rule.remediation, true),
        ("cli_flags", rule.cli_flags, false),
    ] {
        out.push_str(indent);
        out.push_str("  \"");
        out.push_str(k);
        out.push_str("\": ");
        push_json_str(out, v);
        if comma {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(indent);
    out.push('}');
}

fn render_rule_json(rule: &RuleDoc) -> String {
    let mut out = String::with_capacity(640);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"explain\",\n  \"rule\": ");
    push_rule_json_obj(&mut out, "  ", rule);
    out.push_str("\n}\n");
    out
}

fn render_list_json() -> String {
    let mut out = String::with_capacity(12 * 1024);
    out.push_str("{\n");
    out.push_str("  \"schema_version\": \"1\",\n");
    out.push_str("  \"tool_version\": ");
    push_json_str(&mut out, VERSION_STR);
    out.push_str(",\n  \"command\": \"explain\",\n  \"rules\": [\n");
    for (i, rule) in RULE_DOCS.iter().enumerate() {
        push_rule_json_obj(&mut out, "    ", rule);
        if i + 1 < RULE_DOCS.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

fn render_rule_markdown(rule: &RuleDoc) -> String {
    let mut out = String::with_capacity(640);
    let _ = writeln!(out, "# `{}` ({})\n", rule.id, rule.name);
    let _ = writeln!(out, "- **Category**: `{}`", rule.category);
    let _ = writeln!(out, "- **Summary**: {}", md_escape(rule.summary));
    let _ = writeln!(out, "- **ELF surface**: {}", md_escape(rule.elf_surface));
    let _ = writeln!(out, "- **Why it matters**: {}", md_escape(rule.why));
    let _ = writeln!(out, "- **How to fix**: {}", md_escape(rule.remediation));
    let _ = writeln!(out, "- **CLI flags**: {}", md_escape(rule.cli_flags));
    out
}

fn render_list_markdown() -> String {
    let mut out = String::with_capacity(6144);
    let _ = writeln!(
        out,
        "# bincompat rule catalog ({} rules)\n",
        RULE_DOCS.len()
    );
    out.push_str("| Rule | Category | Name | Summary | CLI Flags |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for rule in RULE_DOCS {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {} | {} |",
            rule.id,
            rule.category,
            rule.name,
            md_escape(rule.summary),
            md_escape(rule.cli_flags)
        );
    }
    out
}

fn push_rule_csv_row(out: &mut String, rule: &RuleDoc) {
    push_csv_field(out, rule.id);
    out.push(',');
    push_csv_field(out, rule.category);
    out.push(',');
    push_csv_field(out, rule.name);
    out.push(',');
    push_csv_field(out, rule.summary);
    out.push(',');
    push_csv_field(out, rule.elf_surface);
    out.push(',');
    push_csv_field(out, rule.why);
    out.push(',');
    push_csv_field(out, rule.remediation);
    out.push(',');
    push_csv_field(out, rule.cli_flags);
    out.push('\n');
}

fn render_rule_csv(rule: &RuleDoc) -> String {
    let mut out = String::with_capacity(640);
    out.push_str(EXPLAIN_CSV_HEADER);
    push_rule_csv_row(&mut out, rule);
    out
}

fn render_list_csv() -> String {
    let mut out = String::with_capacity(12 * 1024);
    out.push_str(EXPLAIN_CSV_HEADER);
    for rule in RULE_DOCS {
        push_rule_csv_row(&mut out, rule);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_26_check_and_diff_rules_case_insensitively() {
        assert_eq!(RULE_DOCS.len(), 26);
        for num in 1..=16 {
            let id = format!("BC{num:03}");
            let doc = lookup_rule(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(doc.id, id);
            assert_eq!(doc.category, "check");
            assert_eq!(lookup_rule(&id.to_ascii_lowercase()), Some(doc));
            assert!(!doc.elf_surface.is_empty());
            assert!(!doc.why.is_empty());
            assert!(!doc.remediation.is_empty());
        }
        for num in [101, 102, 103, 104, 105, 106, 107, 201, 202, 203] {
            let id = format!("BC{num}");
            let doc = lookup_rule(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(doc.id, id);
            assert_eq!(doc.category, "diff");
            assert_eq!(
                lookup_rule(&format!("  {}  ", id.to_ascii_lowercase())),
                Some(doc)
            );
        }
        assert!(lookup_rule("BC999").is_none());
        assert!(lookup_rule("").is_none());
    }

    #[test]
    fn explain_renders_text_and_json_and_rejects_other_formats() {
        let bc002 = lookup_rule("bc002").unwrap();
        let text = render_explain_rule(OutputFormat::Text, bc002).unwrap();
        assert!(text.contains("BC002 (ForbiddenAbiTag) [check]"));
        assert!(text.contains("nopack-relative-relocs"));

        let json = render_explain_rule(OutputFormat::Json, bc002).unwrap();
        assert!(json.contains("\"command\": \"explain\""));
        assert!(json.contains("\"id\": \"BC002\""));

        let list_text = render_explain_list(OutputFormat::Text).unwrap();
        assert!(list_text.contains("26 rules"));
        assert!(list_text.contains("BC001"));
        assert!(list_text.contains("BC107"));
        assert!(list_text.contains("BC201"));
        assert!(list_text.contains("BC203"));

        let list_json = render_explain_list(OutputFormat::Json).unwrap();
        assert!(list_json.contains("\"rules\": ["));
        assert!(list_json.contains("\"BC016\""));
        assert!(list_json.contains("\"BC107\""));
        assert!(list_json.contains("\"BC203\""));

        let rule_md = render_explain_rule(OutputFormat::Markdown, bc002).unwrap();
        assert!(rule_md.contains("# `BC002` (ForbiddenAbiTag)"));
        assert!(rule_md.contains("- **Category**: `check`"));

        let list_md = render_explain_list(OutputFormat::Markdown).unwrap();
        assert!(list_md.contains("# bincompat rule catalog (26 rules)"));
        assert!(list_md.contains("| `BC001` | `check` |"));
        assert!(list_md.contains("| `BC203` | `diff` |"));

        let rule_csv = render_explain_rule(OutputFormat::Csv, bc002).unwrap();
        assert!(rule_csv.starts_with(EXPLAIN_CSV_HEADER));
        assert!(rule_csv.contains("BC002,check,ForbiddenAbiTag,"));

        let list_csv = render_explain_list(OutputFormat::Csv).unwrap();
        assert!(list_csv.starts_with(EXPLAIN_CSV_HEADER));
        assert_eq!(list_csv.lines().count(), 27);

        assert!(render_explain_rule(OutputFormat::Html, bc002).is_err());
        assert!(render_explain_list(OutputFormat::Sarif).is_err());
        assert!(render_explain_list(OutputFormat::Dot).is_err());
    }
}

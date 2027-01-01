use std::fmt::Write;

use crate::distro::supported_target_ids;
use crate::error::{BincompatError, Result};
use crate::explain::all_rule_ids;

/// Shell targeted by `bincompat completions <shell>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
}

impl Shell {
    pub fn parse(spec: &str) -> Result<Self> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" | "ps" | "ps1" => Ok(Self::PowerShell),
            _ => Err(BincompatError::InvalidArgument(format!(
                "unknown shell '{spec}' (expected bash, zsh, fish, or powershell)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
        }
    }
}

const SUBCOMMANDS: &str =
    "scan check matrix diff exports tree init explain targets host completions man help";
const FORMAT_VALUES: &str = "text json markdown sarif github html junit csv";
const SCAN_FORMAT_VALUES: &str = "text json markdown sarif github html junit csv cyclonedx";
const DIFF_FORMAT_VALUES: &str = "text json markdown sarif github html junit csv";
const MATRIX_FORMAT_VALUES: &str = "text json markdown html csv";
const EXPORTS_FORMAT_VALUES: &str = "text json html csv markdown";
const THEME_VALUES: &str = "auto dark light";
const TREE_FORMAT_VALUES: &str = "text json markdown html dot csv cyclonedx";
const TARGETS_FORMAT_VALUES: &str = "text json markdown github html csv";
const HOST_FORMAT_VALUES: &str = "text json markdown toml csv";
const EXPLAIN_FORMAT_VALUES: &str = "text json markdown csv";
const RELRO_VALUES: &str = "partial full";
const X86_ISA_VALUES: &str = "v1 v2 v3 v4";
const SHELL_VALUES: &str = "bash zsh fish powershell";

const SCAN_FLAGS: &str =
    "-r --recursive --exclude --format -o --out --all-symbols --summary -h --help";
const CHECK_FLAGS: &str = "\
-c --config --target --max-glibc --max-glibcxx --max-cxxabi --max-version \
--forbid-abi-tag --forbid-needed --allow-needed --allow-symbol --ignore-weak-symbols \
--forbid-rpath --forbid-textrel \
--require-pie --require-relro --require-nx --require-canary --require-fortify \
--require-cet --require-bti --require-pac --max-x86-isa \
--require-hardening --baseline --exports-baseline --tree -L --search-path --sysroot --use-env --no-default-paths \
--max-depth --fail-on-missing -r --recursive --exclude --fail-fast --all-symbols --summary \
--format -o --out -q --quiet -h --help";
const MATRIX_FLAGS: &str = "\
-c --config --targets --include-host --allow-symbol --ignore-weak-symbols \
--forbid-abi-tag --forbid-needed --allow-needed --forbid-rpath --forbid-textrel \
--require-pie --require-relro --require-nx --require-canary --require-fortify \
--require-cet --require-bti --require-pac --max-x86-isa --require-hardening \
-r --recursive --exclude --tree -L --search-path --sysroot --use-env --no-default-paths \
--max-depth --format --theme -o --out -h --help";
const DIFF_FLAGS: &str = "\
-r --recursive --exclude --ignore-needed --ignore-rpath --ignore-interp --ignore-hardening \
--check-exports --ignore-exports --format -o --out -q --quiet -h --help";
const EXPORTS_FLAGS: &str = "\
-r --recursive --exclude --filter --summary --format --theme -o --out -h --help";
const TREE_FLAGS: &str = "\
-L --search-path --sysroot --use-env --no-default-paths --max-depth --fail-on-missing \
--format -o --out -q --quiet -h --help";
const INIT_FLAGS: &str = "--target --force --stdout -h --help";
const EXPLAIN_FLAGS: &str = "--list --format -o --out -h --help";
const TARGETS_FLAGS: &str = "--format -o --out -h --help";
const HOST_FLAGS: &str = "--sysroot --format -o --out -h --help";
const COMPLETIONS_FLAGS: &str = "-o --out -h --help";
const MAN_FLAGS: &str = "-o --out -h --help";

/// Generates a shell completion script for `bincompat`.
pub fn render_completions(shell: Shell) -> String {
    let target_ids = supported_target_ids().join(" ");
    let single_target_ids = format!("{target_ids} host native");
    let rule_ids = all_rule_ids().join(" ");
    match shell {
        Shell::Bash => render_bash(&single_target_ids, &rule_ids),
        Shell::Zsh => render_zsh(&single_target_ids, &rule_ids),
        Shell::Fish => render_fish(&single_target_ids, &rule_ids),
        Shell::PowerShell => render_powershell(&single_target_ids, &rule_ids),
    }
}

fn render_bash(single_target_ids: &str, rule_ids: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# bash completion for bincompat");
    let _ = writeln!(out, "_bincompat() {{");
    let _ = writeln!(out, "    local cur prev subcmd");
    let _ = writeln!(out, "    COMPREPLY=()");
    let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
    let _ = writeln!(out, "    prev=\"\"");
    let _ = writeln!(out, "    if [[ $COMP_CWORD -gt 0 ]]; then");
    let _ = writeln!(out, "        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out, "    subcmd=\"${{COMP_WORDS[1]:-}}\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "    if [[ $COMP_CWORD -eq 1 ]]; then");
    let _ = writeln!(
        out,
        "        COMPREPLY=( $(compgen -W \"{SUBCOMMANDS} -h --help -V --version\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "        return 0");
    let _ = writeln!(out, "    fi");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$prev\" in");
    let _ = writeln!(out, "        --format)");
    let _ = writeln!(out, "            if [[ \"$subcmd\" == \"targets\" ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{TARGETS_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            elif [[ \"$subcmd\" == \"host\" ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{HOST_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(
        out,
        "            elif [[ \"$subcmd\" == \"explain\" ]]; then"
    );
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{EXPLAIN_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            elif [[ \"$subcmd\" == \"tree\" ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{TREE_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(
        out,
        "            elif [[ \"$subcmd\" == \"matrix\" ]]; then"
    );
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{MATRIX_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(
        out,
        "            elif [[ \"$subcmd\" == \"exports\" ]]; then"
    );
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{EXPORTS_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            elif [[ \"$subcmd\" == \"diff\" ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{DIFF_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            elif [[ \"$subcmd\" == \"scan\" ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{SCAN_FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{FORMAT_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --target)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{single_target_ids}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --targets)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{single_target_ids}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --require-relro)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{RELRO_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --max-x86-isa)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{X86_ISA_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(
        out,
        "        -c|--config|--baseline|--exports-baseline|-o|--out)"
    );
    let _ = writeln!(out, "            COMPREPLY=( $(compgen -f -- \"$cur\") )");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        -L|--search-path|--sysroot)");
    let _ = writeln!(out, "            COMPREPLY=( $(compgen -d -- \"$cur\") )");
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        --theme)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{THEME_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            return 0");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$subcmd\" in");
    let _ = writeln!(out, "        scan)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{SCAN_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        check)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{CHECK_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        matrix)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{MATRIX_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        diff)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{DIFF_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        exports)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{EXPORTS_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        tree)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{TREE_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        init)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{INIT_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -f -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        explain)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{EXPLAIN_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{rule_ids}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        targets)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{TARGETS_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        host)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{HOST_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        completions)");
    let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{COMPLETIONS_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            else");
    let _ = writeln!(
        out,
        "                COMPREPLY=( $(compgen -W \"{SHELL_VALUES}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            fi");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        man)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"{MAN_FLAGS}\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        help)");
    let _ = writeln!(
        out,
        "            COMPREPLY=( $(compgen -W \"scan check matrix diff exports tree init explain targets host completions man\" -- \"$cur\") )"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "complete -F _bincompat bincompat");
    out
}

fn render_zsh(single_target_ids: &str, rule_ids: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "#compdef bincompat");
    let _ = writeln!(out);
    let _ = writeln!(out, "_bincompat() {{");
    let _ = writeln!(out, "    local -a commands");
    let _ = writeln!(out, "    commands=(");
    let _ = writeln!(
        out,
        "        'scan:Inspect ELF64 portability, symbol versions, and hardening metadata'"
    );
    let _ = writeln!(
        out,
        "        'check:Gate ELF64 binaries against portability and hardening policies'"
    );
    let _ = writeln!(
        out,
        "        'matrix:Evaluate ELF64 binaries against all Linux distro targets in one pass'"
    );
    let _ = writeln!(
        out,
        "        'diff:Compare baseline and candidate ELF64 binaries, directories, or JSON snapshots'"
    );
    let _ = writeln!(
        out,
        "        'exports:Inspect exported ELF64 dynamic symbols and DT_VERDEF version definitions'"
    );
    let _ = writeln!(
        out,
        "        'tree:Statically resolve ELF64 DT_NEEDED dependencies without executing the binary'"
    );
    let _ = writeln!(
        out,
        "        'init:Generate an annotated starter bincompat.toml policy configuration'"
    );
    let _ = writeln!(
        out,
        "        'explain:Explain a policy check, diff, or export rule ID (BC001..BC016, BC101..BC107, BC201..BC203)'"
    );
    let _ = writeln!(
        out,
        "        'targets:List built-in Linux distribution compatibility baselines'"
    );
    let _ = writeln!(
        out,
        "        'host:Detect the Linux host or sysroot runtime ABI from ELF64 version tables'"
    );
    let _ = writeln!(
        out,
        "        'completions:Generate shell completion scripts'"
    );
    let _ = writeln!(out, "        'man:Generate Unix man(1) roff manual page'");
    let _ = writeln!(out, "        'help:Show help for a subcommand'");
    let _ = writeln!(out, "    )");
    let _ = writeln!(out);
    let _ = writeln!(out, "    _arguments -C \\");
    let _ = writeln!(out, "        '(-h --help)'{{-h,--help}}'[Show help]' \\");
    let _ = writeln!(
        out,
        "        '(-V --version)'{{-V,--version}}'[Show version]' \\"
    );
    let _ = writeln!(out, "        '1:command:->cmd' \\");
    let _ = writeln!(out, "        '*::arg:->args'");
    let _ = writeln!(out);
    let _ = writeln!(out, "    case \"$state\" in");
    let _ = writeln!(out, "        cmd)");
    let _ = writeln!(
        out,
        "            _describe -t commands 'bincompat command' commands"
    );
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "        args)");
    let _ = writeln!(out, "            case \"$words[1]\" in");
    let _ = writeln!(out, "                scan)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-r --recursive)'{{-r,--recursive}}'[Descend recursively into subdirectories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude=[Exclude files or directories matching glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({SCAN_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--summary[Aggregate fleet-wide ABI histograms]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '--all-symbols[Show all symbols without truncation]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                check)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load TOML policy config]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--target=[Apply distro preset]:target:({single_target_ids})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-glibc=[Max GLIBC version]:version:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-glibcxx=[Max GLIBCXX version]:version:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-cxxabi=[Max CXXABI version]:version:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--max-version=[Max PREFIX=VERSION]:spec:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--forbid-abi-tag=[Forbid ABI tag]:tag:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--forbid-needed=[Forbid DT_NEEDED SONAME]:soname:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-needed=[Allow DT_NEEDED SONAME]:soname:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-symbol=[Suppress symbol or symbol@TAG from version checks]:spec:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-weak-symbols[Suppress weak symbols from version checks]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--forbid-rpath[Forbid DT_RPATH and DT_RUNPATH]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--forbid-textrel[Forbid DT_TEXTREL and DF_TEXTREL]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-pie[Require PIE/DSO]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-relro=[Required RELRO level]:level:({RELRO_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-nx[Require non-executable stack]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-canary[Require stack canary]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-fortify[Require _FORTIFY_SOURCE symbols]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-cet[Require Intel CET IBT and SHSTK on x86-64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-bti[Require ARM64 BTI on AArch64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-pac[Require ARM64 PAC on AArch64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-x86-isa=[Max x86-64 ISA level]:level:({X86_ISA_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-hardening[Require PIE, full RELRO, NX, canary]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--baseline=[Suppress pre-existing violations from a saved scan/check JSON report]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '--exports-baseline=[Compare DSO exports/DT_VERDEF against JSON baseline]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '--tree[Also check resolved transitive DT_NEEDED shared libraries]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*'{{-L,--search-path=}}'[Extra library search directory for --tree]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--sysroot=[Sysroot directory for --tree]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--use-env[Also search LD_LIBRARY_PATH when resolving --tree]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--no-default-paths[Skip standard system library dirs for --tree]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-depth=[Maximum transitive depth for --tree]:depth:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--fail-on-missing[Fail --tree check on unresolved dependencies]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-r --recursive)'{{-r,--recursive}}'[Descend recursively into subdirectories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude=[Exclude files or directories matching glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--fail-fast[Stop batch check on first failing binary]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--all-symbols[Show all symbols without truncation]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--summary[Aggregate fleet-wide ABI histograms]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout on pass]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                matrix)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-c --config)'{{-c,--config}}'[Load TOML policy modifiers]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--targets=[Comma-separated distro targets]:targets:({single_target_ids})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--include-host[Append detected Linux host or --sysroot ABI as a target column]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-symbol=[Suppress symbol or symbol@TAG from version checks]:spec:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-weak-symbols[Suppress weak symbols from version checks]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--forbid-abi-tag=[Forbid ABI tag]:tag:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--forbid-needed=[Forbid DT_NEEDED SONAME]:soname:' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--allow-needed=[Allow DT_NEEDED SONAME]:soname:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--forbid-rpath[Forbid DT_RPATH and DT_RUNPATH]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--forbid-textrel[Forbid DT_TEXTREL and DF_TEXTREL]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-pie[Require PIE/DSO]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-relro=[Required RELRO level]:level:({RELRO_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-nx[Require non-executable stack]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-canary[Require stack canary]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-fortify[Require _FORTIFY_SOURCE symbols]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-cet[Require Intel CET IBT and SHSTK on x86-64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-bti[Require ARM64 BTI on AArch64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-pac[Require ARM64 PAC on AArch64]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-x86-isa=[Max x86-64 ISA level]:level:({X86_ISA_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--require-hardening[Require PIE, full RELRO, NX, canary]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-r --recursive)'{{-r,--recursive}}'[Descend recursively into subdirectories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude=[Exclude files or directories matching glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--tree[Evaluate resolved transitive DT_NEEDED shared libraries]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*'{{-L,--search-path=}}'[Extra library search directory for --tree]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--sysroot=[Sysroot directory for --tree]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--use-env[Also search LD_LIBRARY_PATH when resolving --tree]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--no-default-paths[Skip standard system library dirs for --tree]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-depth=[Maximum transitive depth for --tree]:depth:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({MATRIX_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--theme=[HTML color theme]:theme:({THEME_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                diff)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-r --recursive)'{{-r,--recursive}}'[Descend recursively into subdirectories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude=[Exclude files or directories matching glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-needed[Ignore DT_NEEDED library additions and removals]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-rpath[Ignore DT_RPATH and DT_RUNPATH changes]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-interp[Ignore PT_INTERP dynamic linker changes]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-hardening[Ignore hardening and GNU property ISA regressions]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--check-exports[Audit exported dynamic symbols and DT_VERDEF nodes]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--ignore-exports[Skip automatic exported ABI auditing on shared libraries]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({DIFF_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout on pass]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:baseline:_files' \\");
    let _ = writeln!(out, "                        '2:candidate:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                exports)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-r --recursive)'{{-r,--recursive}}'[Descend recursively into subdirectories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '*--exclude=[Exclude files or directories matching glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--filter=[Filter exported symbols by wildcard glob]:glob:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--summary[Aggregate exported ABI counts by version tag, type, and binding]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({EXPORTS_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--theme=[HTML color theme]:theme:({THEME_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '*:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                tree)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '*'{{-L,--search-path=}}'[Extra library search directory]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--sysroot=[Sysroot directory for absolute paths]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--use-env[Also search LD_LIBRARY_PATH]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--no-default-paths[Skip standard system library directories]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--max-depth=[Maximum transitive resolution depth]:depth:' \\"
    );
    let _ = writeln!(
        out,
        "                        '--fail-on-missing[Exit 1 if any dependency is unresolved]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({TREE_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-q --quiet)'{{-q,--quiet}}'[Suppress stdout when no dependencies are missing]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:binary:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                init)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '--target=[Target distro baseline]:target:({single_target_ids})' \\"
    );
    let _ = writeln!(
        out,
        "                        '--force[Overwrite existing config file]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--stdout[Print starter config to stdout instead of writing a file]' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1::file:_files'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                explain)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '--list[List all 23 check and diff rules]' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({EXPLAIN_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write output to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:rule:({rule_ids})'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                targets)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({TARGETS_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                host)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '--sysroot=[Inspect Linux root filesystem]:dir:_files -/' \\"
    );
    let _ = writeln!(
        out,
        "                        '--format=[Output format]:format:({HOST_FORMAT_VALUES})' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write report to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                completions)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write completion script to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]' \\"
    );
    let _ = writeln!(out, "                        '1:shell:({SHELL_VALUES})'");
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                man)");
    let _ = writeln!(out, "                    _arguments \\");
    let _ = writeln!(
        out,
        "                        '(-o --out)'{{-o,--out}}'[Write roff manpage to FILE]:file:_files' \\"
    );
    let _ = writeln!(
        out,
        "                        '(-h --help)'{{-h,--help}}'[Show help]'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "                help)");
    let _ = writeln!(
        out,
        "                    _arguments '1:subcommand:(scan check matrix diff exports tree init explain targets host completions man)'"
    );
    let _ = writeln!(out, "                    ;;");
    let _ = writeln!(out, "            esac");
    let _ = writeln!(out, "            ;;");
    let _ = writeln!(out, "    esac");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "_bincompat \"$@\"");
    out
}

fn render_fish(single_target_ids: &str, rule_ids: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# fish completion for bincompat");
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -s V -l version -d 'Show version'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a scan -d 'Inspect ELF64 binaries'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a check -d 'Gate ELF64 binaries against policies'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a matrix -d 'Evaluate ELF64 binaries across Linux distro baselines'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a diff -d 'Compare binaries, directories, or JSON snapshots'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a exports -d 'Inspect exported ELF64 dynamic symbols and DT_VERDEF'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a tree -d 'Statically resolve ELF64 DT_NEEDED dependency tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a init -d 'Generate starter bincompat.toml config'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a explain -d 'Explain a rule ID (BC001..BC016, BC101..BC107)'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a targets -d 'List built-in distro baselines'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a host -d 'Detect Linux host or sysroot runtime ABI'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a completions -d 'Generate shell completions'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a man -d 'Generate Unix man(1) manual page'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_use_subcommand' -a help -d 'Show help for a subcommand'"
    );
    let _ = writeln!(out);

    // scan
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -s r -l recursive -d 'Descend recursively into subdirectories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -l exclude -r -d 'Exclude files or directories matching glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -l format -r -a '{SCAN_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -l summary -d 'Aggregate fleet-wide ABI histograms'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -l all-symbols -d 'Show all symbols without truncation'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from scan' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // check
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s c -l config -r -F -d 'Load TOML policy config'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l target -r -a '{single_target_ids}' -d 'Apply distro preset'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-glibc -r -d 'Max GLIBC version'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-glibcxx -r -d 'Max GLIBCXX version'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-cxxabi -r -d 'Max CXXABI version'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-version -r -d 'Max PREFIX=VERSION'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l forbid-abi-tag -r -d 'Forbid ABI tag'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l forbid-needed -r -d 'Forbid DT_NEEDED SONAME'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l allow-needed -r -d 'Allow DT_NEEDED SONAME'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l allow-symbol -r -d 'Suppress symbol or symbol@TAG from version checks'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l ignore-weak-symbols -d 'Suppress weak symbols from version checks'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l forbid-rpath -d 'Forbid DT_RPATH and DT_RUNPATH'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l forbid-textrel -d 'Forbid DT_TEXTREL and DF_TEXTREL'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-pie -d 'Require PIE/DSO'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-relro -r -a '{RELRO_VALUES}' -d 'Required RELRO level'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-nx -d 'Require non-executable stack'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-canary -d 'Require stack canary'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-fortify -d 'Require _FORTIFY_SOURCE symbols'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-cet -d 'Require Intel CET IBT and SHSTK on x86-64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-bti -d 'Require ARM64 BTI on AArch64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-pac -d 'Require ARM64 PAC on AArch64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-x86-isa -r -a '{X86_ISA_VALUES}' -d 'Max x86-64 ISA level'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l require-hardening -d 'Require PIE, full RELRO, NX, canary'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s r -l recursive -d 'Descend recursively into subdirectories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l exclude -r -d 'Exclude files or directories matching glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l fail-fast -d 'Stop batch check on first failure'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l tree -d 'Also check resolved transitive DT_NEEDED shared libraries'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l baseline -r -F -d 'Suppress pre-existing violations from a saved scan/check JSON report'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l exports-baseline -r -F -d 'Compare DSO exports/DT_VERDEF against JSON baseline'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s L -l search-path -r -a '(__fish_complete_directories)' -d 'Extra library search directory for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l sysroot -r -a '(__fish_complete_directories)' -d 'Sysroot directory for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l use-env -d 'Also search LD_LIBRARY_PATH for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l no-default-paths -d 'Skip standard system dirs for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l max-depth -r -d 'Maximum transitive resolution depth for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l fail-on-missing -d 'Fail --tree check if any dependency is unresolved'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l all-symbols -d 'Show all symbols without truncation'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l summary -d 'Aggregate fleet-wide pass/warn/fail and histograms'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -l format -r -a '{FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s q -l quiet -d 'Suppress stdout on pass'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from check' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // matrix
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -s c -l config -r -F -d 'Load TOML policy modifiers'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l targets -r -a '{single_target_ids}' -d 'Comma-separated distro targets'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l include-host -d 'Append detected host or --sysroot ABI column'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l allow-symbol -r -d 'Suppress symbol or symbol@TAG from version checks'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l ignore-weak-symbols -d 'Suppress weak symbols from version checks'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l forbid-abi-tag -r -d 'Forbid ABI tag'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l forbid-needed -r -d 'Forbid DT_NEEDED SONAME'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l allow-needed -r -d 'Allow DT_NEEDED SONAME'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l forbid-rpath -d 'Forbid DT_RPATH and DT_RUNPATH'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l forbid-textrel -d 'Forbid DT_TEXTREL and DF_TEXTREL'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-pie -d 'Require PIE/DSO'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-relro -r -a '{RELRO_VALUES}' -d 'Required RELRO level'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-nx -d 'Require non-executable stack'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-canary -d 'Require stack canary'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-fortify -d 'Require _FORTIFY_SOURCE symbols'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-cet -d 'Require Intel CET IBT and SHSTK on x86-64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-bti -d 'Require ARM64 BTI on AArch64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-pac -d 'Require ARM64 PAC on AArch64'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l max-x86-isa -r -a '{X86_ISA_VALUES}' -d 'Max x86-64 ISA level'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l require-hardening -d 'Require PIE, full RELRO, NX, canary'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -s r -l recursive -d 'Descend recursively into subdirectories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l exclude -r -d 'Exclude files or directories matching glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l tree -d 'Evaluate resolved transitive DT_NEEDED shared libraries'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -s L -l search-path -r -a '(__fish_complete_directories)' -d 'Extra library search directory for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l sysroot -r -a '(__fish_complete_directories)' -d 'Sysroot directory for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l use-env -d 'Also search LD_LIBRARY_PATH for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l no-default-paths -d 'Skip standard system dirs for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l max-depth -r -d 'Maximum transitive resolution depth for --tree'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l format -r -a '{MATRIX_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -l theme -r -a '{THEME_VALUES}' -d 'HTML color theme'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from matrix' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // diff
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -s r -l recursive -d 'Descend recursively into subdirectories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l exclude -r -d 'Exclude files or directories matching glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l ignore-needed -d 'Ignore DT_NEEDED library additions and removals'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l ignore-rpath -d 'Ignore DT_RPATH and DT_RUNPATH changes'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l ignore-interp -d 'Ignore PT_INTERP dynamic linker changes'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l ignore-hardening -d 'Ignore hardening and GNU property ISA regressions'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l check-exports -d 'Audit exported dynamic symbols and DT_VERDEF nodes'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l ignore-exports -d 'Skip automatic exported ABI auditing on shared libraries'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -l format -r -a '{DIFF_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -s q -l quiet -d 'Suppress stdout on pass'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from diff' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // exports
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -s r -l recursive -d 'Descend recursively into subdirectories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -l exclude -r -d 'Exclude files or directories matching glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -l filter -r -d 'Filter exported symbols by wildcard glob'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -l summary -d 'Aggregate exported ABI counts by version tag, type, and binding'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -l format -r -a '{EXPORTS_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -l theme -r -a '{THEME_VALUES}' -d 'HTML color theme'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from exports' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // tree
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -s L -l search-path -r -a '(__fish_complete_directories)' -d 'Extra library search directory'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l sysroot -r -a '(__fish_complete_directories)' -d 'Sysroot directory'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l use-env -d 'Also search LD_LIBRARY_PATH'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l no-default-paths -d 'Skip standard system library directories'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l max-depth -r -d 'Maximum transitive resolution depth'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l fail-on-missing -d 'Exit 1 if any dependency is unresolved'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -l format -r -a '{TREE_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -s q -l quiet -d 'Suppress stdout when no dependencies are missing'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from tree' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // init
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from init' -l target -r -a '{single_target_ids}' -d 'Target distro baseline'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from init' -l force -d 'Overwrite existing config file'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from init' -l stdout -d 'Print starter config to stdout'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from init' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // explain
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from explain' -l list -d 'List all check and diff rules'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from explain' -l format -r -a '{EXPLAIN_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from explain' -s o -l out -r -F -d 'Write output to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from explain' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from explain' -f -a '{rule_ids}' -d 'Rule ID'"
    );
    let _ = writeln!(out);

    // targets
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from targets' -l format -r -a '{TARGETS_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from targets' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from targets' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // host
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from host' -l sysroot -r -a '(__fish_complete_directories)' -d 'Inspect Linux root filesystem'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from host' -l format -r -a '{HOST_FORMAT_VALUES}' -d 'Output format'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from host' -s o -l out -r -F -d 'Write report to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from host' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(out);

    // completions & help
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from completions' -s o -l out -r -F -d 'Write completion script to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from completions' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from completions' -f -a '{SHELL_VALUES}' -d 'Shell'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from man' -s o -l out -r -F -d 'Write roff manpage to FILE'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from man' -s h -l help -d 'Show help'"
    );
    let _ = writeln!(
        out,
        "complete -c bincompat -n '__fish_seen_subcommand_from help' -f -a 'scan check matrix diff exports tree init explain targets host completions man' -d 'Subcommand'"
    );
    out
}

fn ps_quote_words(words: &str) -> String {
    words
        .split_whitespace()
        .map(|w| format!("'{w}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_powershell(single_target_ids: &str, rule_ids: &str) -> String {
    let ps_subcommands = ps_quote_words(SUBCOMMANDS);
    let ps_help_topics = ps_quote_words(
        "scan check matrix diff exports tree init explain targets host completions man",
    );
    let ps_formats = ps_quote_words(FORMAT_VALUES);
    let ps_scan_formats = ps_quote_words(SCAN_FORMAT_VALUES);
    let ps_diff_formats = ps_quote_words(DIFF_FORMAT_VALUES);
    let ps_matrix_formats = ps_quote_words(MATRIX_FORMAT_VALUES);
    let ps_exports_formats = ps_quote_words(EXPORTS_FORMAT_VALUES);
    let ps_tree_formats = ps_quote_words(TREE_FORMAT_VALUES);
    let ps_targets_formats = ps_quote_words(TARGETS_FORMAT_VALUES);
    let ps_host_formats = ps_quote_words(HOST_FORMAT_VALUES);
    let ps_explain_formats = ps_quote_words(EXPLAIN_FORMAT_VALUES);
    let ps_themes = ps_quote_words(THEME_VALUES);
    let ps_relro = ps_quote_words(RELRO_VALUES);
    let ps_isa = ps_quote_words(X86_ISA_VALUES);
    let ps_shells = ps_quote_words(SHELL_VALUES);
    let ps_single_targets = ps_quote_words(single_target_ids);
    let ps_rules = ps_quote_words(rule_ids);
    let ps_scan_flags = ps_quote_words(SCAN_FLAGS);
    let ps_check_flags = ps_quote_words(CHECK_FLAGS);
    let ps_matrix_flags = ps_quote_words(MATRIX_FLAGS);
    let ps_diff_flags = ps_quote_words(DIFF_FLAGS);
    let ps_exports_flags = ps_quote_words(EXPORTS_FLAGS);
    let ps_tree_flags = ps_quote_words(TREE_FLAGS);
    let ps_init_flags = ps_quote_words(INIT_FLAGS);
    let ps_explain_flags = ps_quote_words(EXPLAIN_FLAGS);
    let ps_targets_flags = ps_quote_words(TARGETS_FLAGS);
    let ps_host_flags = ps_quote_words(HOST_FLAGS);
    let ps_completions_flags = ps_quote_words(COMPLETIONS_FLAGS);
    let ps_man_flags = ps_quote_words(MAN_FLAGS);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# PowerShell completion for bincompat");
    let _ = writeln!(
        out,
        "# Load via: bincompat completions powershell | Out-String | Invoke-Expression"
    );
    let _ = writeln!(
        out,
        "Register-ArgumentCompleter -Native -CommandName @('bincompat', 'bincompat.exe') -ScriptBlock {{"
    );
    let _ = writeln!(
        out,
        "    param($wordToComplete, $commandAst, $cursorPosition)"
    );
    let _ = writeln!(
        out,
        "    $elements = @($commandAst.CommandElements | ForEach-Object {{ $_.Extent.Text }})"
    );
    let _ = writeln!(
        out,
        "    $subcmd = if ($elements.Count -ge 2) {{ $elements[1] }} else {{ '' }}"
    );
    let _ = writeln!(out, "    $prev = ''");
    let _ = writeln!(out, "    if ([string]::IsNullOrEmpty($wordToComplete)) {{");
    let _ = writeln!(
        out,
        "        if ($elements.Count -ge 2) {{ $prev = $elements[$elements.Count - 1] }}"
    );
    let _ = writeln!(out, "    }} elseif ($elements.Count -ge 3) {{");
    let _ = writeln!(out, "        $prev = $elements[$elements.Count - 2]");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    $inlineFlag = ''");
    let _ = writeln!(out, "    $inlinePrefix = ''");
    let _ = writeln!(out, "    $matchWord = $wordToComplete");
    let _ = writeln!(
        out,
        "    if ($wordToComplete -match '^(--[a-z0-9-]+)=(.*)$') {{"
    );
    let _ = writeln!(out, "        $inlineFlag = $Matches[1]");
    let _ = writeln!(out, "        $inlinePrefix = \"$inlineFlag=\"");
    let _ = writeln!(out, "        $matchWord = $Matches[2]");
    let _ = writeln!(out, "        $prev = $inlineFlag");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    $emit = {{");
    let _ = writeln!(
        out,
        "        param([string[]]$candidates, [string]$resultType = 'ParameterValue')"
    );
    let _ = writeln!(
        out,
        "        $candidates | Where-Object {{ $_ -like \"$matchWord*\" }} | ForEach-Object {{"
    );
    let _ = writeln!(
        out,
        "            $text = if ($inlinePrefix) {{ \"$inlinePrefix$_\" }} else {{ $_ }}"
    );
    let _ = writeln!(out, "            [System.Management.Automation.CompletionResult]::new($text, $_, $resultType, $_)");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    if ($elements.Count -eq 1 -or ($elements.Count -eq 2 -and -not [string]::IsNullOrEmpty($wordToComplete))) {{");
    let _ = writeln!(
        out,
        "        & $emit @({ps_subcommands}, '-h', '--help', '-V', '--version') 'Command'"
    );
    let _ = writeln!(out, "        return");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    switch ($prev) {{");
    let _ = writeln!(out, "        '--format' {{");
    let _ = writeln!(out, "            switch ($subcmd) {{");
    let _ = writeln!(
        out,
        "                'targets' {{ & $emit @({ps_targets_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'host' {{ & $emit @({ps_host_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'explain' {{ & $emit @({ps_explain_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'tree' {{ & $emit @({ps_tree_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'matrix' {{ & $emit @({ps_matrix_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'exports' {{ & $emit @({ps_exports_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'diff' {{ & $emit @({ps_diff_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                'scan' {{ & $emit @({ps_scan_formats}); return }}"
    );
    let _ = writeln!(
        out,
        "                default {{ & $emit @({ps_formats}); return }}"
    );
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(
        out,
        "        '--target' {{ & $emit @({ps_single_targets}); return }}"
    );
    let _ = writeln!(
        out,
        "        '--targets' {{ & $emit @({ps_single_targets}); return }}"
    );
    let _ = writeln!(
        out,
        "        '--require-relro' {{ & $emit @({ps_relro}); return }}"
    );
    let _ = writeln!(
        out,
        "        '--max-x86-isa' {{ & $emit @({ps_isa}); return }}"
    );
    let _ = writeln!(
        out,
        "        '--theme' {{ & $emit @({ps_themes}); return }}"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    $isFlag = $wordToComplete.StartsWith('-')");
    let _ = writeln!(out, "    switch ($subcmd) {{");
    let _ = writeln!(
        out,
        "        'scan' {{ if ($isFlag) {{ & $emit @({ps_scan_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'check' {{ if ($isFlag) {{ & $emit @({ps_check_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'matrix' {{ if ($isFlag) {{ & $emit @({ps_matrix_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'diff' {{ if ($isFlag) {{ & $emit @({ps_diff_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'exports' {{ if ($isFlag) {{ & $emit @({ps_exports_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'tree' {{ if ($isFlag) {{ & $emit @({ps_tree_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(
        out,
        "        'init' {{ if ($isFlag) {{ & $emit @({ps_init_flags}) 'ParameterName' }} }}"
    );
    let _ = writeln!(out, "        'explain' {{");
    let _ = writeln!(
        out,
        "            if ($isFlag) {{ & $emit @({ps_explain_flags}) 'ParameterName' }}"
    );
    let _ = writeln!(
        out,
        "            else {{ & $emit @({ps_rules}) 'ParameterValue' }}"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(
        out,
        "        'targets' {{ & $emit @({ps_targets_flags}) 'ParameterName' }}"
    );
    let _ = writeln!(
        out,
        "        'host' {{ & $emit @({ps_host_flags}) 'ParameterName' }}"
    );
    let _ = writeln!(out, "        'completions' {{");
    let _ = writeln!(
        out,
        "            if ($isFlag) {{ & $emit @({ps_completions_flags}) 'ParameterName' }}"
    );
    let _ = writeln!(
        out,
        "            else {{ & $emit @({ps_shells}) 'ParameterValue' }}"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(
        out,
        "        'man' {{ & $emit @({ps_man_flags}) 'ParameterName' }}"
    );
    let _ = writeln!(
        out,
        "        'help' {{ & $emit @({ps_help_topics}) 'Command' }}"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_shells_and_rejects_unknown() {
        assert_eq!(Shell::parse("bash").unwrap(), Shell::Bash);
        assert_eq!(Shell::parse("ZSH").unwrap(), Shell::Zsh);
        assert_eq!(Shell::parse("Fish").unwrap(), Shell::Fish);
        assert_eq!(Shell::parse("powershell").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::parse("PWSH").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::parse("ps").unwrap(), Shell::PowerShell);
        assert_eq!(Shell::parse("ps1").unwrap(), Shell::PowerShell);
        assert!(Shell::parse("nushell").is_err());
        assert_eq!(Shell::Bash.as_str(), "bash");
        assert_eq!(Shell::Zsh.as_str(), "zsh");
        assert_eq!(Shell::Fish.as_str(), "fish");
        assert_eq!(Shell::PowerShell.as_str(), "powershell");
    }

    #[test]
    fn all_shells_include_all_subcommands_flags_formats_relro_and_dynamic_targets() {
        let targets = supported_target_ids();
        let required_subcommands = [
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
            "help",
        ];
        let required_flags = [
            "target",
            "targets",
            "force",
            "stdout",
            "config",
            "format",
            "out",
            "all-symbols",
            "recursive",
            "fail-fast",
            "quiet",
            "filter",
            "summary",
            "theme",
            "check-exports",
            "ignore-exports",
            "search-path",
            "sysroot",
            "use-env",
            "no-default-paths",
            "max-depth",
            "fail-on-missing",
            "forbid-rpath",
            "forbid-textrel",
            "forbid-needed",
            "allow-needed",
            "allow-symbol",
            "ignore-weak-symbols",
            "ignore-needed",
            "ignore-rpath",
            "ignore-interp",
            "ignore-hardening",
            "exclude",
            "forbid-abi-tag",
            "max-glibc",
            "max-glibcxx",
            "max-cxxabi",
            "max-version",
            "require-pie",
            "require-relro",
            "require-nx",
            "require-canary",
            "require-fortify",
            "require-cet",
            "require-bti",
            "require-pac",
            "max-x86-isa",
            "require-hardening",
            "baseline",
            "exports-baseline",
            "tree",
            "help",
        ];

        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let script = render_completions(shell);
            for sub in required_subcommands {
                assert!(
                    script.contains(sub),
                    "{shell:?} completion missing subcommand {sub}"
                );
            }
            for flag in required_flags {
                let needle = match shell {
                    Shell::Fish => format!("-l {flag}"),
                    Shell::Bash | Shell::Zsh | Shell::PowerShell => format!("--{flag}"),
                };
                assert!(
                    script.contains(&needle),
                    "{shell:?} completion missing flag {needle}"
                );
            }
            for fmt in [
                "text",
                "json",
                "markdown",
                "sarif",
                "github",
                "html",
                "junit",
                "csv",
                "dot",
                "cyclonedx",
            ] {
                assert!(
                    script.contains(fmt),
                    "{shell:?} completion missing format value {fmt}"
                );
            }
            for rule_id in all_rule_ids() {
                assert!(
                    script.contains(rule_id),
                    "{shell:?} completion missing rule ID {rule_id}"
                );
            }
            for relro in ["partial", "full"] {
                assert!(
                    script.contains(relro),
                    "{shell:?} completion missing relro level {relro}"
                );
            }
            for isa in ["v1", "v2", "v3", "v4"] {
                assert!(
                    script.contains(isa),
                    "{shell:?} completion missing x86 ISA level {isa}"
                );
            }
            assert!(
                script.contains("powershell"),
                "{shell:?} completion missing powershell shell name"
            );
            assert!(
                !script.contains("none partial full"),
                "{shell:?} completion must not advertise invalid --require-relro value 'none'"
            );
            for target_id in &targets {
                assert!(
                    script.contains(target_id),
                    "{shell:?} completion missing dynamic target {target_id}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn bash_completion_script_passes_bash_syntax_check_when_available() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let Ok(mut child) = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        let script = render_completions(Shell::Bash);
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "bash -n failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn powershell_completion_script_is_balanced_and_passes_pwsh_parser_when_available() {
        let script = render_completions(Shell::PowerShell);
        assert!(script.contains("Register-ArgumentCompleter"));
        assert!(script.contains("[System.Management.Automation.CompletionResult]::new"));

        // Static delimiter balance check (always runs on every OS)
        let mut brace_depth = 0i32;
        let mut paren_depth = 0i32;
        let mut in_single = false;
        let mut in_double = false;
        let mut prev_backtick = false;
        for ch in script.chars() {
            if in_single {
                if ch == '\'' {
                    in_single = false;
                }
                continue;
            }
            if in_double {
                if ch == '"' && !prev_backtick {
                    in_double = false;
                }
                prev_backtick = ch == '`' && !prev_backtick;
                continue;
            }
            match ch {
                '\'' => in_single = true,
                '"' => {
                    in_double = true;
                    prev_backtick = false;
                }
                '{' => brace_depth += 1,
                '}' => {
                    brace_depth -= 1;
                    assert!(brace_depth >= 0, "unbalanced '}}' in PowerShell script");
                }
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    assert!(paren_depth >= 0, "unbalanced ')' in PowerShell script");
                }
                _ => {}
            }
        }
        assert!(!in_single, "unclosed single quote in PowerShell script");
        assert!(!in_double, "unclosed double quote in PowerShell script");
        assert_eq!(brace_depth, 0, "unclosed '{{' in PowerShell script");
        assert_eq!(paren_depth, 0, "unclosed '(' in PowerShell script");

        // Live PowerShell AST syntax check whenever `pwsh` is installed (e.g. GitHub runners)
        let parse_cmd = "\
            $code = [Console]::In.ReadToEnd(); \
            $tokens = $null; $errors = $null; \
            [void][System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors); \
            if ($errors.Count -gt 0) { $errors | ForEach-Object { [Console]::Error.WriteLine($_.Message) }; exit 1 }";
        if let Ok(mut child) = std::process::Command::new("pwsh")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                parse_cmd,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "pwsh parser rejected PowerShell completion script: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

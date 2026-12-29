#![forbid(unsafe_code)]

pub mod completions;
pub mod config;
pub mod diff;
pub mod distro;
pub mod elf;
pub mod error;
pub mod explain;
pub mod exports;
pub mod host;
mod html;
pub mod manpage;
pub mod matrix;
pub mod policy;
pub mod report;
pub mod sbom;
pub mod snapshot;
pub mod tree;
pub mod version;
pub mod walk;

pub use completions::{render_completions, Shell};
pub use config::{
    load_policy_config, parse_policy_config, render_starter_config, PolicyConfig,
    DEFAULT_INIT_TARGET,
};
pub use diff::{
    diff_analyses, diff_analyses_with_options, diff_directories, diff_directory_and_snapshot,
    diff_directory_and_snapshot_with_mode, diff_exported_abi_only, diff_snapshot_and_directory,
    diff_snapshot_and_directory_with_mode, diff_snapshots, diff_snapshots_with_mode,
    BatchDiffEntry, BatchDiffReport, BinaryDiff, DiffImprovements, DiffOptions, DiffRegression,
};
pub use distro::{
    evaluate_distro_matrix, is_musl_target_spec, lookup_distro, supported_target_ids,
    target_aliases, DistroBaseline, DistroCompatibility, TargetLibc, DISTRO_BASELINES,
};
pub use elf::{
    analyze_bytes, analyze_file, analyze_file_for_exports, analyze_file_with_options,
    try_analyze_elf64_file, try_analyze_elf64_file_for_exports, AbiTagRequirement, AnalyzeOptions,
    AttributedSymbol, BinaryAnalysis, Endianness, ExportedSymbol, GnuProperties, HardeningReport,
    NxStatus, PieStatus, RelroStatus, SymbolBinding, SymbolType, SymbolVisibility,
    VersionDefinition, VersionRequirement, VER_FLG_BASE, VER_FLG_WEAK,
};
pub use error::{BincompatError, Result};
pub use explain::{
    all_rule_ids, lookup_rule, render_explain_list, render_explain_rule, RuleDoc, RULE_DOCS,
};
pub use exports::{
    export_symbol_matches_glob, format_export_chunk, render_batch_exports, render_exports,
    render_exports_summary, summarize_exports, write_batch_exports, write_formatted_export_chunks,
    BatchExportEntry, ExportReportOptions, ExportVersionSummary, ExportsSummary,
    ExportsSummaryAccumulator, FormattedExportChunk,
};
pub use host::{
    apply_host_abi_to_policy, detect_host, detect_host_from_sysroot, extract_verdef_abi,
    is_host_target_spec, parse_kernel_release, parse_os_release, render_host, render_host_toml,
    HostAbi, OsRelease, HOST_TARGET_ID,
};
pub use html::HtmlTheme;
pub use manpage::render_manpage;
pub use matrix::{
    all_matrix_targets, evaluate_matrix, evaluate_matrix_with_host, parse_matrix_targets,
    parse_matrix_targets_with_host, render_matrix, MatrixBinaryEntry, MatrixMetadata,
    MatrixRenderOptions, MatrixReport, MatrixTarget, MatrixTargetResult,
};
pub use policy::{
    CheckBaseline, CheckBaselineEntry, ExportsBaseline, ExportsBaselineEntry, Policy,
    PolicyEvaluation, Violation,
};
pub use report::{
    render_batch_check, render_batch_check_with_options, render_batch_check_with_report_options,
    render_batch_diff, render_batch_scan, render_batch_scan_with_options,
    render_batch_scan_with_report_options, render_check, render_check_text,
    render_check_with_options, render_diff, render_fleet_summary, render_scan, render_scan_text,
    render_scan_with_options, render_targets, render_tree_check, render_tree_check_with_options,
    summarize_check, summarize_scan, summarize_tree_check, write_batch_check_with_report_options,
    write_batch_scan_with_report_options, write_tree_check_with_report_options, BatchCheckEntry,
    BatchReportOptions, BatchScanEntry, FleetSummary, FleetSummaryMode, OutputFormat,
    SummaryCountBucket,
};
pub use sbom::{render_batch_scan_cyclonedx, render_scan_cyclonedx, render_tree_cyclonedx};
pub use snapshot::{
    is_json_snapshot_file, load_scan_snapshot, load_scan_snapshot_with_kind, parse_scan_snapshot,
    parse_scan_snapshot_with_kind, ScanSnapshot, SnapshotEntry, SnapshotKind,
};
pub use tree::{
    check_dependency_tree, check_dependency_trees, check_dependency_trees_with_cache,
    collect_dependency_tree_analyses, collect_dependency_tree_analyses_with_cache, render_tree,
    resolve_dependency_tree, resolve_dependency_tree_with_cache, DependencyNode, DependencyStatus,
    DependencyTree, ResolutionSource, ResolvedLibrarySummary, TreeCheckReport,
    TreeCollectedAnalyses, TreeOptions, TreeParseCache, TreeSummary, DEFAULT_TREE_MAX_DEPTH,
};
pub use version::{Version, VersionTag};
pub use walk::{
    collect_candidate_files, discover_targets, glob_matches, is_elf64_file, CandidatePath,
    CollectedCandidates, DiscoverOptions, DiscoveredTargets,
};

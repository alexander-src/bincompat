use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::io::Read;
use std::path::Path;

use crate::distro::evaluate_distro_matrix;
use crate::elf::{BinaryAnalysis, Endianness, PieStatus};
use crate::report::BatchScanEntry;
use crate::tree::{DependencyNode, DependencyStatus, DependencyTree, ResolvedLibrarySummary};

const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const CYCLONEDX_SCHEMA_URI: &str = "http://cyclonedx.org/schema/bom-1.5.schema.json";

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let o = i * 4;
            *word = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes a lowercase SHA-256 hex digest of a file on disk if it is a readable regular file.
fn sha256_file_if_readable(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hex_lower(&hasher.finalize()))
}

/// Produces a deterministic RFC 4122 UUID v5 URN from an arbitrary seed payload so
/// repeated CycloneDX SBOM exports over identical inputs are bit-for-bit reproducible.
fn deterministic_serial_number(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"bincompat:cyclonedx:1.5:");
    hasher.update(seed.as_bytes());
    let mut b = hasher.finalize();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[derive(Debug, Clone)]
struct CdxComponent {
    comp_type: &'static str,
    bom_ref: String,
    name: String,
    scope: Option<&'static str>,
    sha256: Option<String>,
    properties: Vec<(String, String)>,
}

fn push_json_escaped(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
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

fn path_basename(raw: &str) -> String {
    Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| raw.to_string())
}

fn component_type_for_analysis(analysis: &BinaryAnalysis) -> &'static str {
    if analysis.hardening.pie == PieStatus::Dso {
        "library"
    } else {
        "application"
    }
}

fn properties_for_analysis(path_label: &str, analysis: &BinaryAnalysis) -> Vec<(String, String)> {
    let mut props = Vec::new();
    props.push(("bincompat:path".to_string(), path_label.to_string()));
    props.push(("bincompat:elf_type".to_string(), analysis.elf_type.clone()));
    props.push(("bincompat:arch".to_string(), analysis.machine.clone()));
    props.push((
        "bincompat:endianness".to_string(),
        match analysis.endianness {
            Endianness::Little => "little",
            Endianness::Big => "big",
        }
        .to_string(),
    ));
    props.push((
        "bincompat:linkage".to_string(),
        if analysis.is_dynamic {
            "dynamic"
        } else {
            "static"
        }
        .to_string(),
    ));
    if let Some(soname) = &analysis.soname {
        props.push(("bincompat:soname".to_string(), soname.clone()));
    }
    if let Some(interp) = &analysis.interpreter {
        props.push(("bincompat:interpreter".to_string(), interp.clone()));
    }
    if let Some(rpath) = &analysis.rpath {
        props.push(("bincompat:rpath".to_string(), rpath.clone()));
    }
    if let Some(runpath) = &analysis.runpath {
        props.push(("bincompat:runpath".to_string(), runpath.clone()));
    }
    let matrix = evaluate_distro_matrix(analysis);
    if let Some(oldest) = matrix.iter().find(|entry| entry.compatible) {
        props.push((
            "bincompat:oldest_compatible_distro".to_string(),
            oldest.baseline.id.to_string(),
        ));
    }
    for (family, ver) in &analysis.max_versions {
        props.push((format!("bincompat:max_version:{family}"), ver.to_string()));
    }
    for tag in &analysis.abi_tags {
        props.push(("bincompat:abi_tag".to_string(), tag.tag.clone()));
    }
    props.push((
        "bincompat:hardening:pie".to_string(),
        analysis.hardening.pie.as_str().to_string(),
    ));
    props.push((
        "bincompat:hardening:relro".to_string(),
        analysis.hardening.relro.as_str().to_string(),
    ));
    props.push((
        "bincompat:hardening:nx".to_string(),
        analysis.hardening.nx.as_str().to_string(),
    ));
    props.push((
        "bincompat:hardening:canary".to_string(),
        analysis.hardening.stack_canary.to_string(),
    ));
    props.push((
        "bincompat:hardening:fortify".to_string(),
        analysis.has_fortify_symbols().to_string(),
    ));
    props.push((
        "bincompat:hardening:textrel".to_string(),
        analysis.has_textrel.to_string(),
    ));
    if analysis.gnu_properties.cet_ibt {
        props.push((
            "bincompat:gnu_property:cet_ibt".to_string(),
            "true".to_string(),
        ));
    }
    if analysis.gnu_properties.cet_shstk {
        props.push((
            "bincompat:gnu_property:cet_shstk".to_string(),
            "true".to_string(),
        ));
    }
    if analysis.gnu_properties.aarch64_bti {
        props.push((
            "bincompat:gnu_property:aarch64_bti".to_string(),
            "true".to_string(),
        ));
    }
    if analysis.gnu_properties.aarch64_pac {
        props.push((
            "bincompat:gnu_property:aarch64_pac".to_string(),
            "true".to_string(),
        ));
    }
    if let Some(level) = analysis.gnu_properties.x86_isa_level() {
        props.push((
            "bincompat:gnu_property:x86_isa_level".to_string(),
            format!("x86-64-v{level}"),
        ));
    }
    props
}

fn component_for_analysis(
    bom_ref: String,
    path_label: &str,
    analysis: &BinaryAnalysis,
    scope: Option<&'static str>,
) -> CdxComponent {
    let comp_type = component_type_for_analysis(analysis);
    let name = if comp_type == "library" {
        analysis
            .soname
            .clone()
            .unwrap_or_else(|| path_basename(path_label))
    } else {
        path_basename(path_label)
    };
    let sha256 = sha256_file_if_readable(Path::new(path_label));
    let properties = properties_for_analysis(path_label, analysis);
    CdxComponent {
        comp_type,
        bom_ref,
        name,
        scope,
        sha256,
        properties,
    }
}

fn component_for_resolved_lib(bom_ref: String, lib: &ResolvedLibrarySummary) -> CdxComponent {
    let path_str = lib.path.display().to_string();
    let name = lib
        .soname
        .clone()
        .unwrap_or_else(|| path_basename(&path_str));
    let sha256 = sha256_file_if_readable(&lib.path);
    let mut properties = vec![
        ("bincompat:path".to_string(), path_str),
        (
            "bincompat:resolution_status".to_string(),
            "resolved".to_string(),
        ),
        (
            "bincompat:resolution_source".to_string(),
            lib.source.as_str().to_string(),
        ),
    ];
    if let Some(soname) = &lib.soname {
        properties.push(("bincompat:soname".to_string(), soname.clone()));
    }
    if lib.has_dt_relr {
        properties.push(("bincompat:has_dt_relr".to_string(), "true".to_string()));
    }
    for (family, ver) in &lib.max_versions {
        properties.push((format!("bincompat:max_version:{family}"), ver.to_string()));
    }
    for tag in &lib.abi_tags {
        properties.push(("bincompat:abi_tag".to_string(), tag.tag.clone()));
    }
    CdxComponent {
        comp_type: "library",
        bom_ref,
        name,
        scope: Some("required"),
        sha256,
        properties,
    }
}

fn component_for_needed_placeholder(
    bom_ref: String,
    needed: &str,
    resolution_status: Option<&str>,
) -> CdxComponent {
    let mut properties = Vec::new();
    if let Some(status) = resolution_status {
        properties.push((
            "bincompat:resolution_status".to_string(),
            status.to_string(),
        ));
    }
    CdxComponent {
        comp_type: "library",
        bom_ref,
        name: needed.to_string(),
        scope: Some("required"),
        sha256: None,
        properties,
    }
}

fn push_component_json(out: &mut String, comp: &CdxComponent, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str(&pad);
    out.push_str("{\n");
    let _ = write!(out, "{inner}\"type\": ");
    push_json_escaped(out, comp.comp_type);
    out.push_str(",\n");
    let _ = write!(out, "{inner}\"bom-ref\": ");
    push_json_escaped(out, &comp.bom_ref);
    out.push_str(",\n");
    let _ = write!(out, "{inner}\"name\": ");
    push_json_escaped(out, &comp.name);
    if let Some(scope) = comp.scope {
        out.push_str(",\n");
        let _ = write!(out, "{inner}\"scope\": ");
        push_json_escaped(out, scope);
    }
    if let Some(hash) = &comp.sha256 {
        out.push_str(",\n");
        let _ = writeln!(out, "{inner}\"hashes\": [");
        let _ = writeln!(out, "{inner}  {{");
        let _ = writeln!(out, "{inner}    \"alg\": \"SHA-256\",");
        let _ = write!(out, "{inner}    \"content\": ");
        push_json_escaped(out, hash);
        out.push('\n');
        let _ = writeln!(out, "{inner}  }}");
        let _ = write!(out, "{inner}]");
    }
    if !comp.properties.is_empty() {
        out.push_str(",\n");
        let _ = writeln!(out, "{inner}\"properties\": [");
        for (i, (k, v)) in comp.properties.iter().enumerate() {
            let _ = write!(out, "{inner}  {{ \"name\": ");
            push_json_escaped(out, k);
            out.push_str(", \"value\": ");
            push_json_escaped(out, v);
            out.push_str(" }");
            if i + 1 < comp.properties.len() {
                out.push(',');
            }
            out.push('\n');
        }
        let _ = write!(out, "{inner}]");
    }
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

fn render_cyclonedx_document(
    root_component: Option<&CdxComponent>,
    components: &[CdxComponent],
    dependencies: &BTreeMap<String, BTreeSet<String>>,
) -> String {
    let mut seed = String::new();
    if let Some(root) = root_component {
        let _ = writeln!(
            seed,
            "root:{}:{}:{}",
            root.bom_ref,
            root.name,
            root.sha256.as_deref().unwrap_or("")
        );
    }
    for comp in components {
        let _ = writeln!(
            seed,
            "comp:{}:{}:{}",
            comp.bom_ref,
            comp.name,
            comp.sha256.as_deref().unwrap_or("")
        );
    }
    for (parent, children) in dependencies {
        let _ = write!(seed, "dep:{parent}:");
        for child in children {
            let _ = write!(seed, "{child},");
        }
        seed.push('\n');
    }
    let serial = deterministic_serial_number(&seed);

    let mut out = String::with_capacity(2048);
    out.push_str("{\n");
    let _ = write!(out, "  \"$schema\": ");
    push_json_escaped(&mut out, CYCLONEDX_SCHEMA_URI);
    out.push_str(",\n");
    out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    out.push_str("  \"specVersion\": \"1.5\",\n");
    let _ = write!(out, "  \"serialNumber\": ");
    push_json_escaped(&mut out, &serial);
    out.push_str(",\n");
    out.push_str("  \"version\": 1,\n");
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"tools\": {\n");
    out.push_str("      \"components\": [\n");
    out.push_str("        {\n");
    out.push_str("          \"type\": \"application\",\n");
    out.push_str("          \"name\": \"bincompat\",\n");
    out.push_str("          \"version\": ");
    push_json_escaped(&mut out, VERSION_STR);
    out.push('\n');
    out.push_str("        }\n");
    out.push_str("      ]\n");
    out.push_str("    }");
    if let Some(root) = root_component {
        out.push_str(",\n");
        out.push_str("    \"component\":\n");
        push_component_json(&mut out, root, 4);
        out.push('\n');
    } else {
        out.push('\n');
    }
    out.push_str("  },\n");

    out.push_str("  \"components\": [");
    if !components.is_empty() {
        out.push('\n');
        for (i, comp) in components.iter().enumerate() {
            push_component_json(&mut out, comp, 4);
            if i + 1 < components.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
    } else {
        out.push_str("],\n");
    }

    out.push_str("  \"dependencies\": [");
    if !dependencies.is_empty() {
        out.push('\n');
        let total = dependencies.len();
        for (idx, (parent, children)) in dependencies.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"ref\": ");
            push_json_escaped(&mut out, parent);
            out.push_str(",\n");
            out.push_str("      \"dependsOn\": [");
            if !children.is_empty() {
                out.push('\n');
                let child_total = children.len();
                for (cidx, child) in children.iter().enumerate() {
                    out.push_str("        ");
                    push_json_escaped(&mut out, child);
                    if cidx + 1 < child_total {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ]\n");
            } else {
                out.push_str("]\n");
            }
            out.push_str("    }");
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    } else {
        out.push_str("]\n");
    }
    out.push_str("}\n");
    out
}

/// Renders a single `bincompat scan` analysis as a CycloneDX 1.5 JSON SBOM.
pub fn render_scan_cyclonedx(path_label: &str, analysis: &BinaryAnalysis) -> String {
    let root_ref = format!("elf:{path_label}");
    let root = component_for_analysis(root_ref.clone(), path_label, analysis, None);

    let mut components = Vec::new();
    let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut root_deps = BTreeSet::new();
    let mut seen_needed = BTreeSet::new();

    for lib in &analysis.needed {
        let lib_ref = format!("dt-needed:{lib}");
        root_deps.insert(lib_ref.clone());
        if seen_needed.insert(lib_ref.clone()) {
            components.push(component_for_needed_placeholder(lib_ref.clone(), lib, None));
            dependencies.entry(lib_ref).or_default();
        }
    }
    dependencies.insert(root_ref, root_deps);

    render_cyclonedx_document(Some(&root), &components, &dependencies)
}

/// Renders a multi-binary `bincompat scan` batch as a CycloneDX 1.5 JSON SBOM.
///
/// When a scanned binary declares a `DT_NEEDED` entry matching another scanned binary's
/// `DT_SONAME` or basename, the CycloneDX `dependencies` edge links directly to that
/// scanned component; external libraries are emitted as `dt-needed:<name>` components.
pub fn render_batch_scan_cyclonedx(entries: &[BatchScanEntry]) -> String {
    let mut components = Vec::new();
    let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut used_refs: BTreeMap<String, usize> = BTreeMap::new();
    let mut entry_refs: Vec<String> = Vec::with_capacity(entries.len());
    let mut by_soname: BTreeMap<String, String> = BTreeMap::new();
    let mut by_basename: BTreeMap<String, String> = BTreeMap::new();

    for entry in entries {
        let base_ref = format!("elf:{}", entry.path);
        let count = used_refs.entry(base_ref.clone()).or_insert(0);
        *count += 1;
        let bom_ref = if *count == 1 {
            base_ref
        } else {
            format!("elf:{}#{}", entry.path, *count)
        };
        if let Some(soname) = &entry.analysis.soname {
            by_soname
                .entry(soname.clone())
                .or_insert_with(|| bom_ref.clone());
        }
        let base_name = path_basename(&entry.path);
        by_basename
            .entry(base_name)
            .or_insert_with(|| bom_ref.clone());
        components.push(component_for_analysis(
            bom_ref.clone(),
            &entry.path,
            &entry.analysis,
            Some("required"),
        ));
        entry_refs.push(bom_ref);
    }

    let mut seen_external = BTreeSet::new();
    for (entry, bom_ref) in entries.iter().zip(entry_refs.iter()) {
        let mut deps = BTreeSet::new();
        for needed in &entry.analysis.needed {
            let target_ref = by_soname
                .get(needed)
                .or_else(|| by_basename.get(needed))
                .cloned()
                .unwrap_or_else(|| {
                    let ext_ref = format!("dt-needed:{needed}");
                    if seen_external.insert(ext_ref.clone()) {
                        components.push(component_for_needed_placeholder(
                            ext_ref.clone(),
                            needed,
                            None,
                        ));
                        dependencies.entry(ext_ref.clone()).or_default();
                    }
                    ext_ref
                });
            if target_ref != *bom_ref {
                deps.insert(target_ref);
            }
        }
        dependencies.insert(bom_ref.clone(), deps);
    }

    render_cyclonedx_document(None, &components, &dependencies)
}

fn collect_tree_edges(
    parent_ref: &str,
    children: &[DependencyNode],
    path_to_ref: &BTreeMap<String, String>,
    missing_refs: &mut BTreeMap<String, String>,
    dependencies: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut direct = BTreeSet::new();
    for child in children {
        let child_ref = if let Some(resolved) = &child.resolved_path {
            let key = resolved.display().to_string();
            path_to_ref
                .get(&key)
                .cloned()
                .unwrap_or_else(|| format!("elf:{key}"))
        } else {
            let miss_ref = format!("missing:{}", child.needed);
            missing_refs
                .entry(miss_ref.clone())
                .or_insert_with(|| child.needed.clone());
            miss_ref
        };
        if child_ref != parent_ref {
            direct.insert(child_ref.clone());
        }
        if matches!(
            child.status,
            DependencyStatus::Resolved | DependencyStatus::DepthLimit
        ) {
            collect_tree_edges(
                &child_ref,
                &child.children,
                path_to_ref,
                missing_refs,
                dependencies,
            );
        }
    }
    dependencies
        .entry(parent_ref.to_string())
        .or_default()
        .extend(direct);
}

/// Renders a resolved `bincompat tree` transitive dependency closure as a CycloneDX 1.5 JSON SBOM.
pub fn render_tree_cyclonedx(tree: &DependencyTree) -> String {
    let root_path_str = tree.root_path.display().to_string();
    let root_ref = format!("elf:{root_path_str}");
    let root = component_for_analysis(root_ref.clone(), &root_path_str, &tree.root_analysis, None);

    let mut path_to_ref: BTreeMap<String, String> = BTreeMap::new();
    path_to_ref.insert(root_path_str, root_ref.clone());

    let mut components = Vec::new();
    let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for lib in &tree.resolved_libraries {
        let p = lib.path.display().to_string();
        let lib_ref = format!("elf:{p}");
        if path_to_ref.insert(p, lib_ref.clone()).is_none() {
            components.push(component_for_resolved_lib(lib_ref.clone(), lib));
            dependencies.entry(lib_ref).or_default();
        }
    }

    let mut missing_refs: BTreeMap<String, String> = BTreeMap::new();
    collect_tree_edges(
        &root_ref,
        &tree.root_children,
        &path_to_ref,
        &mut missing_refs,
        &mut dependencies,
    );

    for (miss_ref, needed_name) in missing_refs {
        components.push(component_for_needed_placeholder(
            miss_ref.clone(),
            &needed_name,
            Some("missing"),
        ));
        dependencies.entry(miss_ref).or_default();
    }

    render_cyclonedx_document(Some(&root), &components, &dependencies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{GnuProperties, HardeningReport, NxStatus, RelroStatus};
    use crate::tree::{ResolutionSource, TreeSummary};
    use crate::version::Version;
    use std::path::PathBuf;

    fn sample_analysis(
        pie: PieStatus,
        soname: Option<&str>,
        needed: &[&str],
        glibc: Option<(u32, u32)>,
    ) -> BinaryAnalysis {
        let mut max_versions = BTreeMap::new();
        if let Some((maj, min)) = glibc {
            max_versions.insert(
                "GLIBC".to_string(),
                Version::parse(&format!("{maj}.{min}")).unwrap(),
            );
        }
        BinaryAnalysis {
            elf_type: "ET_DYN".to_string(),
            machine: "x86_64".to_string(),
            endianness: Endianness::Little,
            is_dynamic: true,
            interpreter: (pie != PieStatus::Dso).then(|| "/lib64/ld-linux-x86-64.so.2".to_string()),
            soname: soname.map(ToOwned::to_owned),
            needed: needed.iter().map(|s| (*s).to_string()).collect(),
            rpath: None,
            runpath: None,
            dt_flags: 0,
            dt_flags_1: 0,
            has_dt_relr: false,
            has_textrel: false,
            hardening: HardeningReport {
                pie,
                relro: RelroStatus::Full,
                nx: NxStatus::Enabled,
                stack_canary: true,
            },
            gnu_properties: GnuProperties {
                cet_ibt: true,
                cet_shstk: true,
                aarch64_bti: false,
                aarch64_pac: false,
                x86_isa_needed: Some(0x4),
            },
            fortified_symbols: vec!["__memcpy_chk".to_string()],
            dynsym_count: 10,
            requirements: Vec::new(),
            max_versions,
            abi_tags: Vec::new(),
            verdefs: Vec::new(),
            exported_symbols: Vec::new(),
        }
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let cases = [
            (
                b"".as_slice(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".as_slice(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (input, expected) in cases {
            let mut h = Sha256::new();
            h.update(input);
            assert_eq!(hex_lower(&h.finalize()), expected);
        }
    }

    #[test]
    fn scan_cyclonedx_is_deterministic_and_includes_hardening_and_dependencies() {
        let analysis = sample_analysis(
            PieStatus::Pie,
            None,
            &["libm.so.6", "libc.so.6"],
            Some((2, 28)),
        );
        let first = render_scan_cyclonedx("/dist/my-app", &analysis);
        let second = render_scan_cyclonedx("/dist/my-app", &analysis);
        assert_eq!(first, second, "CycloneDX SBOM must be deterministic");
        assert!(first.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(first.contains("\"specVersion\": \"1.5\""));
        assert!(first.contains("\"serialNumber\": \"urn:uuid:"));
        assert!(first.contains("\"name\": \"my-app\""));
        assert!(first.contains("\"name\": \"bincompat:hardening:relro\", \"value\": \"full\""));
        assert!(first.contains("\"name\": \"bincompat:max_version:GLIBC\", \"value\": \"2.28\""));
        assert!(first.contains(
            "\"name\": \"bincompat:gnu_property:x86_isa_level\", \"value\": \"x86-64-v3\""
        ));
        assert!(first.contains("\"dt-needed:libc.so.6\""));
        assert!(first.contains("\"dt-needed:libm.so.6\""));
    }

    #[test]
    fn batch_scan_cyclonedx_links_internal_scanned_libraries_and_external_needed() {
        let app = sample_analysis(
            PieStatus::Pie,
            None,
            &["libfoo.so.1", "libc.so.6"],
            Some((2, 31)),
        );
        let libfoo = sample_analysis(
            PieStatus::Dso,
            Some("libfoo.so.1"),
            &["libc.so.6"],
            Some((2, 28)),
        );
        let sbom = render_batch_scan_cyclonedx(&[
            BatchScanEntry {
                path: "/dist/app".to_string(),
                analysis: app,
            },
            BatchScanEntry {
                path: "/dist/lib/libfoo.so.1".to_string(),
                analysis: libfoo,
            },
        ]);
        assert!(sbom.contains("\"bom-ref\": \"elf:/dist/app\""));
        assert!(sbom.contains("\"bom-ref\": \"elf:/dist/lib/libfoo.so.1\""));
        assert!(sbom.contains("\"bom-ref\": \"dt-needed:libc.so.6\""));
        assert!(!sbom.contains("\"bom-ref\": \"dt-needed:libfoo.so.1\""));
        assert!(sbom.contains("\"ref\": \"elf:/dist/app\""));
        assert!(sbom.contains("\"elf:/dist/lib/libfoo.so.1\""));
    }

    #[test]
    fn tree_cyclonedx_includes_resolved_missing_and_transitive_edges() {
        let root = sample_analysis(
            PieStatus::Pie,
            None,
            &["libfoo.so.1", "libmissing.so.9"],
            Some((2, 28)),
        );
        let mut lib_versions = BTreeMap::new();
        lib_versions.insert("GLIBC".to_string(), Version::parse("2.34").unwrap());
        let tree = DependencyTree {
            root_path: PathBuf::from("/dist/app"),
            root_analysis: root,
            root_children: vec![
                DependencyNode {
                    needed: "libfoo.so.1".to_string(),
                    status: DependencyStatus::Resolved,
                    resolved_path: Some(PathBuf::from("/dist/lib/libfoo.so.1")),
                    source: Some(ResolutionSource::Runpath),
                    searched_paths: Vec::new(),
                    soname: Some("libfoo.so.1".to_string()),
                    max_versions: lib_versions.clone(),
                    rpath: None,
                    runpath: None,
                    children: vec![DependencyNode {
                        needed: "libmissing.so.9".to_string(),
                        status: DependencyStatus::Missing,
                        resolved_path: None,
                        source: None,
                        searched_paths: Vec::new(),
                        soname: None,
                        max_versions: BTreeMap::new(),
                        rpath: None,
                        runpath: None,
                        children: Vec::new(),
                    }],
                },
                DependencyNode {
                    needed: "libmissing.so.9".to_string(),
                    status: DependencyStatus::Missing,
                    resolved_path: None,
                    source: None,
                    searched_paths: Vec::new(),
                    soname: None,
                    max_versions: BTreeMap::new(),
                    rpath: None,
                    runpath: None,
                    children: Vec::new(),
                },
            ],
            resolved_libraries: vec![ResolvedLibrarySummary {
                path: PathBuf::from("/dist/lib/libfoo.so.1"),
                soname: Some("libfoo.so.1".to_string()),
                source: ResolutionSource::Runpath,
                max_versions: lib_versions,
                has_dt_relr: true,
                abi_tags: Vec::new(),
            }],
            summary: TreeSummary {
                unique_resolved: 1,
                missing_count: 1,
                missing_libraries: vec!["libmissing.so.9".to_string()],
                cycle_count: 0,
                depth_limited_count: 0,
                max_versions: BTreeMap::new(),
                abi_tags: Vec::new(),
                has_dt_relr: true,
                distro_matrix: Vec::new(),
            },
        };

        let sbom = render_tree_cyclonedx(&tree);
        assert!(sbom.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(sbom.contains("\"bom-ref\": \"elf:/dist/app\""));
        assert!(sbom.contains("\"bom-ref\": \"elf:/dist/lib/libfoo.so.1\""));
        assert!(sbom.contains("\"name\": \"bincompat:resolution_source\", \"value\": \"runpath\""));
        assert!(sbom.contains("\"bom-ref\": \"missing:libmissing.so.9\""));
        assert!(sbom.contains("\"name\": \"bincompat:resolution_status\", \"value\": \"missing\""));
        assert!(sbom.contains("\"name\": \"bincompat:has_dt_relr\", \"value\": \"true\""));
    }

    #[test]
    fn sha256_file_hashes_real_file_on_disk() {
        let dir = std::env::temp_dir().join(format!("bincompat_sbom_sha_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        fs::write(&file, b"abc").unwrap();
        assert_eq!(
            sha256_file_if_readable(&file).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

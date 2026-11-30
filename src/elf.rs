use std::borrow::Cow;
#[cfg(not(unix))]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::io::ErrorKind;
use std::io::Read;
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::error::{BincompatError, Result};
use crate::version::{Version, VersionTag};

const FILE_HEAD_CACHE_SIZE: usize = 16 * 1024;
const VERINDEX_DENSE_LIMIT: usize = 4096;
const SMALL_VISITED_INLINE: usize = 32;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF64_SNIFF_MAGIC: [u8; 5] = [0x7f, b'E', b'L', b'F', 2];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_MIN_SIZE: usize = 56;
const ELF64_SHDR_MIN_SIZE: usize = 64;
const ELF64_DYN_SIZE: usize = 16;
const ELF64_SYM_SIZE: usize = 24;
const ELF64_VERSYM_SIZE: usize = 2;
const ELF64_VERNEED_SIZE: usize = 16;
const ELF64_VERNAUX_SIZE: usize = 16;
const ELF64_VERDEF_SIZE: usize = 20;
const ELF64_VERDAUX_SIZE: usize = 8;

/// `Elf64_Verdef.vd_flags` bit indicating the base (SONAME) file version definition.
pub const VER_FLG_BASE: u16 = 0x1;
/// `Elf64_Verdef.vd_flags` bit indicating a weak version definition.
pub const VER_FLG_WEAK: u16 = 0x2;

const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const ET_CORE: u16 = 4;

const PN_XNUM: u16 = 0xffff;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;

const PF_X: u32 = 0x1;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOTE: u32 = 7;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_ISA_1_NEEDED: u32 = 0xc000_8002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 0x1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 0x2;
const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: u32 = 0x1;
const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: u32 = 0x2;

const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const SHN_XINDEX: u16 = 0xffff;

const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;

const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_SONAME: i64 = 14;
const DT_RPATH: i64 = 15;
const DT_TEXTREL: i64 = 22;
const DT_BIND_NOW: i64 = 24;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_RELRSZ: i64 = 35;
const DT_RELR: i64 = 36;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;
const DT_VERNEED: i64 = 0x6fff_fffe;
const DT_VERNEEDNUM: i64 = 0x6fff_ffff;

const GNU_HASH_CHAIN_CHUNK_WORDS: usize = 1024;

const DF_TEXTREL: u64 = 0x4;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;
const DF_1_PIE: u64 = 0x0800_0000;

const VERSYM_HIDDEN_MASK: u16 = 0x8000;
const VERSYM_VERSION_MASK: u16 = 0x7fff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

impl Endianness {
    fn read_u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let end = offset.checked_add(2)?;
        let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        })
    }

    fn read_u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        })
    }

    fn read_u64(self, bytes: &[u8], offset: usize) -> Option<u64> {
        let end = offset.checked_add(8)?;
        let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u64::from_le_bytes(raw),
            Self::Big => u64::from_be_bytes(raw),
        })
    }

    fn read_i64(self, bytes: &[u8], offset: usize) -> Option<i64> {
        let end = offset.checked_add(8)?;
        let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => i64::from_le_bytes(raw),
            Self::Big => i64::from_be_bytes(raw),
        })
    }
}

/// Undefined dynamic symbol attributed to a GNU symbol version requirement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttributedSymbol {
    pub name: String,
    pub is_weak: bool,
    pub is_hidden: bool,
}

/// A single version requirement from `.gnu.version_r` (`Elf64_Vernaux`)
/// joined with all undefined `.dynsym` symbols that reference it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRequirement {
    pub library: String,
    pub raw_tag: String,
    pub parsed: VersionTag,
    pub version_index: u16,
    pub symbols: Vec<AttributedSymbol>,
}

/// Non-numeric ABI feature or private tag requirement (for example `GLIBC_ABI_DT_RELR`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AbiTagRequirement {
    pub library: String,
    pub tag: String,
    pub symbol_count: usize,
}

/// ELF dynamic symbol binding for an exported symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolBinding {
    Global,
    Weak,
    Unique,
}

impl SymbolBinding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "GLOBAL",
            Self::Weak => "WEAK",
            Self::Unique => "UNIQUE",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GLOBAL" => Some(Self::Global),
            "WEAK" => Some(Self::Weak),
            "UNIQUE" | "GNU_UNIQUE" => Some(Self::Unique),
            _ => None,
        }
    }
}

impl std::fmt::Display for SymbolBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ELF dynamic symbol type (`ELF64_ST_TYPE(st_info)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolType {
    Notype,
    Object,
    Func,
    Section,
    File,
    Common,
    Tls,
    Ifunc,
    Other(u8),
}

impl SymbolType {
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Notype,
            1 => Self::Object,
            2 => Self::Func,
            3 => Self::Section,
            4 => Self::File,
            5 => Self::Common,
            6 => Self::Tls,
            10 => Self::Ifunc,
            other => Self::Other(other),
        }
    }

    pub fn as_str_known(self) -> Option<&'static str> {
        match self {
            Self::Notype => Some("NOTYPE"),
            Self::Object => Some("OBJECT"),
            Self::Func => Some("FUNC"),
            Self::Section => Some("SECTION"),
            Self::File => Some("FILE"),
            Self::Common => Some("COMMON"),
            Self::Tls => Some("TLS"),
            Self::Ifunc => Some("IFUNC"),
            Self::Other(_) => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let up = raw.trim().to_ascii_uppercase();
        match up.as_str() {
            "NOTYPE" => Some(Self::Notype),
            "OBJECT" => Some(Self::Object),
            "FUNC" => Some(Self::Func),
            "SECTION" => Some(Self::Section),
            "FILE" => Some(Self::File),
            "COMMON" => Some(Self::Common),
            "TLS" => Some(Self::Tls),
            "IFUNC" | "GNU_IFUNC" => Some(Self::Ifunc),
            other => other
                .strip_prefix("OTHER(")
                .and_then(|s| s.strip_suffix(')'))
                .and_then(|n| n.parse::<u8>().ok())
                .map(Self::Other),
        }
    }
}

impl std::fmt::Display for SymbolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Notype => f.write_str("NOTYPE"),
            Self::Object => f.write_str("OBJECT"),
            Self::Func => f.write_str("FUNC"),
            Self::Section => f.write_str("SECTION"),
            Self::File => f.write_str("FILE"),
            Self::Common => f.write_str("COMMON"),
            Self::Tls => f.write_str("TLS"),
            Self::Ifunc => f.write_str("IFUNC"),
            Self::Other(n) => write!(f, "OTHER({n})"),
        }
    }
}

/// ELF symbol visibility (`ELF64_ST_VISIBILITY(st_other)`) for exported symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolVisibility {
    Default,
    Protected,
}

impl SymbolVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            Self::Protected => "PROTECTED",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "DEFAULT" => Some(Self::Default),
            "PROTECTED" => Some(Self::Protected),
            _ => None,
        }
    }
}

impl std::fmt::Display for SymbolVisibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exported GNU symbol version definition entry parsed from `.gnu.version_d`
/// (`SHT_GNU_VERDEF` / `DT_VERDEF`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VersionDefinition {
    pub index: u16,
    pub name: String,
    pub parents: Vec<String>,
    pub is_base: bool,
    pub is_weak: bool,
    pub hash: u32,
}

/// Defined exported dynamic symbol from `.dynsym` paired with `.gnu.version`
/// (`SHT_GNU_VERSYM`) and `.gnu.version_d` (`SHT_GNU_VERDEF`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExportedSymbol {
    pub name: String,
    pub version: Option<String>,
    pub is_default_version: bool,
    pub binding: SymbolBinding,
    pub sym_type: SymbolType,
    pub visibility: SymbolVisibility,
    pub size: u64,
}

impl ExportedSymbol {
    /// Formats the symbol using standard GNU `@@VER` (default) / `@VER` (hidden compat) notation.
    pub fn qualified_name(&self) -> String {
        match &self.version {
            Some(ver) if self.is_default_version => format!("{}@@{ver}", self.name),
            Some(ver) => format!("{}@{ver}", self.name),
            None => self.name.clone(),
        }
    }

    /// Returns the byte length of [`Self::qualified_name`] without allocating.
    #[inline]
    pub fn qualified_name_len(&self) -> usize {
        match &self.version {
            Some(ver) if self.is_default_version => self.name.len() + 2 + ver.len(),
            Some(ver) => self.name.len() + 1 + ver.len(),
            None => self.name.len(),
        }
    }
}

/// Position-independent execution status derived from `e_type`, `e_entry`,
/// `SHT_DYNAMIC`, `PT_INTERP`, `DT_SONAME`, and `DF_1_PIE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieStatus {
    Pie,
    Dso,
    NoPie,
    NotApplicable,
}

impl PieStatus {
    pub fn is_position_independent(self) -> bool {
        matches!(self, Self::Pie | Self::Dso)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pie => "pie",
            Self::Dso => "dso",
            Self::NoPie => "no-pie",
            Self::NotApplicable => "n/a",
        }
    }
}

/// Relocation read-only (RELRO) protection level derived from `PT_GNU_RELRO`
/// and eager-binding dynamic tags (`DT_BIND_NOW`, `DF_BIND_NOW`, `DF_1_NOW`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RelroStatus {
    None,
    Partial,
    Full,
}

impl RelroStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Partial => "partial",
            Self::Full => "full",
        }
    }
}

/// Non-executable stack (NX) status derived from `PT_GNU_STACK` (`p_flags & PF_X`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NxStatus {
    Enabled,
    Disabled,
    Missing,
}

impl NxStatus {
    pub fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Missing => "missing",
        }
    }
}

/// Binary security hardening summary extracted from ELF64 headers and symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    pub pie: PieStatus,
    pub relro: RelroStatus,
    pub nx: NxStatus,
    pub stack_canary: bool,
}

/// Hardware security and microarchitecture metadata parsed from
/// `PT_GNU_PROPERTY` or `.note.gnu.property` (`NT_GNU_PROPERTY_TYPE_0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GnuProperties {
    pub cet_ibt: bool,
    pub cet_shstk: bool,
    pub aarch64_bti: bool,
    pub aarch64_pac: bool,
    pub x86_isa_needed: Option<u32>,
}

impl GnuProperties {
    /// Returns the highest required x86-64 microarchitecture level (`1..=4`) from
    /// `GNU_PROPERTY_X86_ISA_1_NEEDED`, or `None` if no ISA bit is set.
    pub fn x86_isa_level(&self) -> Option<u8> {
        let bits = self.x86_isa_needed?;
        if (bits & 0x8) != 0 {
            Some(4)
        } else if (bits & 0x4) != 0 {
            Some(3)
        } else if (bits & 0x2) != 0 {
            Some(2)
        } else if (bits & 0x1) != 0 {
            Some(1)
        } else {
            None
        }
    }

    /// Returns true when both Intel CET IBT and SHSTK bits are set.
    pub fn has_cet(&self) -> bool {
        self.cet_ibt && self.cet_shstk
    }

    /// Returns true when no GNU property feature bits or x86 ISA levels are present.
    pub fn is_empty(&self) -> bool {
        !self.cet_ibt
            && !self.cet_shstk
            && !self.aarch64_bti
            && !self.aarch64_pac
            && self.x86_isa_level().is_none()
    }
}

/// Complete portability and hardening analysis for an ELF64 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryAnalysis {
    pub elf_type: String,
    pub machine: String,
    pub endianness: Endianness,
    pub is_dynamic: bool,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub dt_flags: u64,
    pub dt_flags_1: u64,
    pub has_dt_relr: bool,
    pub has_textrel: bool,
    pub hardening: HardeningReport,
    pub gnu_properties: GnuProperties,
    pub fortified_symbols: Vec<String>,
    pub dynsym_count: usize,
    pub requirements: Vec<VersionRequirement>,
    pub max_versions: BTreeMap<String, Version>,
    pub abi_tags: Vec<AbiTagRequirement>,
    pub verdefs: Vec<VersionDefinition>,
    pub exported_symbols: Vec<ExportedSymbol>,
}

impl BinaryAnalysis {
    /// Returns true when at least one `_FORTIFY_SOURCE` checked dynamic symbol
    /// (`__*_chk`) is imported.
    pub fn has_fortify_symbols(&self) -> bool {
        !self.fortified_symbols.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
struct LoadSegment {
    p_vaddr: u64,
    p_offset: u64,
    p_filesz: u64,
}

#[derive(Debug, Clone, Copy)]
struct DynamicSegment {
    p_offset: u64,
    p_filesz: u64,
}

#[derive(Debug, Clone, Copy)]
struct PropertySegment {
    p_offset: u64,
    p_filesz: u64,
    p_align: u64,
}

#[derive(Debug, Default)]
struct ProgramHeaderInfo {
    interpreter: Option<String>,
    has_gnu_relro: bool,
    gnu_stack_flags: Option<u32>,
    loads: Vec<LoadSegment>,
    dynamic_segment: Option<DynamicSegment>,
    property_segments: Vec<PropertySegment>,
}

#[derive(Debug, Default)]
struct DynamicTablePointers {
    strtab: Option<u64>,
    strsz: Option<u64>,
    symtab: Option<u64>,
    syment: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
    versym: Option<u64>,
    verdef: Option<u64>,
    verdefnum: Option<u64>,
    verneed: Option<u64>,
    verneednum: Option<u64>,
}

#[derive(Debug, Default)]
struct DynamicInfo {
    soname: Option<String>,
    needed: Vec<String>,
    rpath: Option<String>,
    runpath: Option<String>,
    dt_flags: u64,
    dt_flags_1: u64,
    has_dt_bind_now: bool,
    has_dt_relr: bool,
    has_textrel: bool,
}

#[derive(Debug, Clone, Copy)]
struct SectionHeader {
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

trait ElfSource {
    fn len(&self) -> u64;
    fn read_range(&self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>>;
}

struct SliceSource<'a>(&'a [u8]);

impl<'a> ElfSource for SliceSource<'a> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>> {
        let start = usize::try_from(offset)
            .map_err(|_| BincompatError::InvalidElf("offset overflows usize".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| BincompatError::InvalidElf("range overflows usize".to_string()))?;
        self.0.get(start..end).map(Cow::Borrowed).ok_or_else(|| {
            BincompatError::InvalidElf(format!(
                "range {start}..{end} exceeds buffer size {}",
                self.0.len()
            ))
        })
    }
}

struct FileSource<'a> {
    #[cfg(unix)]
    file: fs::File,
    #[cfg(not(unix))]
    file: RefCell<fs::File>,
    path: &'a Path,
    file_len: u64,
    head: &'a [u8],
}

#[cfg(unix)]
fn read_exact_at(file: &fs::File, mut offset: u64, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                offset = offset.checked_add(n as u64).ok_or_else(|| {
                    std::io::Error::new(ErrorKind::InvalidInput, "file offset overflow")
                })?;
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

impl<'a> ElfSource for FileSource<'a> {
    fn len(&self) -> u64 {
        self.file_len
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>> {
        if len == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        if let Ok(start) = usize::try_from(offset) {
            if let Some(end) = start.checked_add(len) {
                if end <= self.head.len() {
                    return Ok(Cow::Borrowed(&self.head[start..end]));
                }
            }
        }
        let mut buf = vec![0u8; len];
        #[cfg(unix)]
        {
            read_exact_at(&self.file, offset, &mut buf).map_err(|source| BincompatError::Io {
                path: self.path.to_path_buf(),
                source,
            })?;
        }
        #[cfg(not(unix))]
        {
            let mut file = self.file.borrow_mut();
            file.seek(SeekFrom::Start(offset))
                .map_err(|source| BincompatError::Io {
                    path: self.path.to_path_buf(),
                    source,
                })?;
            file.read_exact(&mut buf)
                .map_err(|source| BincompatError::Io {
                    path: self.path.to_path_buf(),
                    source,
                })?;
        }
        Ok(Cow::Owned(buf))
    }
}

/// Compact direct-indexed version index map with sparse `BTreeMap` overflow.
#[derive(Default)]
struct VerIndexMap {
    dense: Vec<Option<usize>>,
    sparse: BTreeMap<u16, usize>,
}

impl VerIndexMap {
    fn insert(&mut self, ver_index: u16, pos: usize) -> Option<usize> {
        let idx = usize::from(ver_index);
        if idx < VERINDEX_DENSE_LIMIT {
            if idx >= self.dense.len() {
                self.dense.resize(idx + 1, None);
            }
            self.dense[idx].replace(pos)
        } else {
            self.sparse.insert(ver_index, pos)
        }
    }

    #[inline]
    fn get(&self, ver_index: u16) -> Option<usize> {
        let idx = usize::from(ver_index);
        if idx < VERINDEX_DENSE_LIMIT {
            self.dense.get(idx).copied().flatten()
        } else {
            self.sparse.get(&ver_index).copied()
        }
    }
}

/// Inline cycle-detection set for small chains that promotes to `BTreeSet`
/// above `SMALL_VISITED_INLINE` entries to keep worst-case complexity O(N log N).
struct SmallVisited {
    inline: [u64; SMALL_VISITED_INLINE],
    len: usize,
    overflow: Option<BTreeSet<u64>>,
}

impl SmallVisited {
    fn new() -> Self {
        Self {
            inline: [0; SMALL_VISITED_INLINE],
            len: 0,
            overflow: None,
        }
    }

    fn insert(&mut self, val: u64) -> bool {
        if let Some(set) = self.overflow.as_mut() {
            return set.insert(val);
        }
        if self.inline[..self.len].contains(&val) {
            return false;
        }
        if self.len < SMALL_VISITED_INLINE {
            self.inline[self.len] = val;
            self.len += 1;
            true
        } else {
            let mut set: BTreeSet<u64> = self.inline.iter().copied().collect();
            let inserted = set.insert(val);
            self.overflow = Some(set);
            inserted
        }
    }
}

/// Internal options controlling optional work during ELF64 analysis.
#[derive(Debug, Clone, Copy)]
pub struct AnalyzeOptions {
    /// When false, skips allocating per-symbol `AttributedSymbol` strings while
    /// still performing full ELF validation, hardening checks, version floors,
    /// and ABI tag detection.
    pub include_attributed_symbols: bool,
    /// When false, skips `SHT_GNU_VERDEF`/`DT_VERDEF` and exported dynamic symbol
    /// extraction to keep batch import scans fast and low-memory.
    pub include_exports: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            include_attributed_symbols: true,
            include_exports: true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct InternalAnalyzeConfig {
    include_attributed_symbols: bool,
    include_exports: bool,
    include_imports_and_props: bool,
    include_hardening: bool,
}

impl InternalAnalyzeConfig {
    fn from_options(options: AnalyzeOptions) -> Self {
        Self {
            include_attributed_symbols: options.include_attributed_symbols,
            include_exports: options.include_exports,
            include_imports_and_props: true,
            include_hardening: true,
        }
    }

    fn for_exports(include_hardening: bool) -> Self {
        Self {
            include_attributed_symbols: false,
            include_exports: true,
            include_imports_and_props: false,
            include_hardening,
        }
    }
}

/// Reads and analyzes an ELF64 binary from disk using targeted header/section I/O.
pub fn analyze_file(path: &Path) -> Result<BinaryAnalysis> {
    analyze_file_with_options(path, AnalyzeOptions::default())
}

/// Reads and analyzes an ELF64 binary from disk with caller-selected analysis options.
pub fn analyze_file_with_options(path: &Path, options: AnalyzeOptions) -> Result<BinaryAnalysis> {
    analyze_file_with_config(path, InternalAnalyzeConfig::from_options(options))
}

/// Reads and analyzes only the ELF64 metadata needed by `bincompat exports`
/// (`DT_VERDEF`, `.dynsym` exports, `DT_SONAME`, and optionally hardening fields
/// for JSON output), skipping `DT_VERNEED`, `DT_NEEDED`/`RPATH`/`RUNPATH`,
/// `.note.gnu.property`, fortified-symbol collection, and (when `!include_hardening`)
/// `SHT_SYMTAB` and undefined `.dynsym` scanning.
pub fn analyze_file_for_exports(path: &Path, include_hardening: bool) -> Result<BinaryAnalysis> {
    analyze_file_with_config(path, InternalAnalyzeConfig::for_exports(include_hardening))
}

fn analyze_file_with_config(path: &Path, config: InternalAnalyzeConfig) -> Result<BinaryAnalysis> {
    let mut file = fs::File::open(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| BincompatError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    let mut head_buf = [0u8; FILE_HEAD_CACHE_SIZE];
    let head_len = if file_len >= ELF64_EHDR_SIZE as u64 {
        let n = file_len.min(FILE_HEAD_CACHE_SIZE as u64) as usize;
        file.read_exact(&mut head_buf[..n])
            .map_err(|source| BincompatError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        n
    } else {
        0
    };
    let source = FileSource {
        #[cfg(unix)]
        file,
        #[cfg(not(unix))]
        file: RefCell::new(file),
        path,
        file_len,
        head: &head_buf[..head_len],
    };
    analyze_source_with_config(&source, config)
}

/// Opens `path` once, checks the 5-byte ELF64 magic/class header, and immediately
/// analyzes the already-open file if it is an ELF64 binary. Returns `Ok(None)` for
/// non-ELF or ELF32 regular files without opening the file a second time.
pub fn try_analyze_elf64_file(
    path: &Path,
    options: AnalyzeOptions,
) -> Result<Option<BinaryAnalysis>> {
    try_analyze_elf64_file_with_config(path, InternalAnalyzeConfig::from_options(options))
}

/// Opens `path` once, checks the 5-byte ELF64 magic/class header, and runs the
/// lean export-only analysis path used by batch `bincompat exports`.
pub fn try_analyze_elf64_file_for_exports(
    path: &Path,
    include_hardening: bool,
) -> Result<Option<BinaryAnalysis>> {
    try_analyze_elf64_file_with_config(path, InternalAnalyzeConfig::for_exports(include_hardening))
}

fn try_analyze_elf64_file_with_config(
    path: &Path,
    config: InternalAnalyzeConfig,
) -> Result<Option<BinaryAnalysis>> {
    let mut file = fs::File::open(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| BincompatError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if file_len < ELF64_SNIFF_MAGIC.len() as u64 {
        return Ok(None);
    }
    let mut head_buf = [0u8; FILE_HEAD_CACHE_SIZE];
    let head_len = file_len.min(FILE_HEAD_CACHE_SIZE as u64) as usize;
    file.read_exact(&mut head_buf[..head_len])
        .map_err(|source| BincompatError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if head_buf[..ELF64_SNIFF_MAGIC.len()] != ELF64_SNIFF_MAGIC {
        return Ok(None);
    }
    let source = FileSource {
        #[cfg(unix)]
        file,
        #[cfg(not(unix))]
        file: RefCell::new(file),
        path,
        file_len,
        head: &head_buf[..head_len],
    };
    analyze_source_with_config(&source, config).map(Some)
}

/// Analyzes an ELF64 binary from an in-memory byte slice.
pub fn analyze_bytes(bytes: &[u8]) -> Result<BinaryAnalysis> {
    let source = SliceSource(bytes);
    analyze_source_with_config(
        &source,
        InternalAnalyzeConfig::from_options(AnalyzeOptions::default()),
    )
}

fn analyze_source_with_config<S: ElfSource>(
    source: &S,
    config: InternalAnalyzeConfig,
) -> Result<BinaryAnalysis> {
    let file_len = source.len();
    if file_len < ELF64_EHDR_SIZE as u64 {
        return Err(BincompatError::InvalidElf(format!(
            "file is {file_len} bytes, smaller than 64-byte ELF64 header"
        )));
    }
    let ehdr = source.read_range(0, ELF64_EHDR_SIZE)?;
    if ehdr[0..4] != ELF_MAGIC {
        return Err(BincompatError::InvalidElf(
            "missing 0x7F 'E' 'L' 'F' magic header".to_string(),
        ));
    }

    let ei_class = ehdr[4];
    if ei_class != ELFCLASS64 {
        return Err(BincompatError::UnsupportedClass(ei_class));
    }
    let endian = match ehdr[5] {
        ELFDATA2LSB => Endianness::Little,
        ELFDATA2MSB => Endianness::Big,
        other => return Err(BincompatError::UnsupportedEndianness(other)),
    };

    let e_type = read_u16_or(endian, &ehdr, 16, "e_type")?;
    let e_machine = read_u16_or(endian, &ehdr, 18, "e_machine")?;
    let e_entry = read_u64_or(endian, &ehdr, 24, "e_entry")?;
    let e_phoff = read_u64_or(endian, &ehdr, 32, "e_phoff")?;
    let e_shoff = read_u64_or(endian, &ehdr, 40, "e_shoff")?;
    let e_phentsize = read_u16_or(endian, &ehdr, 54, "e_phentsize")?;
    let e_phnum = read_u16_or(endian, &ehdr, 56, "e_phnum")?;
    let e_shentsize = read_u16_or(endian, &ehdr, 58, "e_shentsize")?;
    let e_shnum_raw = read_u16_or(endian, &ehdr, 60, "e_shnum")?;
    let e_shstrndx_raw = read_u16_or(endian, &ehdr, 62, "e_shstrndx")?;

    let (sections, sh0_info) =
        parse_section_headers(source, endian, e_shoff, e_shentsize, e_shnum_raw)?;
    let shstrndx = if e_shstrndx_raw == SHN_XINDEX {
        sections.first().map(|s| s.sh_link as usize)
    } else if e_shstrndx_raw == SHN_UNDEF {
        None
    } else {
        Some(usize::from(e_shstrndx_raw))
    };
    let phdrs = parse_program_headers(
        source,
        endian,
        e_phoff,
        e_phentsize,
        e_phnum,
        sh0_info,
        config.include_hardening,
    )?;

    let mut strtab_cache: Vec<(u32, Cow<'_, [u8]>)> = Vec::with_capacity(2);
    let mut is_dynamic = false;
    let mut dynamic_info = DynamicInfo::default();
    let mut requirements = Vec::new();
    let mut idx_to_req = VerIndexMap::default();
    let mut verdefs = Vec::new();
    let mut idx_to_verdef = VerIndexMap::default();
    let mut exported_symbols = Vec::new();
    let mut dynsym_count = 0usize;
    let mut stack_canary = false;
    let mut fortified_symbols = Vec::new();

    if let Some(dyn_shdr) = sections.iter().find(|s| s.sh_type == SHT_DYNAMIC) {
        is_dynamic = true;
        let dyn_bytes = read_section(source, dyn_shdr, "SHT_DYNAMIC")?;
        let strtab = read_linked_strtab(
            source,
            &sections,
            dyn_shdr.sh_link,
            "SHT_DYNAMIC",
            &mut strtab_cache,
        )?;
        dynamic_info = parse_dynamic_section(
            &dyn_bytes,
            dyn_shdr.sh_entsize,
            strtab,
            endian,
            config.include_imports_and_props,
        )?;

        if config.include_imports_and_props {
            if let Some(verneed_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERNEED) {
                let verneed_bytes = read_section(source, verneed_shdr, "SHT_GNU_VERNEED")?;
                let strtab = read_linked_strtab(
                    source,
                    &sections,
                    verneed_shdr.sh_link,
                    "SHT_GNU_VERNEED",
                    &mut strtab_cache,
                )?;
                parse_verneed_section(
                    &verneed_bytes,
                    strtab,
                    endian,
                    &mut requirements,
                    &mut idx_to_req,
                )?;
            }
        }

        if config.include_exports {
            if let Some(verdef_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERDEF) {
                let verdef_bytes = read_section(source, verdef_shdr, "SHT_GNU_VERDEF")?;
                let strtab = read_linked_strtab(
                    source,
                    &sections,
                    verdef_shdr.sh_link,
                    "SHT_GNU_VERDEF",
                    &mut strtab_cache,
                )?;
                parse_verdef_section(
                    &verdef_bytes,
                    strtab,
                    endian,
                    &mut verdefs,
                    &mut idx_to_verdef,
                )?;
            }
        }

        if let Some(dynsym_shdr) = sections.iter().find(|s| s.sh_type == SHT_DYNSYM) {
            let dynsym_bytes = read_section(source, dynsym_shdr, "SHT_DYNSYM")?;
            let stride = checked_sym_stride(dynsym_shdr.sh_entsize, "SHT_DYNSYM")?;
            if dynsym_bytes.len() % stride != 0 {
                return Err(BincompatError::CorruptSection(format!(
                    "SHT_DYNSYM size {} is not a multiple of entry size {}",
                    dynsym_bytes.len(),
                    stride
                )));
            }
            dynsym_count = dynsym_bytes.len() / stride;
            let strtab = read_linked_strtab(
                source,
                &sections,
                dynsym_shdr.sh_link,
                "SHT_DYNSYM",
                &mut strtab_cache,
            )?;
            let versym_bytes =
                if let Some(versym_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERSYM) {
                    Some(read_validated_versym_section(
                        source,
                        versym_shdr,
                        &sections,
                        dynsym_count,
                    )?)
                } else {
                    None
                };

            let (found_canary, found_fortified) = scan_and_attribute_dynsym(
                &dynsym_bytes,
                stride,
                dynsym_count,
                strtab,
                versym_bytes.as_deref(),
                endian,
                &idx_to_req,
                &mut requirements,
                &idx_to_verdef,
                &verdefs,
                &mut exported_symbols,
                config,
            )?;
            stack_canary = found_canary;
            fortified_symbols = found_fortified;
        }
    } else if let Some(dyn_seg) = phdrs.dynamic_segment {
        is_dynamic = true;
        let fallback = parse_pt_dynamic_fallback(source, &phdrs.loads, dyn_seg, endian, config)?;
        dynamic_info = fallback.dynamic_info;
        requirements = fallback.requirements;
        verdefs = fallback.verdefs;
        exported_symbols = fallback.exported_symbols;
        dynsym_count = fallback.dynsym_count;
        stack_canary = fallback.stack_canary;
        fortified_symbols = fallback.fortified_symbols;
    } else {
        if config.include_imports_and_props {
            if let Some(verneed_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERNEED) {
                let verneed_bytes = read_section(source, verneed_shdr, "SHT_GNU_VERNEED")?;
                let strtab = read_linked_strtab(
                    source,
                    &sections,
                    verneed_shdr.sh_link,
                    "SHT_GNU_VERNEED",
                    &mut strtab_cache,
                )?;
                parse_verneed_section(
                    &verneed_bytes,
                    strtab,
                    endian,
                    &mut requirements,
                    &mut idx_to_req,
                )?;
            }
        }

        if config.include_exports {
            if let Some(verdef_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERDEF) {
                let verdef_bytes = read_section(source, verdef_shdr, "SHT_GNU_VERDEF")?;
                let strtab = read_linked_strtab(
                    source,
                    &sections,
                    verdef_shdr.sh_link,
                    "SHT_GNU_VERDEF",
                    &mut strtab_cache,
                )?;
                parse_verdef_section(
                    &verdef_bytes,
                    strtab,
                    endian,
                    &mut verdefs,
                    &mut idx_to_verdef,
                )?;
            }
        }

        if let Some(dynsym_shdr) = sections.iter().find(|s| s.sh_type == SHT_DYNSYM) {
            let dynsym_bytes = read_section(source, dynsym_shdr, "SHT_DYNSYM")?;
            let stride = checked_sym_stride(dynsym_shdr.sh_entsize, "SHT_DYNSYM")?;
            if dynsym_bytes.len() % stride != 0 {
                return Err(BincompatError::CorruptSection(format!(
                    "SHT_DYNSYM size {} is not a multiple of entry size {}",
                    dynsym_bytes.len(),
                    stride
                )));
            }
            dynsym_count = dynsym_bytes.len() / stride;
            let strtab = read_linked_strtab(
                source,
                &sections,
                dynsym_shdr.sh_link,
                "SHT_DYNSYM",
                &mut strtab_cache,
            )?;
            let versym_bytes =
                if let Some(versym_shdr) = sections.iter().find(|s| s.sh_type == SHT_GNU_VERSYM) {
                    Some(read_validated_versym_section(
                        source,
                        versym_shdr,
                        &sections,
                        dynsym_count,
                    )?)
                } else {
                    None
                };

            let (found_canary, found_fortified) = scan_and_attribute_dynsym(
                &dynsym_bytes,
                stride,
                dynsym_count,
                strtab,
                versym_bytes.as_deref(),
                endian,
                &idx_to_req,
                &mut requirements,
                &idx_to_verdef,
                &verdefs,
                &mut exported_symbols,
                config,
            )?;
            stack_canary = found_canary;
            fortified_symbols = found_fortified;
        }
    }

    if config.include_hardening && !stack_canary {
        if let Some(symtab_shdr) = sections.iter().find(|s| s.sh_type == SHT_SYMTAB) {
            let symtab_bytes = read_section(source, symtab_shdr, "SHT_SYMTAB")?;
            let stride = checked_sym_stride(symtab_shdr.sh_entsize, "SHT_SYMTAB")?;
            if symtab_bytes.len() % stride != 0 {
                return Err(BincompatError::CorruptSection(format!(
                    "SHT_SYMTAB size {} is not a multiple of entry size {}",
                    symtab_bytes.len(),
                    stride
                )));
            }
            let sym_count = symtab_bytes.len() / stride;
            let strtab = read_linked_strtab(
                source,
                &sections,
                symtab_shdr.sh_link,
                "SHT_SYMTAB",
                &mut strtab_cache,
            )?;
            if has_canary_symbol(&symtab_bytes, stride, sym_count, strtab, endian, false)? {
                stack_canary = true;
            }
        }
    }
    drop(strtab_cache);

    let gnu_properties = if config.include_imports_and_props {
        parse_gnu_properties(
            source,
            &phdrs.property_segments,
            &sections,
            shstrndx,
            endian,
        )?
    } else {
        GnuProperties::default()
    };

    let hardening = HardeningReport {
        pie: compute_pie_status(
            e_type,
            is_dynamic,
            e_entry,
            phdrs.interpreter.as_deref(),
            dynamic_info.soname.as_deref(),
            dynamic_info.dt_flags_1,
        ),
        relro: compute_relro_status(
            phdrs.has_gnu_relro,
            dynamic_info.has_dt_bind_now,
            dynamic_info.dt_flags,
            dynamic_info.dt_flags_1,
        ),
        nx: compute_nx_status(phdrs.gnu_stack_flags),
        stack_canary,
    };

    for req in &mut requirements {
        req.symbols.sort_unstable();
        req.symbols.dedup();
    }

    requirements.sort_by(|a, b| {
        a.library
            .cmp(&b.library)
            .then_with(|| match (&a.parsed, &b.parsed) {
                (
                    VersionTag::Versioned {
                        family: fa,
                        version: va,
                    },
                    VersionTag::Versioned {
                        family: fb,
                        version: vb,
                    },
                ) => fa.cmp(fb).then_with(|| vb.cmp(va)),
                (VersionTag::Versioned { .. }, VersionTag::AbiTag { .. }) => {
                    std::cmp::Ordering::Less
                }
                (VersionTag::AbiTag { .. }, VersionTag::Versioned { .. }) => {
                    std::cmp::Ordering::Greater
                }
                (VersionTag::AbiTag { raw: ra }, VersionTag::AbiTag { raw: rb }) => ra.cmp(rb),
            })
            .then_with(|| a.raw_tag.cmp(&b.raw_tag))
    });

    let mut max_versions: BTreeMap<String, Version> = BTreeMap::new();
    let mut abi_tags: Vec<AbiTagRequirement> = Vec::new();
    for req in &requirements {
        match &req.parsed {
            VersionTag::Versioned { family, version } => {
                if let Some(cur) = max_versions.get_mut(family.as_str()) {
                    if version > cur {
                        *cur = version.clone();
                    }
                } else {
                    max_versions.insert(family.clone(), version.clone());
                }
            }
            VersionTag::AbiTag { raw } => {
                abi_tags.push(AbiTagRequirement {
                    library: req.library.clone(),
                    tag: raw.clone(),
                    symbol_count: req.symbols.len(),
                });
            }
        }
    }
    abi_tags.sort_unstable();
    abi_tags.dedup();
    verdefs.sort_unstable();
    exported_symbols.sort_unstable();
    exported_symbols.dedup();

    Ok(BinaryAnalysis {
        elf_type: format_elf_type(e_type),
        machine: format_machine(e_machine),
        endianness: endian,
        is_dynamic,
        interpreter: phdrs.interpreter,
        soname: dynamic_info.soname,
        needed: dynamic_info.needed,
        rpath: dynamic_info.rpath,
        runpath: dynamic_info.runpath,
        dt_flags: dynamic_info.dt_flags,
        dt_flags_1: dynamic_info.dt_flags_1,
        has_dt_relr: dynamic_info.has_dt_relr,
        has_textrel: dynamic_info.has_textrel,
        hardening,
        gnu_properties,
        fortified_symbols,
        dynsym_count,
        requirements,
        max_versions,
        abi_tags,
        verdefs,
        exported_symbols,
    })
}

fn checked_sym_stride(sh_entsize: u64, label: &str) -> Result<usize> {
    let entsize = usize::try_from(sh_entsize).map_err(|_| {
        BincompatError::CorruptSection(format!("{label} sh_entsize overflows usize"))
    })?;
    if entsize == 0 {
        Ok(ELF64_SYM_SIZE)
    } else if entsize < ELF64_SYM_SIZE {
        Err(BincompatError::CorruptSection(format!(
            "{label} sh_entsize {entsize} is smaller than {ELF64_SYM_SIZE}"
        )))
    } else {
        Ok(entsize)
    }
}

#[inline]
fn is_stack_canary_bytes(name: &[u8]) -> bool {
    name.starts_with(b"__")
        && matches!(
            name,
            b"__stack_chk_fail"
                | b"__stack_chk_fail_local"
                | b"__stack_chk_guard"
                | b"__intel_security_cookie"
        )
}

#[inline]
fn is_fortified_bytes(name: &[u8]) -> bool {
    if name.len() <= 6 || !name.starts_with(b"__") || !name.ends_with(b"_chk") {
        return false;
    }
    let inner = &name[2..name.len() - 4];
    inner != b"stack" && !inner.starts_with(b"stack_")
}

#[allow(clippy::too_many_arguments)]
fn scan_and_attribute_dynsym(
    dynsym_bytes: &[u8],
    stride: usize,
    sym_count: usize,
    strtab: &[u8],
    versym_bytes: Option<&[u8]>,
    endian: Endianness,
    idx_to_req: &VerIndexMap,
    requirements: &mut [VersionRequirement],
    idx_to_verdef: &VerIndexMap,
    verdefs: &[VersionDefinition],
    exported_symbols: &mut Vec<ExportedSymbol>,
    config: InternalAnalyzeConfig,
) -> Result<(bool, Vec<String>)> {
    let mut has_canary = false;
    let mut fortified = Vec::new();
    let include_attributed_symbols = config.include_attributed_symbols;
    let include_exports = config.include_exports;
    let include_imports_and_props = config.include_imports_and_props;
    let include_hardening = config.include_hardening;

    if include_exports && sym_count > 1 {
        exported_symbols.reserve((sym_count / 2).min(65536));
    }

    for i in 1..sym_count {
        let sym_off = i * stride;
        let st_shndx = endian.read_u16(dynsym_bytes, sym_off + 6).ok_or_else(|| {
            BincompatError::CorruptSection("truncated Elf64_Sym.st_shndx".to_string())
        })?;
        if st_shndx != SHN_UNDEF {
            if !include_exports {
                continue;
            }
            let st_info = dynsym_bytes[sym_off + 4];
            let bind_raw = st_info >> 4;
            let binding = match bind_raw {
                STB_GLOBAL => SymbolBinding::Global,
                STB_WEAK => SymbolBinding::Weak,
                STB_GNU_UNIQUE => SymbolBinding::Unique,
                _ => continue,
            };
            let vis_raw = dynsym_bytes[sym_off + 5] & 0x03;
            let visibility = match vis_raw {
                STV_DEFAULT => SymbolVisibility::Default,
                STV_PROTECTED => SymbolVisibility::Protected,
                _ => continue,
            };
            let st_name = endian.read_u32(dynsym_bytes, sym_off).ok_or_else(|| {
                BincompatError::CorruptSection("truncated Elf64_Sym.st_name".to_string())
            })?;
            if st_name == 0 {
                continue;
            }

            let (version, is_default_version) = if let Some(vs) = versym_bytes {
                let raw_vs = endian.read_u16(vs, i * 2).ok_or_else(|| {
                    BincompatError::CorruptSection("truncated SHT_GNU_VERSYM entry".to_string())
                })?;
                let ver_index = raw_vs & VERSYM_VERSION_MASK;
                if ver_index == 0 {
                    // VER_NDX_LOCAL: symbol is hidden by version script (not exported).
                    continue;
                }
                if ver_index == 1 {
                    (None, true)
                } else if let Some(def_pos) = idx_to_verdef.get(ver_index) {
                    let def = &verdefs[def_pos];
                    if def.is_base {
                        (None, true)
                    } else {
                        let is_default = (raw_vs & VERSYM_HIDDEN_MASK) == 0;
                        (Some(def.name.clone()), is_default)
                    }
                } else {
                    (None, true)
                }
            } else {
                (None, true)
            };

            let name_bytes = read_cstr_bytes(strtab, u64::from(st_name), "Elf64_Sym.st_name")?;
            if name_bytes.is_empty() {
                continue;
            }

            let st_value = endian.read_u64(dynsym_bytes, sym_off + 8).ok_or_else(|| {
                BincompatError::CorruptSection("truncated Elf64_Sym.st_value".to_string())
            })?;
            let st_size = endian.read_u64(dynsym_bytes, sym_off + 16).ok_or_else(|| {
                BincompatError::CorruptSection("truncated Elf64_Sym.st_size".to_string())
            })?;

            // Skip GNU linker-synthesized SHN_ABS version marker symbols (e.g. `ZLIB_1.2.0`).
            if st_shndx == SHN_ABS
                && st_value == 0
                && st_size == 0
                && version
                    .as_deref()
                    .map(|v| v.as_bytes() == name_bytes)
                    .unwrap_or(false)
            {
                continue;
            }

            let sym_type = SymbolType::from_raw(st_info & 0x0f);
            exported_symbols.push(ExportedSymbol {
                name: bytes_to_string(name_bytes),
                version,
                is_default_version,
                binding,
                sym_type,
                visibility,
                size: st_size,
            });
            continue;
        }
        if !include_imports_and_props && !include_attributed_symbols {
            if !include_hardening || has_canary {
                continue;
            }
            let st_name = endian.read_u32(dynsym_bytes, sym_off).ok_or_else(|| {
                BincompatError::CorruptSection("truncated Elf64_Sym.st_name".to_string())
            })?;
            if st_name != 0 {
                let name_bytes = read_cstr_bytes(strtab, u64::from(st_name), "Elf64_Sym.st_name")?;
                if is_stack_canary_bytes(name_bytes) {
                    has_canary = true;
                }
            }
            continue;
        }
        let st_name = endian.read_u32(dynsym_bytes, sym_off).ok_or_else(|| {
            BincompatError::CorruptSection("truncated Elf64_Sym.st_name".to_string())
        })?;

        if st_name != 0 {
            let name_bytes = read_cstr_bytes(strtab, u64::from(st_name), "Elf64_Sym.st_name")?;
            if !has_canary && is_stack_canary_bytes(name_bytes) {
                has_canary = true;
            }
            if is_fortified_bytes(name_bytes) {
                fortified.push(bytes_to_string(name_bytes));
            }
            if include_attributed_symbols {
                if let Some(vs) = versym_bytes {
                    let raw_vs = endian.read_u16(vs, i * 2).ok_or_else(|| {
                        BincompatError::CorruptSection("truncated SHT_GNU_VERSYM entry".to_string())
                    })?;
                    let ver_index = raw_vs & VERSYM_VERSION_MASK;
                    if ver_index >= 2 {
                        if let Some(req_pos) = idx_to_req.get(ver_index) {
                            if !name_bytes.is_empty() {
                                let is_hidden = (raw_vs & VERSYM_HIDDEN_MASK) != 0;
                                let bind = dynsym_bytes[sym_off + 4] >> 4;
                                requirements[req_pos].symbols.push(AttributedSymbol {
                                    name: bytes_to_string(name_bytes),
                                    is_weak: bind == STB_WEAK,
                                    is_hidden,
                                });
                            }
                        }
                    }
                }
            }
        } else if let Some(vs) = versym_bytes {
            let raw_vs = endian.read_u16(vs, i * 2).ok_or_else(|| {
                BincompatError::CorruptSection("truncated SHT_GNU_VERSYM entry".to_string())
            })?;
            let ver_index = raw_vs & VERSYM_VERSION_MASK;
            if ver_index >= 2 {
                if let Some(req_pos) = idx_to_req.get(ver_index) {
                    let name_bytes = read_cstr_bytes(strtab, 0, "Elf64_Sym.st_name")?;
                    if include_attributed_symbols && !name_bytes.is_empty() {
                        let is_hidden = (raw_vs & VERSYM_HIDDEN_MASK) != 0;
                        let bind = dynsym_bytes[sym_off + 4] >> 4;
                        requirements[req_pos].symbols.push(AttributedSymbol {
                            name: bytes_to_string(name_bytes),
                            is_weak: bind == STB_WEAK,
                            is_hidden,
                        });
                    }
                }
            }
        }
    }
    fortified.sort_unstable();
    fortified.dedup();
    Ok((has_canary, fortified))
}

fn has_canary_symbol(
    sym_bytes: &[u8],
    stride: usize,
    sym_count: usize,
    strtab: &[u8],
    endian: Endianness,
    undef_only: bool,
) -> Result<bool> {
    for i in 1..sym_count {
        let sym_off = i * stride;
        if undef_only {
            let st_shndx = endian.read_u16(sym_bytes, sym_off + 6).ok_or_else(|| {
                BincompatError::CorruptSection("truncated Elf64_Sym.st_shndx".to_string())
            })?;
            if st_shndx != SHN_UNDEF {
                continue;
            }
        }
        let st_name = endian.read_u32(sym_bytes, sym_off).ok_or_else(|| {
            BincompatError::CorruptSection("truncated Elf64_Sym.st_name".to_string())
        })?;
        if st_name == 0 {
            continue;
        }
        let name_bytes = read_cstr_bytes(strtab, u64::from(st_name), "Elf64_Sym.st_name")?;
        if is_stack_canary_bytes(name_bytes) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn compute_pie_status(
    e_type: u16,
    is_dynamic: bool,
    e_entry: u64,
    interpreter: Option<&str>,
    soname: Option<&str>,
    dt_flags_1: u64,
) -> PieStatus {
    match e_type {
        ET_DYN => {
            let is_static_pie = !is_dynamic && e_entry != 0 && soname.is_none();
            if (dt_flags_1 & DF_1_PIE) != 0
                || (interpreter.is_some() && soname.is_none())
                || is_static_pie
            {
                PieStatus::Pie
            } else {
                PieStatus::Dso
            }
        }
        ET_EXEC => PieStatus::NoPie,
        _ => PieStatus::NotApplicable,
    }
}

fn compute_relro_status(
    has_gnu_relro: bool,
    has_dt_bind_now: bool,
    dt_flags: u64,
    dt_flags_1: u64,
) -> RelroStatus {
    if !has_gnu_relro {
        RelroStatus::None
    } else if has_dt_bind_now || (dt_flags & DF_BIND_NOW) != 0 || (dt_flags_1 & DF_1_NOW) != 0 {
        RelroStatus::Full
    } else {
        RelroStatus::Partial
    }
}

fn compute_nx_status(gnu_stack_flags: Option<u32>) -> NxStatus {
    match gnu_stack_flags {
        Some(flags) if (flags & PF_X) == 0 => NxStatus::Enabled,
        Some(_) => NxStatus::Disabled,
        None => NxStatus::Missing,
    }
}

fn read_u16_or(endian: Endianness, bytes: &[u8], off: usize, field: &str) -> Result<u16> {
    endian
        .read_u16(bytes, off)
        .ok_or_else(|| BincompatError::InvalidElf(format!("truncated header field {field}")))
}

fn read_u64_or(endian: Endianness, bytes: &[u8], off: usize, field: &str) -> Result<u64> {
    endian
        .read_u64(bytes, off)
        .ok_or_else(|| BincompatError::InvalidElf(format!("truncated header field {field}")))
}

fn parse_program_headers<S: ElfSource>(
    source: &S,
    endian: Endianness,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum_raw: u16,
    sh0_info: Option<u32>,
    read_interp: bool,
) -> Result<ProgramHeaderInfo> {
    let mut info = ProgramHeaderInfo::default();
    if e_phnum_raw == 0 || e_phoff == 0 {
        return Ok(info);
    }
    let phnum = if e_phnum_raw == PN_XNUM {
        let ext_phnum = sh0_info.ok_or_else(|| {
            BincompatError::InvalidElf(
                "e_phnum is PN_XNUM (0xffff) but section header 0 is missing".to_string(),
            )
        })?;
        usize::try_from(ext_phnum).map_err(|_| {
            BincompatError::InvalidElf("extended phnum (sh_info) overflows usize".to_string())
        })?
    } else {
        usize::from(e_phnum_raw)
    };
    if phnum == 0 {
        return Ok(info);
    }
    let entsize = usize::from(e_phentsize);
    if entsize < ELF64_PHDR_MIN_SIZE {
        return Err(BincompatError::InvalidElf(format!(
            "program header entry size {entsize} is smaller than {ELF64_PHDR_MIN_SIZE}"
        )));
    }
    let table_len = phnum
        .checked_mul(entsize)
        .ok_or_else(|| BincompatError::InvalidElf("program header table overflows".to_string()))?;
    let total_end = e_phoff
        .checked_add(table_len as u64)
        .ok_or_else(|| BincompatError::InvalidElf("program header table overflows".to_string()))?;
    if total_end > source.len() {
        return Err(BincompatError::InvalidElf(format!(
            "program header table end {total_end} exceeds file size {}",
            source.len()
        )));
    }

    let phdr_bytes = source.read_range(e_phoff, table_len)?;
    for i in 0..phnum {
        let base = i * entsize;
        let p_type = endian
            .read_u32(&phdr_bytes, base)
            .ok_or_else(|| BincompatError::InvalidElf("truncated program header".to_string()))?;
        let p_flags = endian.read_u32(&phdr_bytes, base + 4).ok_or_else(|| {
            BincompatError::InvalidElf("truncated program header p_flags".to_string())
        })?;

        match p_type {
            PT_LOAD => {
                let p_offset = endian.read_u64(&phdr_bytes, base + 8).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_LOAD p_offset".to_string())
                })?;
                let p_vaddr = endian.read_u64(&phdr_bytes, base + 16).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_LOAD p_vaddr".to_string())
                })?;
                let p_filesz = endian.read_u64(&phdr_bytes, base + 32).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_LOAD p_filesz".to_string())
                })?;
                info.loads.push(LoadSegment {
                    p_vaddr,
                    p_offset,
                    p_filesz,
                });
            }
            PT_DYNAMIC => {
                let p_offset = endian.read_u64(&phdr_bytes, base + 8).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_DYNAMIC p_offset".to_string())
                })?;
                let p_filesz = endian.read_u64(&phdr_bytes, base + 32).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_DYNAMIC p_filesz".to_string())
                })?;
                if info.dynamic_segment.is_none() {
                    info.dynamic_segment = Some(DynamicSegment { p_offset, p_filesz });
                }
            }
            PT_INTERP => {
                if !read_interp {
                    continue;
                }
                let p_offset = endian.read_u64(&phdr_bytes, base + 8).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_INTERP p_offset".to_string())
                })?;
                let p_filesz = endian.read_u64(&phdr_bytes, base + 32).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_INTERP p_filesz".to_string())
                })?;
                let end = p_offset.checked_add(p_filesz).ok_or_else(|| {
                    BincompatError::InvalidElf("PT_INTERP range overflows".to_string())
                })?;
                if end > source.len() {
                    return Err(BincompatError::InvalidElf(
                        "PT_INTERP exceeds file bounds".to_string(),
                    ));
                }
                let len = usize::try_from(p_filesz).map_err(|_| {
                    BincompatError::InvalidElf("PT_INTERP size overflows usize".to_string())
                })?;
                let slice = source.read_range(p_offset, len)?;
                let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                if info.interpreter.is_none() {
                    info.interpreter = Some(bytes_to_string(&slice[..nul_pos]));
                }
            }
            PT_GNU_RELRO => {
                info.has_gnu_relro = true;
            }
            PT_GNU_STACK => {
                info.gnu_stack_flags = Some(p_flags);
            }
            PT_GNU_PROPERTY => {
                let p_offset = endian.read_u64(&phdr_bytes, base + 8).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_GNU_PROPERTY p_offset".to_string())
                })?;
                let p_filesz = endian.read_u64(&phdr_bytes, base + 32).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_GNU_PROPERTY p_filesz".to_string())
                })?;
                let p_align = endian.read_u64(&phdr_bytes, base + 48).ok_or_else(|| {
                    BincompatError::InvalidElf("truncated PT_GNU_PROPERTY p_align".to_string())
                })?;
                info.property_segments.push(PropertySegment {
                    p_offset,
                    p_filesz,
                    p_align,
                });
            }
            _ => {}
        }
    }
    Ok(info)
}

fn parse_section_headers<S: ElfSource>(
    source: &S,
    endian: Endianness,
    e_shoff: u64,
    e_shentsize: u16,
    e_shnum_raw: u16,
) -> Result<(Vec<SectionHeader>, Option<u32>)> {
    if e_shoff == 0 {
        return Ok((Vec::new(), None));
    }
    let entsize = usize::from(e_shentsize);
    if entsize < ELF64_SHDR_MIN_SIZE {
        return Err(BincompatError::CorruptSection(format!(
            "section header entry size {entsize} is smaller than {ELF64_SHDR_MIN_SIZE}"
        )));
    }

    let mut sh0_info = None;
    let shnum = if e_shnum_raw == 0 {
        let first_end = e_shoff.checked_add(entsize as u64).ok_or_else(|| {
            BincompatError::CorruptSection("section 0 header overflows".to_string())
        })?;
        if first_end > source.len() {
            return Err(BincompatError::CorruptSection(
                "truncated section 0 header for extended section count".to_string(),
            ));
        }
        let sh0 = source.read_range(e_shoff, entsize)?;
        let ext_shnum = endian.read_u64(&sh0, 32).ok_or_else(|| {
            BincompatError::CorruptSection("truncated section 0 sh_size".to_string())
        })?;
        sh0_info = Some(endian.read_u32(&sh0, 44).ok_or_else(|| {
            BincompatError::CorruptSection("truncated section 0 sh_info".to_string())
        })?);
        usize::try_from(ext_shnum).map_err(|_| {
            BincompatError::CorruptSection("extended shnum overflows usize".to_string())
        })?
    } else if e_shnum_raw == SHN_XINDEX {
        return Err(BincompatError::CorruptSection(
            "unexpected SHN_XINDEX in e_shnum".to_string(),
        ));
    } else {
        usize::from(e_shnum_raw)
    };

    let table_len = shnum
        .checked_mul(entsize)
        .ok_or_else(|| BincompatError::CorruptSection("section table overflows".to_string()))?;
    let total_end = e_shoff
        .checked_add(table_len as u64)
        .ok_or_else(|| BincompatError::CorruptSection("section table overflows".to_string()))?;
    if total_end > source.len() {
        return Err(BincompatError::CorruptSection(format!(
            "section header table end {total_end} exceeds file size {}",
            source.len()
        )));
    }

    let shdr_bytes = source.read_range(e_shoff, table_len)?;
    let mut sections = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let base = i * entsize;
        let sh_name = endian
            .read_u32(&shdr_bytes, base)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_name".to_string()))?;
        let sh_type = endian
            .read_u32(&shdr_bytes, base + 4)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_type".to_string()))?;
        let sh_offset = endian
            .read_u64(&shdr_bytes, base + 24)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_offset".to_string()))?;
        let sh_size = endian
            .read_u64(&shdr_bytes, base + 32)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_size".to_string()))?;
        let sh_link = endian
            .read_u32(&shdr_bytes, base + 40)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_link".to_string()))?;
        let sh_info = endian
            .read_u32(&shdr_bytes, base + 44)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_info".to_string()))?;
        let sh_addralign = endian
            .read_u64(&shdr_bytes, base + 48)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_addralign".to_string()))?;
        let sh_entsize = endian
            .read_u64(&shdr_bytes, base + 56)
            .ok_or_else(|| BincompatError::CorruptSection("truncated sh_entsize".to_string()))?;
        sections.push(SectionHeader {
            sh_name,
            sh_type,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        });
    }
    if let Some(first) = sections.first() {
        sh0_info = Some(first.sh_info);
    }
    Ok((sections, sh0_info))
}

fn read_section<'a, S: ElfSource>(
    source: &'a S,
    shdr: &SectionHeader,
    label: &str,
) -> Result<Cow<'a, [u8]>> {
    if shdr.sh_type == SHT_NOBITS {
        return Err(BincompatError::CorruptSection(format!(
            "{label} unexpectedly has type SHT_NOBITS"
        )));
    }
    let end = shdr
        .sh_offset
        .checked_add(shdr.sh_size)
        .ok_or_else(|| BincompatError::CorruptSection(format!("{label} range overflows")))?;
    if end > source.len() {
        return Err(BincompatError::CorruptSection(format!(
            "{label} range {}..{end} exceeds file size {}",
            shdr.sh_offset,
            source.len()
        )));
    }
    let len = usize::try_from(shdr.sh_size)
        .map_err(|_| BincompatError::CorruptSection(format!("{label} size overflows usize")))?;
    source.read_range(shdr.sh_offset, len)
}

fn read_linked_strtab<'c, 'a, S: ElfSource>(
    source: &'a S,
    sections: &[SectionHeader],
    sh_link: u32,
    owner: &str,
    cache: &'c mut Vec<(u32, Cow<'a, [u8]>)>,
) -> Result<&'c [u8]> {
    let link_idx = usize::try_from(sh_link)
        .map_err(|_| BincompatError::CorruptSection(format!("{owner} sh_link overflows usize")))?;
    let shdr = sections.get(link_idx).ok_or_else(|| {
        BincompatError::CorruptSection(format!(
            "{owner} sh_link {link_idx} out of range (sections: {})",
            sections.len()
        ))
    })?;
    if shdr.sh_type != SHT_STRTAB {
        return Err(BincompatError::CorruptSection(format!(
            "{owner} linked section {link_idx} is not SHT_STRTAB (type {})",
            shdr.sh_type
        )));
    }
    if let Some(pos) = cache.iter().position(|(idx, _)| *idx == sh_link) {
        return Ok(cache[pos].1.as_ref());
    }
    let data = read_section(source, shdr, "SHT_STRTAB")?;
    cache.push((sh_link, data));
    Ok(cache.last().expect("just pushed").1.as_ref())
}

#[inline]
fn read_cstr_bytes<'a>(strtab: &'a [u8], offset: u64, context: &str) -> Result<&'a [u8]> {
    let start = usize::try_from(offset)
        .map_err(|_| BincompatError::CorruptSection(format!("{context} string offset overflow")))?;
    let tail = strtab.get(start..).ok_or_else(|| {
        BincompatError::CorruptSection(format!(
            "{context} string offset {start} exceeds string table size {}",
            strtab.len()
        ))
    })?;
    let nul_pos = tail.iter().position(|&b| b == 0).ok_or_else(|| {
        BincompatError::CorruptSection(format!(
            "{context} string at offset {start} is unterminated"
        ))
    })?;
    Ok(&tail[..nul_pos])
}

#[inline]
fn bytes_to_string(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn read_cstr(strtab: &[u8], offset: u64, context: &str) -> Result<String> {
    Ok(bytes_to_string(read_cstr_bytes(strtab, offset, context)?))
}

fn append_search_path(slot: &mut Option<String>, entry: String) {
    match slot {
        None => *slot = Some(entry),
        Some(existing) => {
            if entry.is_empty() {
                return;
            }
            if existing.is_empty() {
                *existing = entry;
            } else {
                existing.push(':');
                existing.push_str(&entry);
            }
        }
    }
}

fn parse_dynamic_section(
    dyn_bytes: &[u8],
    sh_entsize: u64,
    strtab: &[u8],
    endian: Endianness,
    include_imports: bool,
) -> Result<DynamicInfo> {
    if sh_entsize != 0 && sh_entsize != ELF64_DYN_SIZE as u64 {
        return Err(BincompatError::CorruptDynamic(format!(
            "SHT_DYNAMIC sh_entsize {sh_entsize} is not 0 or {ELF64_DYN_SIZE}"
        )));
    }
    if dyn_bytes.len() % ELF64_DYN_SIZE != 0 {
        return Err(BincompatError::CorruptDynamic(format!(
            "SHT_DYNAMIC size {} is not a multiple of {ELF64_DYN_SIZE}",
            dyn_bytes.len()
        )));
    }
    let mut info = DynamicInfo::default();
    let mut off = 0usize;
    while off < dyn_bytes.len() {
        let d_tag = endian
            .read_i64(dyn_bytes, off)
            .ok_or_else(|| BincompatError::CorruptDynamic("truncated d_tag".to_string()))?;
        let d_val = endian
            .read_u64(dyn_bytes, off + 8)
            .ok_or_else(|| BincompatError::CorruptDynamic("truncated d_val".to_string()))?;
        off += ELF64_DYN_SIZE;

        match d_tag {
            DT_NULL => break,
            DT_NEEDED => {
                if include_imports {
                    let lib = read_cstr(strtab, d_val, "DT_NEEDED")?;
                    if !info.needed.contains(&lib) {
                        info.needed.push(lib);
                    }
                }
            }
            DT_SONAME => info.soname = Some(read_cstr(strtab, d_val, "DT_SONAME")?),
            DT_RPATH => {
                if include_imports {
                    append_search_path(&mut info.rpath, read_cstr(strtab, d_val, "DT_RPATH")?)
                }
            }
            DT_TEXTREL => info.has_textrel = true,
            DT_BIND_NOW => info.has_dt_bind_now = true,
            DT_RUNPATH => {
                if include_imports {
                    append_search_path(&mut info.runpath, read_cstr(strtab, d_val, "DT_RUNPATH")?)
                }
            }
            DT_FLAGS => {
                info.dt_flags |= d_val;
                if (d_val & DF_TEXTREL) != 0 {
                    info.has_textrel = true;
                }
            }
            DT_RELRSZ => {
                if d_val > 0 {
                    info.has_dt_relr = true;
                }
            }
            DT_RELR => info.has_dt_relr = true,
            DT_FLAGS_1 => info.dt_flags_1 |= d_val,
            _ => {}
        }
    }
    Ok(info)
}

struct PtDynamicFallback {
    dynamic_info: DynamicInfo,
    requirements: Vec<VersionRequirement>,
    verdefs: Vec<VersionDefinition>,
    exported_symbols: Vec<ExportedSymbol>,
    dynsym_count: usize,
    stack_canary: bool,
    fortified_symbols: Vec<String>,
}

fn vaddr_to_file_offset(loads: &[LoadSegment], vaddr: u64, file_len: u64) -> Option<(u64, u64)> {
    for seg in loads {
        if vaddr >= seg.p_vaddr {
            let delta = vaddr - seg.p_vaddr;
            if delta < seg.p_filesz {
                let file_off = seg.p_offset.checked_add(delta)?;
                let seg_end = seg.p_offset.checked_add(seg.p_filesz)?.min(file_len);
                if file_off < seg_end {
                    return Some((file_off, seg_end - file_off));
                }
            }
        }
    }
    None
}

fn scan_dynamic_table_pointers(
    dyn_bytes: &[u8],
    endian: Endianness,
) -> Result<DynamicTablePointers> {
    if dyn_bytes.len() % ELF64_DYN_SIZE != 0 {
        return Err(BincompatError::CorruptDynamic(format!(
            "PT_DYNAMIC size {} is not a multiple of {ELF64_DYN_SIZE}",
            dyn_bytes.len()
        )));
    }
    let mut ptrs = DynamicTablePointers::default();
    let mut off = 0usize;
    while off < dyn_bytes.len() {
        let d_tag = endian
            .read_i64(dyn_bytes, off)
            .ok_or_else(|| BincompatError::CorruptDynamic("truncated d_tag".to_string()))?;
        let d_val = endian
            .read_u64(dyn_bytes, off + 8)
            .ok_or_else(|| BincompatError::CorruptDynamic("truncated d_val".to_string()))?;
        off += ELF64_DYN_SIZE;

        match d_tag {
            DT_NULL => break,
            DT_HASH => ptrs.hash = Some(d_val),
            DT_STRTAB => ptrs.strtab = Some(d_val),
            DT_SYMTAB => ptrs.symtab = Some(d_val),
            DT_STRSZ => ptrs.strsz = Some(d_val),
            DT_SYMENT => ptrs.syment = Some(d_val),
            DT_GNU_HASH => ptrs.gnu_hash = Some(d_val),
            DT_VERSYM => ptrs.versym = Some(d_val),
            DT_VERDEF => ptrs.verdef = Some(d_val),
            DT_VERDEFNUM => ptrs.verdefnum = Some(d_val),
            DT_VERNEED => ptrs.verneed = Some(d_val),
            DT_VERNEEDNUM => ptrs.verneednum = Some(d_val),
            _ => {}
        }
    }
    Ok(ptrs)
}

fn parse_pt_dynamic_fallback<S: ElfSource>(
    source: &S,
    loads: &[LoadSegment],
    dyn_seg: DynamicSegment,
    endian: Endianness,
    config: InternalAnalyzeConfig,
) -> Result<PtDynamicFallback> {
    let dyn_end = dyn_seg
        .p_offset
        .checked_add(dyn_seg.p_filesz)
        .ok_or_else(|| BincompatError::CorruptDynamic("PT_DYNAMIC range overflows".to_string()))?;
    if dyn_end > source.len() {
        return Err(BincompatError::CorruptDynamic(format!(
            "PT_DYNAMIC range {}..{dyn_end} exceeds file size {}",
            dyn_seg.p_offset,
            source.len()
        )));
    }
    let dyn_len = usize::try_from(dyn_seg.p_filesz).map_err(|_| {
        BincompatError::CorruptDynamic("PT_DYNAMIC size overflows usize".to_string())
    })?;
    let dyn_bytes = source.read_range(dyn_seg.p_offset, dyn_len)?;
    let ptrs = scan_dynamic_table_pointers(&dyn_bytes, endian)?;

    let strtab_bytes: Cow<'_, [u8]> = match (ptrs.strtab, ptrs.strsz) {
        (Some(vaddr), Some(size)) if size > 0 => {
            let (off, avail) =
                vaddr_to_file_offset(loads, vaddr, source.len()).ok_or_else(|| {
                    BincompatError::CorruptDynamic(format!(
                        "DT_STRTAB vaddr 0x{vaddr:x} is not mapped by any PT_LOAD segment"
                    ))
                })?;
            if size > avail {
                return Err(BincompatError::CorruptDynamic(format!(
                    "DT_STRSZ {size} at file offset {off} exceeds PT_LOAD bounds ({avail} bytes available)"
                )));
            }
            let len = usize::try_from(size).map_err(|_| {
                BincompatError::CorruptDynamic("DT_STRSZ overflows usize".to_string())
            })?;
            source.read_range(off, len)?
        }
        _ => Cow::Borrowed(&[]),
    };

    let dynamic_info = parse_dynamic_section(
        &dyn_bytes,
        0,
        &strtab_bytes,
        endian,
        config.include_imports_and_props,
    )?;

    let mut requirements = Vec::new();
    let mut idx_to_req = VerIndexMap::default();
    if config.include_imports_and_props {
        if let (Some(vn_vaddr), Some(vn_num)) = (ptrs.verneed, ptrs.verneednum) {
            if vn_num > 0 {
                let (vn_off, vn_avail) = vaddr_to_file_offset(loads, vn_vaddr, source.len())
                    .ok_or_else(|| {
                        BincompatError::CorruptVerneed(format!(
                            "DT_VERNEED vaddr 0x{vn_vaddr:x} is not mapped by any PT_LOAD segment"
                        ))
                    })?;
                parse_verneed_from_source(
                    source,
                    vn_off,
                    vn_avail,
                    vn_num,
                    &strtab_bytes,
                    endian,
                    &mut requirements,
                    &mut idx_to_req,
                )?;
            }
        }
    }

    let mut verdefs = Vec::new();
    let mut idx_to_verdef = VerIndexMap::default();
    if config.include_exports {
        if let (Some(vd_vaddr), Some(vd_num)) = (ptrs.verdef, ptrs.verdefnum) {
            if vd_num > 0 {
                let (vd_off, vd_avail) = vaddr_to_file_offset(loads, vd_vaddr, source.len())
                    .ok_or_else(|| {
                        BincompatError::CorruptVerdef(format!(
                            "DT_VERDEF vaddr 0x{vd_vaddr:x} is not mapped by any PT_LOAD segment"
                        ))
                    })?;
                parse_verdef_from_source(
                    source,
                    vd_off,
                    vd_avail,
                    vd_num,
                    &strtab_bytes,
                    endian,
                    &mut verdefs,
                    &mut idx_to_verdef,
                )?;
            }
        }
    }

    let mut exported_symbols = Vec::new();
    let mut dynsym_count = 0usize;
    let mut stack_canary = false;
    let mut fortified_symbols = Vec::new();

    if let Some(sym_vaddr) = ptrs.symtab {
        let stride = checked_sym_stride(ptrs.syment.unwrap_or(0), "DT_SYMTAB")?;
        let (sym_off, sym_avail) = vaddr_to_file_offset(loads, sym_vaddr, source.len())
            .ok_or_else(|| {
                BincompatError::CorruptSection(format!(
                    "DT_SYMTAB vaddr 0x{sym_vaddr:x} is not mapped by any PT_LOAD segment"
                ))
            })?;
        let max_possible_syms = sym_avail / (stride as u64);

        let sym_count_u64 = if let Some(hash_vaddr) = ptrs.hash {
            Some(sysv_hash_dynsym_count(
                source,
                loads,
                hash_vaddr,
                max_possible_syms,
                endian,
            )?)
        } else if let Some(gh_vaddr) = ptrs.gnu_hash {
            Some(gnu_hash_dynsym_count(
                source,
                loads,
                gh_vaddr,
                max_possible_syms,
                endian,
            )?)
        } else {
            None
        };

        if let Some(count_u64) = sym_count_u64 {
            dynsym_count = usize::try_from(count_u64).map_err(|_| {
                BincompatError::CorruptSection("DT_SYMTAB symbol count overflows usize".to_string())
            })?;
            let dynsym_len = dynsym_count.checked_mul(stride).ok_or_else(|| {
                BincompatError::CorruptSection("DT_SYMTAB byte size overflow".to_string())
            })?;
            let dynsym_bytes = source.read_range(sym_off, dynsym_len)?;

            let versym_bytes = if let Some(vs_vaddr) = ptrs.versym {
                if dynsym_count > 0 {
                    let (vs_off, vs_avail) = vaddr_to_file_offset(loads, vs_vaddr, source.len())
                        .ok_or_else(|| {
                            BincompatError::CorruptSection(format!(
                                "DT_VERSYM vaddr 0x{vs_vaddr:x} is not mapped by any PT_LOAD segment"
                            ))
                        })?;
                    let vs_len_u64 = (dynsym_count as u64)
                        .checked_mul(ELF64_VERSYM_SIZE as u64)
                        .ok_or_else(|| {
                            BincompatError::CorruptSection("DT_VERSYM size overflow".to_string())
                        })?;
                    if vs_len_u64 > vs_avail {
                        return Err(BincompatError::CorruptSection(format!(
                            "DT_VERSYM requires {vs_len_u64} bytes for {dynsym_count} symbols, exceeds PT_LOAD bounds ({vs_avail} available)"
                        )));
                    }
                    let vs_len = usize::try_from(vs_len_u64).map_err(|_| {
                        BincompatError::CorruptSection("DT_VERSYM size overflows usize".to_string())
                    })?;
                    Some(source.read_range(vs_off, vs_len)?)
                } else {
                    None
                }
            } else {
                None
            };

            let (found_canary, found_fortified) = scan_and_attribute_dynsym(
                &dynsym_bytes,
                stride,
                dynsym_count,
                &strtab_bytes,
                versym_bytes.as_deref(),
                endian,
                &idx_to_req,
                &mut requirements,
                &idx_to_verdef,
                &verdefs,
                &mut exported_symbols,
                config,
            )?;
            stack_canary = found_canary;
            fortified_symbols = found_fortified;
        }
    }

    Ok(PtDynamicFallback {
        dynamic_info,
        requirements,
        verdefs,
        exported_symbols,
        dynsym_count,
        stack_canary,
        fortified_symbols,
    })
}

fn sysv_hash_dynsym_count<S: ElfSource>(
    source: &S,
    loads: &[LoadSegment],
    hash_vaddr: u64,
    max_possible_syms: u64,
    endian: Endianness,
) -> Result<u64> {
    let (hash_off, hash_avail) =
        vaddr_to_file_offset(loads, hash_vaddr, source.len()).ok_or_else(|| {
            BincompatError::CorruptSection(format!(
                "DT_HASH vaddr 0x{hash_vaddr:x} is not mapped by any PT_LOAD segment"
            ))
        })?;
    if hash_avail < 8 {
        return Err(BincompatError::CorruptSection(
            "DT_HASH header is truncated".to_string(),
        ));
    }
    let hdr = source.read_range(hash_off, 8)?;
    let nchain = u64::from(endian.read_u32(&hdr, 4).unwrap());
    if nchain > max_possible_syms {
        return Err(BincompatError::CorruptSection(format!(
            "DT_HASH nchain {nchain} exceeds DT_SYMTAB PT_LOAD capacity ({max_possible_syms})"
        )));
    }
    Ok(nchain)
}

fn gnu_hash_dynsym_count<S: ElfSource>(
    source: &S,
    loads: &[LoadSegment],
    gh_vaddr: u64,
    max_possible_syms: u64,
    endian: Endianness,
) -> Result<u64> {
    let (gh_off, gh_avail) =
        vaddr_to_file_offset(loads, gh_vaddr, source.len()).ok_or_else(|| {
            BincompatError::CorruptSection(format!(
                "DT_GNU_HASH vaddr 0x{gh_vaddr:x} is not mapped by any PT_LOAD segment"
            ))
        })?;
    if gh_avail < 16 {
        return Err(BincompatError::CorruptSection(
            "DT_GNU_HASH header is truncated".to_string(),
        ));
    }
    let hdr = source.read_range(gh_off, 16)?;
    let nbuckets = u64::from(endian.read_u32(&hdr, 0).unwrap());
    let symoffset = u64::from(endian.read_u32(&hdr, 4).unwrap());
    let bloom_size = u64::from(endian.read_u32(&hdr, 8).unwrap());

    let bloom_bytes = bloom_size
        .checked_mul(8)
        .ok_or_else(|| BincompatError::CorruptSection("DT_GNU_HASH bloom overflow".to_string()))?;
    let buckets_rel = 16u64
        .checked_add(bloom_bytes)
        .ok_or_else(|| BincompatError::CorruptSection("DT_GNU_HASH offset overflow".to_string()))?;
    let buckets_bytes = nbuckets.checked_mul(4).ok_or_else(|| {
        BincompatError::CorruptSection("DT_GNU_HASH buckets overflow".to_string())
    })?;
    let chains_rel = buckets_rel
        .checked_add(buckets_bytes)
        .ok_or_else(|| BincompatError::CorruptSection("DT_GNU_HASH chains overflow".to_string()))?;
    if chains_rel > gh_avail {
        return Err(BincompatError::CorruptSection(format!(
            "DT_GNU_HASH header/bloom/buckets ({chains_rel} bytes) exceed PT_LOAD bounds ({gh_avail})"
        )));
    }
    if symoffset > max_possible_syms {
        return Err(BincompatError::CorruptSection(format!(
            "DT_GNU_HASH symoffset {symoffset} exceeds DT_SYMTAB PT_LOAD capacity ({max_possible_syms})"
        )));
    }

    let buckets_len = usize::try_from(buckets_bytes).map_err(|_| {
        BincompatError::CorruptSection("DT_GNU_HASH buckets size overflows usize".to_string())
    })?;
    let buckets_buf = source.read_range(gh_off + buckets_rel, buckets_len)?;
    let mut max_symidx = 0u64;
    for i in 0..(nbuckets as usize) {
        let idx = u64::from(endian.read_u32(&buckets_buf, i * 4).unwrap());
        if idx > max_symidx {
            max_symidx = idx;
        }
    }

    if max_symidx == 0 || max_symidx < symoffset {
        return Ok(symoffset);
    }
    if max_symidx >= max_possible_syms {
        return Err(BincompatError::CorruptSection(format!(
            "DT_GNU_HASH bucket symbol index {max_symidx} exceeds DT_SYMTAB capacity ({max_possible_syms})"
        )));
    }

    let mut cur_sym = max_symidx;
    while cur_sym < max_possible_syms {
        let chain_idx = cur_sym - symoffset;
        let start_rel = chain_idx
            .checked_mul(4)
            .and_then(|off| chains_rel.checked_add(off))
            .ok_or_else(|| {
                BincompatError::CorruptSection("DT_GNU_HASH chain offset overflow".to_string())
            })?;
        if start_rel >= gh_avail {
            return Err(BincompatError::CorruptSection(
                "unterminated DT_GNU_HASH chain exceeds PT_LOAD bounds".to_string(),
            ));
        }
        let avail_words = (gh_avail - start_rel) / 4;
        let remaining_syms = max_possible_syms - cur_sym;
        let words_to_read = avail_words
            .min(remaining_syms)
            .min(GNU_HASH_CHAIN_CHUNK_WORDS as u64) as usize;
        if words_to_read == 0 {
            return Err(BincompatError::CorruptSection(
                "unterminated DT_GNU_HASH chain".to_string(),
            ));
        }
        let chunk = source.read_range(gh_off + start_rel, words_to_read * 4)?;
        for i in 0..words_to_read {
            let word = endian.read_u32(&chunk, i * 4).unwrap();
            if (word & 1) != 0 {
                return Ok(cur_sym + (i as u64) + 1);
            }
        }
        cur_sym += words_to_read as u64;
    }

    Err(BincompatError::CorruptSection(
        "unterminated DT_GNU_HASH chain exceeds DT_SYMTAB bounds".to_string(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn parse_verneed_from_source<S: ElfSource>(
    source: &S,
    base_off: u64,
    avail: u64,
    verneed_num: u64,
    strtab: &[u8],
    endian: Endianness,
    requirements: &mut Vec<VersionRequirement>,
    idx_to_req: &mut VerIndexMap,
) -> Result<()> {
    let max_entries = avail / (ELF64_VERNEED_SIZE as u64);
    if verneed_num > max_entries {
        return Err(BincompatError::CorruptVerneed(format!(
            "DT_VERNEEDNUM {verneed_num} exceeds PT_LOAD capacity ({max_entries})"
        )));
    }

    let mut visited_verneed = SmallVisited::new();
    let mut visited_aux = SmallVisited::new();
    let mut vn_rel = 0u64;

    for vn_idx in 0..verneed_num {
        if !visited_verneed.insert(vn_rel) {
            return Err(BincompatError::CorruptVerneed(format!(
                "cycle detected in Elf64_Verneed chain at offset {vn_rel}"
            )));
        }
        let vn_end = vn_rel
            .checked_add(ELF64_VERNEED_SIZE as u64)
            .ok_or_else(|| {
                BincompatError::CorruptVerneed("Elf64_Verneed offset overflow".to_string())
            })?;
        if vn_end > avail {
            return Err(BincompatError::CorruptVerneed(format!(
                "Elf64_Verneed at offset {vn_rel} exceeds PT_LOAD bounds ({avail})"
            )));
        }

        let vn_buf = source.read_range(base_off + vn_rel, ELF64_VERNEED_SIZE)?;
        let vn_version = endian.read_u16(&vn_buf, 0).unwrap();
        let vn_cnt = endian.read_u16(&vn_buf, 2).unwrap();
        let vn_file = endian.read_u32(&vn_buf, 4).unwrap();
        let vn_aux = endian.read_u32(&vn_buf, 8).unwrap();
        let vn_next = endian.read_u32(&vn_buf, 12).unwrap();

        if vn_version != 1 {
            return Err(BincompatError::CorruptVerneed(format!(
                "unsupported Elf64_Verneed version {vn_version} at offset {vn_rel}"
            )));
        }

        let library = read_cstr(strtab, u64::from(vn_file), "Elf64_Verneed.vn_file")?;

        if vn_cnt > 0 {
            let mut aux_rel = vn_rel.checked_add(u64::from(vn_aux)).ok_or_else(|| {
                BincompatError::CorruptVerneed("Elf64_Verneed.vn_aux overflow".to_string())
            })?;
            for aux_idx in 0..vn_cnt {
                if !visited_aux.insert(aux_rel) {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "cycle detected in Elf64_Vernaux chain at offset {aux_rel}"
                    )));
                }
                let aux_end = aux_rel
                    .checked_add(ELF64_VERNAUX_SIZE as u64)
                    .ok_or_else(|| {
                        BincompatError::CorruptVerneed("Elf64_Vernaux offset overflow".to_string())
                    })?;
                if aux_end > avail {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "Elf64_Vernaux at offset {aux_rel} exceeds PT_LOAD bounds ({avail})"
                    )));
                }

                let aux_buf = source.read_range(base_off + aux_rel, ELF64_VERNAUX_SIZE)?;
                let vna_other = endian.read_u16(&aux_buf, 6).unwrap();
                let vna_name = endian.read_u32(&aux_buf, 8).unwrap();
                let vna_next = endian.read_u32(&aux_buf, 12).unwrap();

                let version_index = vna_other & VERSYM_VERSION_MASK;
                let raw_tag = read_cstr(strtab, u64::from(vna_name), "Elf64_Vernaux.vna_name")?;
                let parsed = VersionTag::parse(&raw_tag);

                let pos = requirements.len();
                requirements.push(VersionRequirement {
                    library: library.clone(),
                    raw_tag,
                    parsed,
                    version_index,
                    symbols: Vec::new(),
                });
                if version_index >= 2 && idx_to_req.insert(version_index, pos).is_some() {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "duplicate Elf64_Vernaux vna_other index {version_index} at offset {aux_rel}"
                    )));
                }

                if aux_idx + 1 < vn_cnt {
                    if vna_next == 0 {
                        return Err(BincompatError::CorruptVerneed(format!(
                            "Elf64_Vernaux terminated early at entry {} of {}",
                            aux_idx + 1,
                            vn_cnt
                        )));
                    }
                    aux_rel = aux_rel.checked_add(u64::from(vna_next)).ok_or_else(|| {
                        BincompatError::CorruptVerneed(
                            "Elf64_Vernaux.vna_next overflow".to_string(),
                        )
                    })?;
                }
            }
        }

        if vn_idx + 1 < verneed_num {
            if vn_next == 0 {
                return Err(BincompatError::CorruptVerneed(format!(
                    "Elf64_Verneed terminated early at entry {} of {verneed_num}",
                    vn_idx + 1
                )));
            }
            vn_rel = vn_rel.checked_add(u64::from(vn_next)).ok_or_else(|| {
                BincompatError::CorruptVerneed("Elf64_Verneed.vn_next overflow".to_string())
            })?;
        }
    }

    Ok(())
}

fn parse_verneed_section(
    verneed_bytes: &[u8],
    strtab: &[u8],
    endian: Endianness,
    requirements: &mut Vec<VersionRequirement>,
    idx_to_req: &mut VerIndexMap,
) -> Result<()> {
    if verneed_bytes.is_empty() {
        return Ok(());
    }

    let mut visited_verneed = SmallVisited::new();
    let mut visited_aux = SmallVisited::new();
    let mut vn_off = 0usize;

    loop {
        if !visited_verneed.insert(vn_off as u64) {
            return Err(BincompatError::CorruptVerneed(format!(
                "cycle detected in Elf64_Verneed chain at offset {vn_off}"
            )));
        }
        let vn_end = vn_off.checked_add(ELF64_VERNEED_SIZE).ok_or_else(|| {
            BincompatError::CorruptVerneed("Elf64_Verneed offset overflow".to_string())
        })?;
        if vn_end > verneed_bytes.len() {
            return Err(BincompatError::CorruptVerneed(format!(
                "Elf64_Verneed at offset {vn_off} exceeds section size {}",
                verneed_bytes.len()
            )));
        }

        let vn_version = endian.read_u16(verneed_bytes, vn_off).unwrap();
        let vn_cnt = endian.read_u16(verneed_bytes, vn_off + 2).unwrap();
        let vn_file = endian.read_u32(verneed_bytes, vn_off + 4).unwrap();
        let vn_aux = endian.read_u32(verneed_bytes, vn_off + 8).unwrap();
        let vn_next = endian.read_u32(verneed_bytes, vn_off + 12).unwrap();

        if vn_version != 1 {
            return Err(BincompatError::CorruptVerneed(format!(
                "unsupported Elf64_Verneed version {vn_version} at offset {vn_off}"
            )));
        }

        let library = read_cstr(strtab, u64::from(vn_file), "Elf64_Verneed.vn_file")?;

        if vn_cnt > 0 {
            let mut aux_off = vn_off.checked_add(vn_aux as usize).ok_or_else(|| {
                BincompatError::CorruptVerneed("Elf64_Verneed.vn_aux overflow".to_string())
            })?;
            for aux_idx in 0..vn_cnt {
                if !visited_aux.insert(aux_off as u64) {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "cycle detected in Elf64_Vernaux chain at offset {aux_off}"
                    )));
                }
                let aux_end = aux_off.checked_add(ELF64_VERNAUX_SIZE).ok_or_else(|| {
                    BincompatError::CorruptVerneed("Elf64_Vernaux offset overflow".to_string())
                })?;
                if aux_end > verneed_bytes.len() {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "Elf64_Vernaux at offset {aux_off} exceeds section size {}",
                        verneed_bytes.len()
                    )));
                }

                let vna_other = endian.read_u16(verneed_bytes, aux_off + 6).unwrap();
                let vna_name = endian.read_u32(verneed_bytes, aux_off + 8).unwrap();
                let vna_next = endian.read_u32(verneed_bytes, aux_off + 12).unwrap();

                let version_index = vna_other & VERSYM_VERSION_MASK;
                let raw_tag = read_cstr(strtab, u64::from(vna_name), "Elf64_Vernaux.vna_name")?;
                let parsed = VersionTag::parse(&raw_tag);

                let pos = requirements.len();
                requirements.push(VersionRequirement {
                    library: library.clone(),
                    raw_tag,
                    parsed,
                    version_index,
                    symbols: Vec::new(),
                });
                if version_index >= 2 && idx_to_req.insert(version_index, pos).is_some() {
                    return Err(BincompatError::CorruptVerneed(format!(
                        "duplicate Elf64_Vernaux vna_other index {version_index} at offset {aux_off}"
                    )));
                }

                if aux_idx + 1 < vn_cnt {
                    if vna_next == 0 {
                        return Err(BincompatError::CorruptVerneed(format!(
                            "Elf64_Vernaux terminated early at entry {} of {}",
                            aux_idx + 1,
                            vn_cnt
                        )));
                    }
                    aux_off = aux_off.checked_add(vna_next as usize).ok_or_else(|| {
                        BincompatError::CorruptVerneed(
                            "Elf64_Vernaux.vna_next overflow".to_string(),
                        )
                    })?;
                }
            }
        }

        if vn_next == 0 {
            break;
        }
        vn_off = vn_off.checked_add(vn_next as usize).ok_or_else(|| {
            BincompatError::CorruptVerneed("Elf64_Verneed.vn_next overflow".to_string())
        })?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_verdef_from_source<S: ElfSource>(
    source: &S,
    base_off: u64,
    avail: u64,
    verdef_num: u64,
    strtab: &[u8],
    endian: Endianness,
    verdefs: &mut Vec<VersionDefinition>,
    idx_to_verdef: &mut VerIndexMap,
) -> Result<()> {
    let max_entries = avail / (ELF64_VERDEF_SIZE as u64);
    if verdef_num > max_entries {
        return Err(BincompatError::CorruptVerdef(format!(
            "DT_VERDEFNUM {verdef_num} exceeds PT_LOAD capacity ({max_entries})"
        )));
    }

    let mut visited_verdef = SmallVisited::new();
    let mut vd_rel = 0u64;

    for vd_idx in 0..verdef_num {
        if !visited_verdef.insert(vd_rel) {
            return Err(BincompatError::CorruptVerdef(format!(
                "cycle detected in Elf64_Verdef chain at offset {vd_rel}"
            )));
        }
        let vd_end = vd_rel
            .checked_add(ELF64_VERDEF_SIZE as u64)
            .ok_or_else(|| {
                BincompatError::CorruptVerdef("Elf64_Verdef offset overflow".to_string())
            })?;
        if vd_end > avail {
            return Err(BincompatError::CorruptVerdef(format!(
                "Elf64_Verdef at offset {vd_rel} exceeds PT_LOAD bounds ({avail})"
            )));
        }

        let vd_buf = source.read_range(base_off + vd_rel, ELF64_VERDEF_SIZE)?;
        let vd_version = endian.read_u16(&vd_buf, 0).unwrap();
        let vd_flags = endian.read_u16(&vd_buf, 2).unwrap();
        let vd_ndx = endian.read_u16(&vd_buf, 4).unwrap();
        let vd_cnt = endian.read_u16(&vd_buf, 6).unwrap();
        let vd_hash = endian.read_u32(&vd_buf, 8).unwrap();
        let vd_aux = endian.read_u32(&vd_buf, 12).unwrap();
        let vd_next = endian.read_u32(&vd_buf, 16).unwrap();

        if vd_version != 1 {
            return Err(BincompatError::CorruptVerdef(format!(
                "unsupported Elf64_Verdef version {vd_version} at offset {vd_rel}"
            )));
        }
        if vd_cnt == 0 {
            return Err(BincompatError::CorruptVerdef(format!(
                "Elf64_Verdef at offset {vd_rel} has vd_cnt == 0"
            )));
        }

        let mut aux_rel = vd_rel.checked_add(u64::from(vd_aux)).ok_or_else(|| {
            BincompatError::CorruptVerdef("Elf64_Verdef.vd_aux overflow".to_string())
        })?;
        let mut name = String::new();
        let mut parents = Vec::with_capacity(usize::from(vd_cnt.saturating_sub(1)));
        // Track visited aux offsets per Verdef entry: linkers like LLD and mold
        // legally deduplicate identical Elf64_Verdaux records across Verdef entries.
        let mut visited_aux = SmallVisited::new();

        for aux_idx in 0..vd_cnt {
            if !visited_aux.insert(aux_rel) {
                return Err(BincompatError::CorruptVerdef(format!(
                    "cycle detected in Elf64_Verdaux chain at offset {aux_rel}"
                )));
            }
            let aux_end = aux_rel
                .checked_add(ELF64_VERDAUX_SIZE as u64)
                .ok_or_else(|| {
                    BincompatError::CorruptVerdef("Elf64_Verdaux offset overflow".to_string())
                })?;
            if aux_end > avail {
                return Err(BincompatError::CorruptVerdef(format!(
                    "Elf64_Verdaux at offset {aux_rel} exceeds PT_LOAD bounds ({avail})"
                )));
            }

            let aux_buf = source.read_range(base_off + aux_rel, ELF64_VERDAUX_SIZE)?;
            let vda_name = endian.read_u32(&aux_buf, 0).unwrap();
            let vda_next = endian.read_u32(&aux_buf, 4).unwrap();
            let aux_str = read_cstr(strtab, u64::from(vda_name), "Elf64_Verdaux.vda_name")?;
            if aux_idx == 0 {
                name = aux_str;
            } else {
                parents.push(aux_str);
            }

            if aux_idx + 1 < vd_cnt {
                if vda_next == 0 {
                    return Err(BincompatError::CorruptVerdef(format!(
                        "Elf64_Verdaux terminated early at entry {} of {}",
                        aux_idx + 1,
                        vd_cnt
                    )));
                }
                aux_rel = aux_rel.checked_add(u64::from(vda_next)).ok_or_else(|| {
                    BincompatError::CorruptVerdef("Elf64_Verdaux.vda_next overflow".to_string())
                })?;
            }
        }

        let version_index = vd_ndx & VERSYM_VERSION_MASK;
        let pos = verdefs.len();
        verdefs.push(VersionDefinition {
            index: version_index,
            name,
            parents,
            is_base: (vd_flags & VER_FLG_BASE) != 0,
            is_weak: (vd_flags & VER_FLG_WEAK) != 0,
            hash: vd_hash,
        });
        if version_index >= 1 && idx_to_verdef.insert(version_index, pos).is_some() {
            return Err(BincompatError::CorruptVerdef(format!(
                "duplicate Elf64_Verdef vd_ndx {version_index} at offset {vd_rel}"
            )));
        }

        if vd_idx + 1 < verdef_num {
            if vd_next == 0 {
                return Err(BincompatError::CorruptVerdef(format!(
                    "Elf64_Verdef terminated early at entry {} of {verdef_num}",
                    vd_idx + 1
                )));
            }
            vd_rel = vd_rel.checked_add(u64::from(vd_next)).ok_or_else(|| {
                BincompatError::CorruptVerdef("Elf64_Verdef.vd_next overflow".to_string())
            })?;
        }
    }

    Ok(())
}

fn parse_verdef_section(
    verdef_bytes: &[u8],
    strtab: &[u8],
    endian: Endianness,
    verdefs: &mut Vec<VersionDefinition>,
    idx_to_verdef: &mut VerIndexMap,
) -> Result<()> {
    if verdef_bytes.is_empty() {
        return Ok(());
    }

    let mut visited_verdef = SmallVisited::new();
    let mut vd_off = 0usize;

    loop {
        if !visited_verdef.insert(vd_off as u64) {
            return Err(BincompatError::CorruptVerdef(format!(
                "cycle detected in Elf64_Verdef chain at offset {vd_off}"
            )));
        }
        let vd_end = vd_off.checked_add(ELF64_VERDEF_SIZE).ok_or_else(|| {
            BincompatError::CorruptVerdef("Elf64_Verdef offset overflow".to_string())
        })?;
        if vd_end > verdef_bytes.len() {
            return Err(BincompatError::CorruptVerdef(format!(
                "Elf64_Verdef at offset {vd_off} exceeds section size {}",
                verdef_bytes.len()
            )));
        }

        let vd_version = endian.read_u16(verdef_bytes, vd_off).unwrap();
        let vd_flags = endian.read_u16(verdef_bytes, vd_off + 2).unwrap();
        let vd_ndx = endian.read_u16(verdef_bytes, vd_off + 4).unwrap();
        let vd_cnt = endian.read_u16(verdef_bytes, vd_off + 6).unwrap();
        let vd_hash = endian.read_u32(verdef_bytes, vd_off + 8).unwrap();
        let vd_aux = endian.read_u32(verdef_bytes, vd_off + 12).unwrap();
        let vd_next = endian.read_u32(verdef_bytes, vd_off + 16).unwrap();

        if vd_version != 1 {
            return Err(BincompatError::CorruptVerdef(format!(
                "unsupported Elf64_Verdef version {vd_version} at offset {vd_off}"
            )));
        }
        if vd_cnt == 0 {
            return Err(BincompatError::CorruptVerdef(format!(
                "Elf64_Verdef at offset {vd_off} has vd_cnt == 0"
            )));
        }

        let mut aux_off = vd_off.checked_add(vd_aux as usize).ok_or_else(|| {
            BincompatError::CorruptVerdef("Elf64_Verdef.vd_aux overflow".to_string())
        })?;
        let mut name = String::new();
        let mut parents = Vec::with_capacity(usize::from(vd_cnt.saturating_sub(1)));
        // Track visited aux offsets per Verdef entry: linkers like LLD and mold
        // legally deduplicate identical Elf64_Verdaux records across Verdef entries.
        let mut visited_aux = SmallVisited::new();

        for aux_idx in 0..vd_cnt {
            if !visited_aux.insert(aux_off as u64) {
                return Err(BincompatError::CorruptVerdef(format!(
                    "cycle detected in Elf64_Verdaux chain at offset {aux_off}"
                )));
            }
            let aux_end = aux_off.checked_add(ELF64_VERDAUX_SIZE).ok_or_else(|| {
                BincompatError::CorruptVerdef("Elf64_Verdaux offset overflow".to_string())
            })?;
            if aux_end > verdef_bytes.len() {
                return Err(BincompatError::CorruptVerdef(format!(
                    "Elf64_Verdaux at offset {aux_off} exceeds section size {}",
                    verdef_bytes.len()
                )));
            }

            let vda_name = endian.read_u32(verdef_bytes, aux_off).unwrap();
            let vda_next = endian.read_u32(verdef_bytes, aux_off + 4).unwrap();
            let aux_str = read_cstr(strtab, u64::from(vda_name), "Elf64_Verdaux.vda_name")?;
            if aux_idx == 0 {
                name = aux_str;
            } else {
                parents.push(aux_str);
            }

            if aux_idx + 1 < vd_cnt {
                if vda_next == 0 {
                    return Err(BincompatError::CorruptVerdef(format!(
                        "Elf64_Verdaux terminated early at entry {} of {}",
                        aux_idx + 1,
                        vd_cnt
                    )));
                }
                aux_off = aux_off.checked_add(vda_next as usize).ok_or_else(|| {
                    BincompatError::CorruptVerdef("Elf64_Verdaux.vda_next overflow".to_string())
                })?;
            }
        }

        let version_index = vd_ndx & VERSYM_VERSION_MASK;
        let pos = verdefs.len();
        verdefs.push(VersionDefinition {
            index: version_index,
            name,
            parents,
            is_base: (vd_flags & VER_FLG_BASE) != 0,
            is_weak: (vd_flags & VER_FLG_WEAK) != 0,
            hash: vd_hash,
        });
        if version_index >= 1 && idx_to_verdef.insert(version_index, pos).is_some() {
            return Err(BincompatError::CorruptVerdef(format!(
                "duplicate Elf64_Verdef vd_ndx {version_index} at offset {vd_off}"
            )));
        }

        if vd_next == 0 {
            break;
        }
        vd_off = vd_off.checked_add(vd_next as usize).ok_or_else(|| {
            BincompatError::CorruptVerdef("Elf64_Verdef.vd_next overflow".to_string())
        })?;
    }

    Ok(())
}

fn read_validated_versym_section<'a, S: ElfSource>(
    source: &'a S,
    versym_shdr: &SectionHeader,
    sections: &[SectionHeader],
    dynsym_count: usize,
) -> Result<Cow<'a, [u8]>> {
    let versym_bytes = read_section(source, versym_shdr, "SHT_GNU_VERSYM")?;
    if versym_shdr.sh_entsize != 0 && versym_shdr.sh_entsize != ELF64_VERSYM_SIZE as u64 {
        return Err(BincompatError::CorruptSection(format!(
            "SHT_GNU_VERSYM sh_entsize {} is not 0 or {ELF64_VERSYM_SIZE}",
            versym_shdr.sh_entsize
        )));
    }
    if versym_bytes.len() % ELF64_VERSYM_SIZE != 0 {
        return Err(BincompatError::CorruptSection(format!(
            "SHT_GNU_VERSYM size {} is not a multiple of {ELF64_VERSYM_SIZE}",
            versym_bytes.len()
        )));
    }
    if versym_shdr.sh_link == 0 {
        return Err(BincompatError::CorruptSection(
            "SHT_GNU_VERSYM sh_link is 0 (expected SHT_DYNSYM section index)".to_string(),
        ));
    }
    let link_idx = usize::try_from(versym_shdr.sh_link).map_err(|_| {
        BincompatError::CorruptSection("SHT_GNU_VERSYM sh_link overflows usize".to_string())
    })?;
    let linked = sections.get(link_idx).ok_or_else(|| {
        BincompatError::CorruptSection(format!(
            "SHT_GNU_VERSYM sh_link {link_idx} out of range (sections: {})",
            sections.len()
        ))
    })?;
    if linked.sh_type != SHT_DYNSYM {
        return Err(BincompatError::CorruptSection(format!(
            "SHT_GNU_VERSYM linked section {link_idx} is not SHT_DYNSYM (type {})",
            linked.sh_type
        )));
    }

    let expected_versym_bytes = dynsym_count.checked_mul(ELF64_VERSYM_SIZE).ok_or_else(|| {
        BincompatError::CorruptSection("SHT_GNU_VERSYM byte size overflow".to_string())
    })?;
    if versym_bytes.len() < expected_versym_bytes {
        return Err(BincompatError::CorruptSection(format!(
            "SHT_GNU_VERSYM has {} bytes, expected at least {} for {} dynsym entries",
            versym_bytes.len(),
            expected_versym_bytes,
            dynsym_count
        )));
    }

    Ok(versym_bytes)
}

fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    if align <= 1 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

fn parse_gnu_properties<S: ElfSource>(
    source: &S,
    property_segments: &[PropertySegment],
    sections: &[SectionHeader],
    shstrndx: Option<usize>,
    endian: Endianness,
) -> Result<GnuProperties> {
    let mut props = GnuProperties::default();
    if !property_segments.is_empty() {
        for seg in property_segments {
            if seg.p_filesz == 0 {
                continue;
            }
            let end = seg.p_offset.checked_add(seg.p_filesz).ok_or_else(|| {
                BincompatError::CorruptSection("PT_GNU_PROPERTY range overflows".to_string())
            })?;
            if end > source.len() {
                return Err(BincompatError::CorruptSection(format!(
                    "PT_GNU_PROPERTY range {}..{end} exceeds file size {}",
                    seg.p_offset,
                    source.len()
                )));
            }
            let len = usize::try_from(seg.p_filesz).map_err(|_| {
                BincompatError::CorruptSection("PT_GNU_PROPERTY size overflows usize".to_string())
            })?;
            let bytes = source.read_range(seg.p_offset, len)?;
            let note_align = if seg.p_align == 4 { 4 } else { 8 };
            parse_gnu_property_notes(&bytes, note_align, endian, &mut props, true)?;
        }
        return Ok(props);
    }

    // Fallback for binaries without PT_GNU_PROPERTY (for example ET_REL object files
    // or older toolchains emitting .note.gnu.property as SHT_NOTE only).
    let has_note_section = sections
        .iter()
        .any(|s| s.sh_type == SHT_NOTE && s.sh_size > 0);
    if !has_note_section {
        return Ok(props);
    }

    let shstrtab = shstrndx
        .and_then(|idx| sections.get(idx))
        .filter(|shdr| shdr.sh_type == SHT_STRTAB)
        .and_then(|shdr| read_section(source, shdr, ".shstrtab").ok());

    for shdr in sections {
        if shdr.sh_type != SHT_NOTE || shdr.sh_size == 0 {
            continue;
        }
        let is_gnu_property_name = shstrtab
            .as_deref()
            .and_then(|tab| read_cstr_bytes(tab, u64::from(shdr.sh_name), ".shstrtab").ok())
            .map(|name| name == b".note.gnu.property")
            .unwrap_or(false);
        let bytes = read_section(source, shdr, "SHT_NOTE")?;
        let note_align = if is_gnu_property_name {
            if shdr.sh_addralign == 4 {
                4
            } else {
                8
            }
        } else if shdr.sh_addralign == 8 {
            8
        } else {
            4
        };
        parse_gnu_property_notes(&bytes, note_align, endian, &mut props, is_gnu_property_name)?;
    }
    Ok(props)
}

fn parse_gnu_property_notes(
    bytes: &[u8],
    note_align: usize,
    endian: Endianness,
    props: &mut GnuProperties,
    strict: bool,
) -> Result<()> {
    let mut off = 0usize;
    while off < bytes.len() {
        if bytes.len() - off < 12 {
            if strict {
                return Err(BincompatError::CorruptSection(
                    "truncated ELF64 note header in PT_GNU_PROPERTY".to_string(),
                ));
            }
            break;
        }
        let n_namesz = endian.read_u32(bytes, off).unwrap() as usize;
        let n_descsz = endian.read_u32(bytes, off + 4).unwrap() as usize;
        let n_type = endian.read_u32(bytes, off + 8).unwrap();

        let Some(name_end) = off.checked_add(12).and_then(|v| v.checked_add(n_namesz)) else {
            if strict {
                return Err(BincompatError::CorruptSection(
                    "GNU note n_namesz overflow".to_string(),
                ));
            }
            break;
        };
        let Some(desc_off) = align_up_usize(name_end, note_align) else {
            if strict {
                return Err(BincompatError::CorruptSection(
                    "GNU note descriptor alignment overflow".to_string(),
                ));
            }
            break;
        };
        let Some(desc_end) = desc_off.checked_add(n_descsz) else {
            if strict {
                return Err(BincompatError::CorruptSection(
                    "GNU note n_descsz overflow".to_string(),
                ));
            }
            break;
        };
        if name_end > bytes.len() || desc_end > bytes.len() {
            if strict {
                return Err(BincompatError::CorruptSection(format!(
                    "GNU note at offset {off} exceeds section bounds ({})",
                    bytes.len()
                )));
            }
            break;
        }

        let name_raw = &bytes[off + 12..name_end];
        let name = name_raw.strip_suffix(&[0]).unwrap_or(name_raw);
        if name == b"GNU" && n_type == NT_GNU_PROPERTY_TYPE_0 {
            parse_gnu_property_descriptor(&bytes[desc_off..desc_end], endian, props)?;
        }

        let Some(next_off) = align_up_usize(desc_end, note_align) else {
            if strict {
                return Err(BincompatError::CorruptSection(
                    "GNU note next offset overflow".to_string(),
                ));
            }
            break;
        };
        if next_off <= off {
            break;
        }
        off = next_off;
    }
    Ok(())
}

fn parse_gnu_property_descriptor(
    desc: &[u8],
    endian: Endianness,
    props: &mut GnuProperties,
) -> Result<()> {
    let mut off = 0usize;
    while off < desc.len() {
        if desc.len() - off < 8 {
            return Err(BincompatError::CorruptSection(
                "truncated GNU property item header".to_string(),
            ));
        }
        let pr_type = endian.read_u32(desc, off).unwrap();
        let pr_datasz = endian.read_u32(desc, off + 4).unwrap() as usize;
        let data_start = off + 8;
        let data_end = data_start.checked_add(pr_datasz).ok_or_else(|| {
            BincompatError::CorruptSection("GNU property pr_datasz overflow".to_string())
        })?;
        if data_end > desc.len() {
            return Err(BincompatError::CorruptSection(format!(
                "GNU property item (type 0x{pr_type:x}, size {pr_datasz}) exceeds descriptor bounds ({})",
                desc.len()
            )));
        }

        if pr_datasz == 4 {
            let val = endian.read_u32(desc, data_start).unwrap();
            match pr_type {
                GNU_PROPERTY_X86_FEATURE_1_AND => {
                    if (val & GNU_PROPERTY_X86_FEATURE_1_IBT) != 0 {
                        props.cet_ibt = true;
                    }
                    if (val & GNU_PROPERTY_X86_FEATURE_1_SHSTK) != 0 {
                        props.cet_shstk = true;
                    }
                }
                GNU_PROPERTY_X86_ISA_1_NEEDED => {
                    props.x86_isa_needed = Some(props.x86_isa_needed.unwrap_or(0) | val);
                }
                GNU_PROPERTY_AARCH64_FEATURE_1_AND => {
                    if (val & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) != 0 {
                        props.aarch64_bti = true;
                    }
                    if (val & GNU_PROPERTY_AARCH64_FEATURE_1_PAC) != 0 {
                        props.aarch64_pac = true;
                    }
                }
                _ => {}
            }
        }

        let item_size = align_up_usize(
            8usize.checked_add(pr_datasz).ok_or_else(|| {
                BincompatError::CorruptSection("GNU property item size overflow".to_string())
            })?,
            8,
        )
        .ok_or_else(|| {
            BincompatError::CorruptSection("GNU property alignment overflow".to_string())
        })?;
        let next_off = off.checked_add(item_size).ok_or_else(|| {
            BincompatError::CorruptSection("GNU property offset overflow".to_string())
        })?;
        if next_off > desc.len() {
            return Err(BincompatError::CorruptSection(format!(
                "misaligned GNU property item end {next_off} exceeds descriptor size {}",
                desc.len()
            )));
        }
        off = next_off;
    }
    Ok(())
}

fn format_elf_type(e_type: u16) -> String {
    match e_type {
        ET_REL => "ET_REL".to_string(),
        ET_EXEC => "ET_EXEC".to_string(),
        ET_DYN => "ET_DYN".to_string(),
        ET_CORE => "ET_CORE".to_string(),
        other => format!("ET_UNKNOWN({other})"),
    }
}

fn format_machine(e_machine: u16) -> String {
    match e_machine {
        3 => "x86".to_string(),
        20 => "powerpc".to_string(),
        21 => "powerpc64".to_string(),
        22 => "s390x".to_string(),
        40 => "arm".to_string(),
        62 => "x86-64".to_string(),
        183 => "aarch64".to_string(),
        243 => "riscv".to_string(),
        258 => "loongarch".to_string(),
        other => format!("EM_UNKNOWN({other})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ver_index_map_handles_dense_and_sparse_indices_and_duplicates() {
        let mut map = VerIndexMap::default();
        assert_eq!(map.get(2), None);
        assert_eq!(map.insert(2, 0), None);
        assert_eq!(map.insert(17, 1), None);
        assert_eq!(map.insert(5000, 2), None);
        assert_eq!(map.get(2), Some(0));
        assert_eq!(map.get(17), Some(1));
        assert_eq!(map.get(5000), Some(2));
        assert_eq!(map.get(4095), None);
        assert_eq!(map.get(4096), None);
        assert_eq!(map.insert(2, 9), Some(0));
        assert_eq!(map.insert(5000, 8), Some(2));
        assert_eq!(map.get(2), Some(9));
        assert_eq!(map.get(5000), Some(8));
    }

    #[test]
    fn small_visited_handles_inline_and_overflow_promotion() {
        let mut visited = SmallVisited::new();
        for i in 0..64u64 {
            assert!(visited.insert(i), "first insert of {i} must succeed");
            assert!(!visited.insert(i), "duplicate insert of {i} must fail");
        }
        assert!(visited.overflow.is_some());
        for i in 0..64u64 {
            assert!(!visited.insert(i));
        }
        assert!(visited.insert(100));
    }

    #[test]
    fn cstr_bytes_and_hardening_matchers_handle_boundary_and_non_utf8() {
        assert!(is_stack_canary_bytes(b"__stack_chk_fail"));
        assert!(is_stack_canary_bytes(b"__stack_chk_fail_local"));
        assert!(is_stack_canary_bytes(b"__stack_chk_guard"));
        assert!(is_stack_canary_bytes(b"__intel_security_cookie"));
        assert!(!is_stack_canary_bytes(b"__memcpy_chk"));
        assert!(!is_stack_canary_bytes(b"printf"));

        assert!(is_fortified_bytes(b"__memcpy_chk"));
        assert!(is_fortified_bytes(b"__a_chk"));
        assert!(!is_fortified_bytes(b"___chk"));
        assert!(!is_fortified_bytes(b"__chk"));
        assert!(!is_fortified_bytes(b"__stack_chk"));
        assert!(!is_fortified_bytes(b"__stack_chk_fail"));
        assert!(!is_fortified_bytes(b"__stack_foo_chk"));

        let strtab = b"\0__memcpy_chk\0bad\xffutf8\0";
        assert_eq!(read_cstr_bytes(strtab, 0, "ctx").unwrap(), b"");
        assert_eq!(read_cstr_bytes(strtab, 1, "ctx").unwrap(), b"__memcpy_chk");
        let lossy = bytes_to_string(read_cstr_bytes(strtab, 14, "ctx").unwrap());
        assert_eq!(lossy, "bad\u{fffd}utf8");

        assert!(read_cstr_bytes(b"no_nul", 0, "ctx").is_err());
        assert!(read_cstr_bytes(strtab, 999, "ctx").is_err());
    }
}

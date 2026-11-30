use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::error::{BincompatError, Result};

const ELF64_SNIFF_MAGIC: [u8; 5] = [0x7f, b'E', b'L', b'F', 2];

/// Options controlling directory discovery for multi-binary `scan` and `check`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiscoverOptions {
    /// When true, descend recursively into subdirectories without following symlinks.
    /// When false, scan only regular files directly inside each given directory.
    pub recursive: bool,
}

/// Deterministic discovery result returned by [`discover_targets`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredTargets {
    pub elf_files: Vec<PathBuf>,
    pub skipped_non_elf: usize,
}

/// Discovers ELF64 binary targets from explicit file paths and directories.
///
/// Explicit non-directory file arguments are returned directly without magic
/// sniffing so strict ELF parsing errors remain visible. Directory entries are
/// sorted lexicographically, never follow symlinks, and skip regular files that
/// do not start with the 5-byte ELF64 header (`\x7fELF` + `EI_CLASS == 2`).
pub fn discover_targets(inputs: &[PathBuf], options: DiscoverOptions) -> Result<DiscoveredTargets> {
    let mut out = DiscoveredTargets::default();
    for input in inputs {
        let meta = fs::metadata(input).map_err(|source| BincompatError::Io {
            path: input.clone(),
            source,
        })?;
        if meta.is_dir() {
            walk_dir(input, options.recursive, &mut out)?;
        } else {
            out.elf_files.push(input.clone());
        }
    }
    Ok(out)
}

/// Returns true if `path` starts with the 5-byte ELF64 magic and class header.
pub fn is_elf64_file(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path).map_err(|source| BincompatError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut header = [0u8; 5];
    let mut read_total = 0usize;
    while read_total < header.len() {
        match file.read(&mut header[read_total..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(BincompatError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(header == ELF64_SNIFF_MAGIC)
}

fn walk_dir(dir: &Path, recursive: bool, out: &mut DiscoveredTargets) -> Result<()> {
    let read_dir = fs::read_dir(dir).map_err(|source| BincompatError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|source| BincompatError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        entries.push((entry.file_name(), entry.path()));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (_, path) in entries {
        let meta = fs::symlink_metadata(&path).map_err(|source| BincompatError::Io {
            path: path.clone(),
            source,
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if recursive {
                walk_dir(&path, true, out)?;
            }
        } else if ft.is_file() {
            if is_elf64_file(&path)? {
                out.elf_files.push(path);
            } else {
                out.skipped_non_elf += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bincompat_walk_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sniffs_elf64_and_skips_non_elf_and_elf32_in_sorted_order() {
        let root = temp_test_dir("sorted_sniff");
        let sub = root.join("nested");
        fs::create_dir_all(&sub).unwrap();

        let elf64_stub = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        let elf32_stub = [0x7f, b'E', b'L', b'F', 1, 1, 1, 0];

        fs::write(root.join("z_bin"), elf64_stub).unwrap();
        fs::write(root.join("a_bin"), elf64_stub).unwrap();
        fs::write(root.join("script.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(root.join("tiny"), b"ab").unwrap();
        fs::write(root.join("app32"), elf32_stub).unwrap();
        fs::write(sub.join("deep_bin"), elf64_stub).unwrap();
        fs::write(sub.join("README.md"), b"notes\n").unwrap();

        // Non-recursive scans top-level regular files only
        let flat = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions { recursive: false },
        )
        .unwrap();
        assert_eq!(flat.elf_files, vec![root.join("a_bin"), root.join("z_bin")]);
        assert_eq!(flat.skipped_non_elf, 3);

        // Recursive descends deterministically into nested subdirectories
        let deep = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions { recursive: true },
        )
        .unwrap();
        assert_eq!(
            deep.elf_files,
            vec![root.join("a_bin"), sub.join("deep_bin"), root.join("z_bin"),]
        );
        assert_eq!(deep.skipped_non_elf, 4);

        // Explicit non-ELF file is preserved without skipping so analyze_file reports the error
        let explicit = discover_targets(
            &[root.join("script.sh")],
            DiscoverOptions { recursive: false },
        )
        .unwrap();
        assert_eq!(explicit.elf_files, vec![root.join("script.sh")]);
        assert_eq!(explicit.skipped_non_elf, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_directory_cycles_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temp_test_dir("symlink_cycle");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();

        let elf64_stub = [0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        fs::write(root.join("real.elf"), elf64_stub).unwrap();
        fs::write(sub.join("inner.elf"), elf64_stub).unwrap();

        // Directory cycle + file symlink + dangling symlink
        symlink(&root, sub.join("loop_to_root")).unwrap();
        symlink(root.join("real.elf"), root.join("alias.elf")).unwrap();
        symlink(root.join("missing.elf"), root.join("dangling.elf")).unwrap();

        let res = discover_targets(
            std::slice::from_ref(&root),
            DiscoverOptions { recursive: true },
        )
        .unwrap();
        assert_eq!(
            res.elf_files,
            vec![root.join("real.elf"), sub.join("inner.elf")]
        );
        assert_eq!(res.skipped_non_elf, 0);

        let _ = fs::remove_dir_all(&root);
    }
}

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

/// Numeric dotted version (for example `2.38`, `3.4.30`, `2.2.5`).
///
/// Comparisons normalize trailing zeros so `2.3` equals `2.3.0` while
/// `Display` preserves the original parsed components.
#[derive(Debug, Clone)]
pub struct Version {
    parts: Vec<u32>,
}

impl Version {
    /// Parses a dotted unsigned integer version string (for example `"2.34"` or `"3.4.30"`).
    pub fn parse(input: &str) -> Option<Self> {
        if input.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for seg in input.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let value = seg.parse::<u32>().ok()?;
            parts.push(value);
        }
        if parts.is_empty() {
            return None;
        }
        Some(Self { parts })
    }

    pub fn parts(&self) -> &[u32] {
        &self.parts
    }

    fn normalized_slice(&self) -> &[u32] {
        let mut end = self.parts.len();
        while end > 1 && self.parts[end - 1] == 0 {
            end -= 1;
        }
        &self.parts[..end]
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.normalized_slice() == other.normalized_slice()
    }
}

impl Eq for Version {}

impl Hash for Version {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.normalized_slice().hash(state);
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.parts.len().max(other.parts.len());
        for idx in 0..max_len {
            let lhs = self.parts.get(idx).copied().unwrap_or(0);
            let rhs = other.parts.get(idx).copied().unwrap_or(0);
            match lhs.cmp(&rhs) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, part) in self.parts.iter().enumerate() {
            if idx > 0 {
                f.write_str(".")?;
            }
            write!(f, "{part}")?;
        }
        Ok(())
    }
}

/// Classification of a GNU symbol-version tag from `.gnu.version_r`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionTag {
    /// Numeric versioned requirement such as `GLIBC_2.38` or `GLIBCXX_3.4.30`.
    Versioned { family: String, version: Version },
    /// Non-numeric ABI or private tag such as `GLIBC_ABI_DT_RELR` or `GLIBC_PRIVATE`.
    AbiTag { raw: String },
}

impl VersionTag {
    /// Parses a raw GNU version string into either a numeric `(family, Version)`
    /// pair or a non-numeric `AbiTag`.
    pub fn parse(raw: &str) -> Self {
        if let Some((prefix, suffix)) = raw.rsplit_once('_') {
            if !prefix.is_empty() {
                if let Some(version) = Version::parse(suffix) {
                    return Self::Versioned {
                        family: prefix.to_string(),
                        version,
                    };
                }
            }
        }
        Self::AbiTag {
            raw: raw.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::collections::{BTreeSet, HashMap, HashSet};

    use super::*;

    fn hash_of(v: &Version) -> u64 {
        let mut hasher = DefaultHasher::new();
        v.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn compares_numeric_versions_not_lexicographically() {
        let v_old = Version::parse("2.4").unwrap();
        let v_new = Version::parse("2.34").unwrap();
        assert!(v_new > v_old);

        let v_2_2_5 = Version::parse("2.2.5").unwrap();
        let v_2_3 = Version::parse("2.3").unwrap();
        assert!(v_2_3 > v_2_2_5);

        let v_2_3_0 = Version::parse("2.3.0").unwrap();
        assert_eq!(v_2_3, v_2_3_0);
        assert_eq!(v_2_3.cmp(&v_2_3_0), Ordering::Equal);
    }

    #[test]
    fn eq_ord_and_hash_are_consistent_across_trailing_zeros_and_collections() {
        let eq_groups = [
            vec!["0", "0.0", "0.0.0"],
            vec!["2.34", "2.34.0", "2.34.0.0", "02.034"],
            vec!["3.4.30", "3.4.30.0"],
        ];

        for group in &eq_groups {
            let parsed: Vec<Version> = group.iter().map(|s| Version::parse(s).unwrap()).collect();
            for a in &parsed {
                for b in &parsed {
                    assert_eq!(a, b);
                    assert_eq!(a.cmp(b), Ordering::Equal);
                    assert_eq!(a.partial_cmp(b), Some(Ordering::Equal));
                    assert_eq!(hash_of(a), hash_of(b));
                }
            }
            let set: HashSet<Version> = parsed.iter().cloned().collect();
            assert_eq!(set.len(), 1);
            let bset: BTreeSet<Version> = parsed.iter().cloned().collect();
            assert_eq!(bset.len(), 1);
        }

        // Display preserves the original parsed components while HashMap lookup matches equal versions
        let v_short = Version::parse("2.34").unwrap();
        let v_long = Version::parse("2.34.0").unwrap();
        assert_eq!(v_short.to_string(), "2.34");
        assert_eq!(v_long.to_string(), "2.34.0");
        assert_eq!(v_short.parts(), &[2, 34]);
        assert_eq!(v_long.parts(), &[2, 34, 0]);

        let mut map = HashMap::new();
        map.insert(v_short, "glibc-2.34");
        assert_eq!(map.get(&v_long), Some(&"glibc-2.34"));

        // Strict ascending chain verifies total order consistency
        let ascending: Vec<Version> = [
            "0",
            "0.0.1",
            "0.1",
            "1.0",
            "2.2.5",
            "2.3",
            "2.3.1",
            "2.17",
            "2.34",
            "3.4.30",
            "4294967295",
        ]
        .iter()
        .map(|s| Version::parse(s).unwrap())
        .collect();
        for i in 0..ascending.len() {
            for j in 0..ascending.len() {
                let expected = i.cmp(&j);
                assert_eq!(ascending[i].cmp(&ascending[j]), expected);
                assert_eq!(ascending[i] == ascending[j], expected == Ordering::Equal);
            }
        }
    }

    #[test]
    fn rejects_malformed_and_overflowing_versions() {
        for bad in [
            "",
            ".",
            ".1",
            "1.",
            "1..2",
            "+1.2",
            "-1.2",
            "1.2a",
            " 1.2",
            "1.2 ",
            "4294967296",
            "2.99999999999999999999",
        ] {
            assert!(
                Version::parse(bad).is_none(),
                "expected Version::parse({bad:?}) to return None"
            );
        }
    }

    #[test]
    fn parses_numeric_and_abi_version_tags() {
        assert_eq!(
            VersionTag::parse("GLIBC_2.38"),
            VersionTag::Versioned {
                family: "GLIBC".to_string(),
                version: Version::parse("2.38").unwrap(),
            }
        );
        assert_eq!(
            VersionTag::parse("GLIBCXX_3.4.32"),
            VersionTag::Versioned {
                family: "GLIBCXX".to_string(),
                version: Version::parse("3.4.32").unwrap(),
            }
        );
        assert_eq!(
            VersionTag::parse("FOO_BAR_1.2.3"),
            VersionTag::Versioned {
                family: "FOO_BAR".to_string(),
                version: Version::parse("1.2.3").unwrap(),
            }
        );
        for abi_tag in [
            "GLIBC_ABI_DT_RELR",
            "GLIBC_PRIVATE",
            "_2.34",
            "GLIBC_",
            "PLAIN",
            "",
        ] {
            assert_eq!(
                VersionTag::parse(abi_tag),
                VersionTag::AbiTag {
                    raw: abi_tag.to_string(),
                }
            );
        }
    }
}

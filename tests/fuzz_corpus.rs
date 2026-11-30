use std::fs;

use bincompat::{analyze_bytes, analyze_file, parse_policy_config, parse_scan_snapshot, Policy};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

struct StrTab {
    bytes: Vec<u8>,
}

impl StrTab {
    fn new() -> Self {
        Self { bytes: vec![0] }
    }

    fn push(&mut self, s: &str) -> u32 {
        let off = u32::try_from(self.bytes.len()).unwrap();
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        off
    }
}

fn put_u16(buf: &mut Vec<u8>, v: u16, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_u32(buf: &mut Vec<u8>, v: u32, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_u64(buf: &mut Vec<u8>, v: u64, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

fn put_i64(buf: &mut Vec<u8>, v: i64, le: bool) {
    buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    buf: &mut Vec<u8>,
    le: bool,
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    put_u32(buf, sh_name, le);
    put_u32(buf, sh_type, le);
    put_u64(buf, 0, le);
    put_u64(buf, 0, le);
    put_u64(buf, sh_offset, le);
    put_u64(buf, sh_size, le);
    put_u32(buf, sh_link, le);
    put_u32(buf, 0, le);
    put_u64(buf, sh_addralign, le);
    put_u64(buf, sh_entsize, le);
}

fn seed_full_dynamic_elf(le: bool) -> Vec<u8> {
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_rpath = dynstr.push("/opt/lib");
    let s_tag = dynstr.push("GLIBC_2.36");
    let s_abi = dynstr.push("GLIBC_ABI_DT_RELR");
    let s_sym = dynstr.push("arc4random");
    let s_chk = dynstr.push("__memcpy_chk");
    let s_canary = dynstr.push("__stack_chk_fail");

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, le);
    put_u64(&mut dynamic, u64::from(s_libc), le);
    put_i64(&mut dynamic, 29, le);
    put_u64(&mut dynamic, u64::from(s_rpath), le);
    put_i64(&mut dynamic, 0x6fff_fffb, le);
    put_u64(&mut dynamic, 0x0800_0001, le);
    put_i64(&mut dynamic, 0, le);
    put_u64(&mut dynamic, 0, le);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0, le);
    for (name, bind, vidx) in [
        (s_sym, 2u8, 2u16),
        (s_chk, 1u8, 2u16),
        (s_canary, 1u8, 0u16),
    ] {
        put_u32(&mut dynsym, name, le);
        dynsym.push((bind << 4) | 2);
        dynsym.push(0);
        put_u16(&mut dynsym, 0, le);
        put_u64(&mut dynsym, 0, le);
        put_u64(&mut dynsym, 0, le);
        put_u16(&mut versym, vidx, le);
    }

    let mut verneed = Vec::new();
    put_u16(&mut verneed, 1, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_libc, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 0, le);
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_tag, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 3, le);
    put_u32(&mut verneed, s_abi, le);
    put_u32(&mut verneed, 0, le);

    let mut note = Vec::new();
    put_u32(&mut note, 4, le);
    put_u32(&mut note, 32, le);
    put_u32(&mut note, 5, le);
    note.extend_from_slice(b"GNU\0");
    put_u32(&mut note, 0xc000_0002, le);
    put_u32(&mut note, 4, le);
    put_u32(&mut note, 0x3, le);
    put_u32(&mut note, 0, le);
    put_u32(&mut note, 0xc000_8002, le);
    put_u32(&mut note, 4, le);
    put_u32(&mut note, 0x7, le);
    put_u32(&mut note, 0, le);

    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    let mut elf = vec![0u8; 64 + 4 * 56];
    let interp_off = elf.len() as u64;
    elf.extend_from_slice(interp);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let note_off = elf.len() as u64;
    elf.extend_from_slice(&note);
    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynamic_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);
    let dynsym_off = elf.len() as u64;
    elf.extend_from_slice(&dynsym);
    let versym_off = elf.len() as u64;
    elf.extend_from_slice(&versym);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let verneed_off = elf.len() as u64;
    elf.extend_from_slice(&verneed);

    let shoff = elf.len() as u64;
    push_shdr(&mut elf, le, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut elf,
        le,
        0,
        3,
        dynstr_off,
        dynstr.bytes.len() as u64,
        0,
        1,
        0,
    );
    push_shdr(
        &mut elf,
        le,
        0,
        6,
        dynamic_off,
        dynamic.len() as u64,
        1,
        8,
        16,
    );
    push_shdr(
        &mut elf,
        le,
        0,
        11,
        dynsym_off,
        dynsym.len() as u64,
        1,
        8,
        24,
    );
    push_shdr(
        &mut elf,
        le,
        0,
        0x6fff_ffff,
        versym_off,
        versym.len() as u64,
        3,
        2,
        2,
    );
    push_shdr(
        &mut elf,
        le,
        0,
        0x6fff_fffe,
        verneed_off,
        verneed.len() as u64,
        1,
        8,
        0,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le);
    put_u16(&mut ehdr, 62, le);
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0x1000, le);
    put_u64(&mut ehdr, 64, le);
    put_u64(&mut ehdr, shoff, le);
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 4, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 6, le);
    put_u16(&mut ehdr, 0, le);
    elf[0..64].copy_from_slice(&ehdr);

    let mut write_phdr = |slot: usize, p_type: u32, p_flags: u32, off: u64, filesz: u64| {
        let mut ph = Vec::with_capacity(56);
        put_u32(&mut ph, p_type, le);
        put_u32(&mut ph, p_flags, le);
        put_u64(&mut ph, off, le);
        put_u64(&mut ph, off, le);
        put_u64(&mut ph, off, le);
        put_u64(&mut ph, filesz, le);
        put_u64(&mut ph, filesz, le);
        put_u64(&mut ph, 8, le);
        let start = 64 + slot * 56;
        elf[start..start + 56].copy_from_slice(&ph);
    };
    write_phdr(0, 3, 4, interp_off, interp.len() as u64);
    write_phdr(1, 0x6474_e552, 4, 0, 0);
    write_phdr(2, 0x6474_e551, 6, 0, 0);
    write_phdr(3, 0x6474_e553, 4, note_off, note.len() as u64);
    elf
}

fn seed_stripped_pt_dynamic_elf(use_gnu_hash: bool) -> Vec<u8> {
    let le = true;
    let base_vaddr: u64 = 0x40_0000;
    let mut dynstr = StrTab::new();
    let s_libc = dynstr.push("libc.so.6");
    let s_tag = dynstr.push("GLIBC_2.34");
    let s_sym = dynstr.push("pthread_create");

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0, le);
    put_u32(&mut dynsym, s_sym, le);
    dynsym.push((1 << 4) | 2);
    dynsym.push(0);
    put_u16(&mut dynsym, 0, le);
    put_u64(&mut dynsym, 0, le);
    put_u64(&mut dynsym, 0, le);
    put_u16(&mut versym, 2, le);

    let mut verneed = Vec::new();
    put_u16(&mut verneed, 1, le);
    put_u16(&mut verneed, 1, le);
    put_u32(&mut verneed, s_libc, le);
    put_u32(&mut verneed, 16, le);
    put_u32(&mut verneed, 0, le);
    put_u32(&mut verneed, 0, le);
    put_u16(&mut verneed, 0, le);
    put_u16(&mut verneed, 2, le);
    put_u32(&mut verneed, s_tag, le);
    put_u32(&mut verneed, 0, le);

    let mut hash_tbl = Vec::new();
    if use_gnu_hash {
        put_u32(&mut hash_tbl, 1, le); // nbuckets
        put_u32(&mut hash_tbl, 1, le); // symoffset
        put_u32(&mut hash_tbl, 1, le); // bloom_size
        put_u32(&mut hash_tbl, 0, le); // bloom_shift
        put_u64(&mut hash_tbl, 0, le); // bloom[0]
        put_u32(&mut hash_tbl, 1, le); // bucket[0] = sym 1
        put_u32(&mut hash_tbl, 1, le); // chain[0] end bit set
    } else {
        put_u32(&mut hash_tbl, 1, le); // nbucket
        put_u32(&mut hash_tbl, 2, le); // nchain = 2 syms
        put_u32(&mut hash_tbl, 0, le);
        put_u32(&mut hash_tbl, 0, le);
        put_u32(&mut hash_tbl, 0, le);
    }

    let mut elf = vec![0u8; 64 + 2 * 56];
    let dynstr_off = elf.len() as u64;
    elf.extend_from_slice(&dynstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let dynsym_off = elf.len() as u64;
    elf.extend_from_slice(&dynsym);
    let versym_off = elf.len() as u64;
    elf.extend_from_slice(&versym);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let verneed_off = elf.len() as u64;
    elf.extend_from_slice(&verneed);
    let hash_off = elf.len() as u64;
    elf.extend_from_slice(&hash_tbl);

    let mut dynamic = Vec::new();
    put_i64(&mut dynamic, 1, le);
    put_u64(&mut dynamic, u64::from(s_libc), le);
    put_i64(&mut dynamic, 5, le); // DT_STRTAB
    put_u64(&mut dynamic, base_vaddr + dynstr_off, le);
    put_i64(&mut dynamic, 10, le); // DT_STRSZ
    put_u64(&mut dynamic, dynstr.bytes.len() as u64, le);
    put_i64(&mut dynamic, 6, le); // DT_SYMTAB
    put_u64(&mut dynamic, base_vaddr + dynsym_off, le);
    put_i64(&mut dynamic, 11, le); // DT_SYMENT
    put_u64(&mut dynamic, 24, le);
    put_i64(&mut dynamic, if use_gnu_hash { 0x6fff_fef5 } else { 4 }, le);
    put_u64(&mut dynamic, base_vaddr + hash_off, le);
    put_i64(&mut dynamic, 0x6fff_fff0, le); // DT_VERSYM
    put_u64(&mut dynamic, base_vaddr + versym_off, le);
    put_i64(&mut dynamic, 0x6fff_fffe, le); // DT_VERNEED
    put_u64(&mut dynamic, base_vaddr + verneed_off, le);
    put_i64(&mut dynamic, 0x6fff_ffff, le); // DT_VERNEEDNUM
    put_u64(&mut dynamic, 1, le);
    put_i64(&mut dynamic, 0, le);
    put_u64(&mut dynamic, 0, le);

    let dyn_off = elf.len() as u64;
    elf.extend_from_slice(&dynamic);
    let total_len = elf.len() as u64;

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le);
    put_u16(&mut ehdr, 62, le);
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, base_vaddr, le);
    put_u64(&mut ehdr, 64, le);
    put_u64(&mut ehdr, 0, le); // e_shoff == 0 (stripped!)
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 2, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 0, le);
    elf[0..64].copy_from_slice(&ehdr);

    let mut ph_load = Vec::with_capacity(56);
    put_u32(&mut ph_load, 1, le); // PT_LOAD
    put_u32(&mut ph_load, 5, le);
    put_u64(&mut ph_load, 0, le);
    put_u64(&mut ph_load, base_vaddr, le);
    put_u64(&mut ph_load, base_vaddr, le);
    put_u64(&mut ph_load, total_len, le);
    put_u64(&mut ph_load, total_len, le);
    put_u64(&mut ph_load, 0x1000, le);
    elf[64..120].copy_from_slice(&ph_load);

    let mut ph_dyn = Vec::with_capacity(56);
    put_u32(&mut ph_dyn, 2, le); // PT_DYNAMIC
    put_u32(&mut ph_dyn, 6, le);
    put_u64(&mut ph_dyn, dyn_off, le);
    put_u64(&mut ph_dyn, base_vaddr + dyn_off, le);
    put_u64(&mut ph_dyn, base_vaddr + dyn_off, le);
    put_u64(&mut ph_dyn, dynamic.len() as u64, le);
    put_u64(&mut ph_dyn, dynamic.len() as u64, le);
    put_u64(&mut ph_dyn, 8, le);
    elf[120..176].copy_from_slice(&ph_dyn);

    elf
}

fn seed_et_rel_note_elf() -> Vec<u8> {
    let le = true;
    let mut shstr = StrTab::new();
    let n_shstr = shstr.push(".shstrtab");
    let n_prop = shstr.push(".note.gnu.property");

    let mut note = Vec::new();
    put_u32(&mut note, 4, le);
    put_u32(&mut note, 16, le);
    put_u32(&mut note, 5, le);
    note.extend_from_slice(b"GNU\0");
    put_u32(&mut note, 0xc000_0000, le);
    put_u32(&mut note, 4, le);
    put_u32(&mut note, 0x3, le);
    put_u32(&mut note, 0, le);

    let mut elf = vec![0u8; 64];
    let shstr_off = elf.len() as u64;
    elf.extend_from_slice(&shstr.bytes);
    while elf.len() % 8 != 0 {
        elf.push(0);
    }
    let note_off = elf.len() as u64;
    elf.extend_from_slice(&note);

    let shoff = elf.len() as u64;
    push_shdr(&mut elf, le, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut elf,
        le,
        n_shstr,
        3,
        shstr_off,
        shstr.bytes.len() as u64,
        0,
        1,
        0,
    );
    push_shdr(
        &mut elf,
        le,
        n_prop,
        7,
        note_off,
        note.len() as u64,
        0,
        8,
        0,
    );

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 1, le); // ET_REL
    put_u16(&mut ehdr, 183, le); // aarch64
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0, le);
    put_u64(&mut ehdr, 0, le);
    put_u64(&mut ehdr, shoff, le);
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 3, le);
    put_u16(&mut ehdr, 1, le);
    elf[0..64].copy_from_slice(&ehdr);
    elf
}

fn seed_minimal_static_elf() -> Vec<u8> {
    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 2, true);
    put_u16(&mut ehdr, 62, true);
    put_u32(&mut ehdr, 1, true);
    put_u64(&mut ehdr, 0x40_1000, true);
    put_u64(&mut ehdr, 0, true);
    put_u64(&mut ehdr, 0, true);
    put_u32(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 56, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 64, true);
    put_u16(&mut ehdr, 0, true);
    put_u16(&mut ehdr, 0, true);
    ehdr
}

fn mutate_elf(seed: &[u8], rng: &mut XorShift64) -> Vec<u8> {
    const INTERESTING_U32: [u32; 8] = [0, 1, 4, 8, 0x8000, 0xffff, 0x7fff_ffff, u32::MAX];
    let mut buf = seed.to_vec();
    let ops = 1 + rng.next_usize(4);
    for _ in 0..ops {
        if buf.is_empty() {
            break;
        }
        match rng.next_usize(6) {
            0 => {
                // Single-byte flip (keep ELF magic intact most of the time to reach deep parser paths)
                let start = if buf.len() > 6 && rng.next_usize(5) != 0 {
                    6
                } else {
                    0
                };
                let idx = start + rng.next_usize(buf.len() - start);
                buf[idx] ^= 1u8 << (rng.next_usize(8) as u8);
            }
            1 => {
                // Overwrite u16/u32 with interesting boundary value
                if buf.len() >= 10 {
                    let pos = 6 + rng.next_usize(buf.len() - 9);
                    let val = INTERESTING_U32[rng.next_usize(INTERESTING_U32.len())];
                    let bytes = if rng.next_usize(2) == 0 {
                        val.to_le_bytes()
                    } else {
                        val.to_be_bytes()
                    };
                    buf[pos..pos + 4].copy_from_slice(&bytes);
                }
            }
            2 => {
                // Overwrite u64 with huge/zero/boundary value to test checked arithmetic and bounds
                if buf.len() >= 16 {
                    let pos = 6 + rng.next_usize(buf.len() - 15);
                    let val = match rng.next_usize(4) {
                        0 => 0u64,
                        1 => u64::MAX,
                        2 => 1u64 << 48,
                        _ => rng.next_u64() & 0xffff,
                    };
                    buf[pos..pos + 8].copy_from_slice(&val.to_le_bytes());
                }
            }
            3 => {
                // Truncate buffer to a random shorter length
                let new_len = rng.next_usize(buf.len());
                buf.truncate(new_len);
            }
            4 => {
                // Append up to 32 random bytes
                let extra = 1 + rng.next_usize(32);
                for _ in 0..extra {
                    buf.push(rng.next_u8());
                }
            }
            _ => {
                // Random byte overwrite
                let pos = rng.next_usize(buf.len());
                buf[pos] = rng.next_u8();
            }
        }
    }
    buf
}

#[test]
fn deterministic_elf64_fuzz_stress_corpus_never_panics_or_ooms() {
    let seeds = [
        seed_full_dynamic_elf(true),
        seed_full_dynamic_elf(false),
        seed_stripped_pt_dynamic_elf(false),
        seed_stripped_pt_dynamic_elf(true),
        seed_et_rel_note_elf(),
        seed_minimal_static_elf(),
    ];

    // All seeds must parse cleanly before mutation.
    for (idx, seed) in seeds.iter().enumerate() {
        assert!(
            analyze_bytes(seed).is_ok(),
            "seed {idx} failed baseline parse"
        );
    }

    // 1. Explicit extreme boundary/allocation stress cases (must error quickly with zero OOM).
    let mut extreme_cases: Vec<Vec<u8>> = Vec::new();
    for mut base in [
        seed_full_dynamic_elf(true),
        seed_stripped_pt_dynamic_elf(true),
    ] {
        // Huge e_shoff / e_phoff / e_phnum / e_shnum
        let mut h1 = base.clone();
        h1[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        extreme_cases.push(h1);

        let mut h2 = base.clone();
        h2[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        extreme_cases.push(h2);

        let mut h3 = base.clone();
        h3[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        extreme_cases.push(h3);

        let mut h4 = base.clone();
        h4[60..62].copy_from_slice(&0xffffu16.to_le_bytes());
        extreme_cases.push(h4);

        // Toggle endianness on an otherwise valid LE ELF64
        base[5] = 2;
        extreme_cases.push(base);
    }
    for buf in &extreme_cases {
        let _ = analyze_bytes(buf);
    }

    // 2. 5,200 deterministic mutated + random ELF64 buffers
    let mut rng = XorShift64::new(0x0b1c_0bad_cafe_f00d);
    let mut parsed_ok = 0usize;
    let mut parsed_err = 0usize;

    for iter in 0..5_200usize {
        let buf = if iter % 10 == 9 {
            // Pure random payload prefixed with ELF64 LE or BE magic
            let len = 8 + rng.next_usize(384);
            let mut raw = vec![0u8; len];
            raw[0..5].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2]);
            raw[5] = if rng.next_usize(2) == 0 { 1 } else { 2 };
            for byte in raw.iter_mut().skip(6) {
                *byte = rng.next_u8();
            }
            raw
        } else {
            let seed = &seeds[iter % seeds.len()];
            mutate_elf(seed, &mut rng)
        };

        match analyze_bytes(&buf) {
            Ok(_) => parsed_ok += 1,
            Err(_) => parsed_err += 1,
        }
    }
    assert_eq!(parsed_ok + parsed_err, 5_200);
    assert!(parsed_ok > 0 && parsed_err > 0);

    // 3. Cross-check streaming analyze_file parity on a deterministic sample of mutated buffers
    let dir = std::env::temp_dir().join(format!("bincompat_fuzz_io_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let sample_path = dir.join("sample.elf");
    for iter in 0..64usize {
        let seed = &seeds[iter % seeds.len()];
        let buf = mutate_elf(seed, &mut rng);
        fs::write(&sample_path, &buf).unwrap();
        let mem_res = analyze_bytes(&buf);
        let file_res = analyze_file(&sample_path);
        assert_eq!(mem_res.is_ok(), file_res.is_ok());
        if let (Ok(a), Ok(b)) = (mem_res, file_res) {
            assert_eq!(a, b);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deterministic_toml_config_fuzz_stress_corpus_never_panics() {
    let seeds = [
        "\
target = \"rhel-8\"
max_glibc = \"2.31\"
max_glibcxx = \"3.4.28\"
max_cxxabi = \"1.3.11\"
max_x86_isa = \"v2\"
forbid_rpath = true
forbid_textrel = true
require_pie = true
require_relro = \"full\"
require_nx = true
require_canary = true
require_fortify = false
require_cet = true
require_bti = true
require_pac = false
require_hardening = true
ignore_weak_symbols = true
forbid_abi_tags = [\"GLIBC_ABI_DT_RELR\"]
forbid_needed = [\"libssl.so.1.1\", 'libcrypto.so.1.1']
allow_needed = [\"libc.so.6\"]
allow_symbols = [\"arc4random@GLIBC_2.36\", \"pthread_*\"]
exclude = [\"*.debug\", \"**/build/**\"]

[max_versions]
GCC = \"4.2.0\"
\"CXXABI\" = \"1.3.12\"
",
        "\u{feff}target = \"alpine\"\nrequire_relro = \"none\"\nforbid_needed = [\n  # comment\n]\n",
        "max_glibc = \"2.28\" # inline\nallow_symbols = [\n  \"foo\",\n  \"bar@GLIBC_2.34\",\n]\n",
    ];

    for seed in &seeds {
        let cfg = parse_policy_config(seed).expect("TOML seed must parse cleanly");
        let mut p = Policy::default();
        cfg.apply_to_policy(&mut p, true).unwrap();
    }

    const TOKENS: [&str; 16] = [
        "\"",
        "'",
        "[",
        "]",
        "=",
        ",",
        "#",
        "\\",
        "\n",
        "\r\n",
        "true",
        "false",
        "@",
        "\"\"",
        "[max_versions]",
        "999999999999999999999",
    ];

    let mut rng = XorShift64::new(0x5eed_cafe_1234_5678);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for iter in 0..2_200usize {
        let mutated = if iter % 8 == 7 {
            // Synthesize random token soup
            let count = 1 + rng.next_usize(24);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(TOKENS[rng.next_usize(TOKENS.len())]);
                if rng.next_usize(3) == 0 {
                    s.push(' ');
                }
            }
            s
        } else {
            let mut chars: Vec<char> = seeds[iter % seeds.len()].chars().collect();
            let ops = 1 + rng.next_usize(5);
            for _ in 0..ops {
                if chars.is_empty() {
                    break;
                }
                match rng.next_usize(4) {
                    0 => {
                        let idx = rng.next_usize(chars.len());
                        chars[idx] = (32 + rng.next_usize(95)) as u8 as char;
                    }
                    1 => {
                        let idx = rng.next_usize(chars.len());
                        let tok = TOKENS[rng.next_usize(TOKENS.len())];
                        let tail = chars.split_off(idx);
                        chars.extend(tok.chars());
                        chars.extend(tail);
                    }
                    2 => {
                        let new_len = rng.next_usize(chars.len());
                        chars.truncate(new_len);
                    }
                    _ => {
                        let idx = rng.next_usize(chars.len());
                        chars.remove(idx);
                    }
                }
            }
            chars.into_iter().collect()
        };

        match parse_policy_config(&mutated) {
            Ok(cfg) => {
                let mut policy = Policy::default();
                let _ = cfg.apply_to_policy(&mut policy, true);
                ok_count += 1;
            }
            Err(_) => {
                err_count += 1;
            }
        }
    }

    assert_eq!(ok_count + err_count, 2_200);
    assert!(err_count > 0);
}

#[test]
fn deterministic_json_snapshot_fuzz_stress_corpus_never_panics() {
    let seeds = [
        r#"{
  "path": "build/app",
  "elf_type": "ET_DYN",
  "machine": "x86-64",
  "endianness": "ELF64-LE",
  "is_dynamic": true,
  "has_textrel": false,
  "has_dt_relr": true,
  "interpreter": "/lib64/ld-linux-x86-64.so.2",
  "soname": null,
  "rpath": null,
  "runpath": "$ORIGIN/../lib",
  "needed": ["libc.so.6", "libm.so.6"],
  "hardening": {
    "pie": "pie",
    "relro": "full",
    "nx": "enabled",
    "stack_canary": true
  },
  "has_fortify_symbols": true,
  "fortified_symbols": ["__memcpy_chk"],
  "gnu_properties": {
    "cet_ibt": true,
    "cet_shstk": true,
    "aarch64_bti": false,
    "aarch64_pac": false,
    "x86_isa_level": 2,
    "x86_isa_needed": 3
  },
  "max_versions": {
    "GLIBC": "2.34"
  },
  "abi_tags": [
    {"library": "libc.so.6", "tag": "GLIBC_ABI_DT_RELR"}
  ],
  "requirements": [
    {
      "library": "libc.so.6",
      "raw_tag": "GLIBC_2.34",
      "symbols": [
        {"name": "pthread_create", "weak": false, "hidden": false}
      ]
    },
    {
      "library": "libc.so.6",
      "raw_tag": "GLIBC_ABI_DT_RELR",
      "symbols": []
    }
  ]
}"#,
        r#"{
  "summary": {"total": 1, "skipped_non_elf": 2, "excluded": 1},
  "results": [
    {
      "path": "bin/alpha",
      "elf_type": "ET_DYN",
      "machine": "AArch64",
      "is_dynamic": true,
      "needed": ["libc.so.6"],
      "hardening": {
        "pie": "pie",
        "relro": "partial",
        "nx": "disabled",
        "stack_canary": false
      },
      "max_versions": {"GLIBC": "2.28"},
      "abi_tags": [],
      "requirements": []
    }
  ]
}"#,
        r#"[{"path":"only.elf","elf_type":"ET_EXEC","machine":"x86-64","needed":["libc.so.6"],"max_versions":{"GLIBC":"2.17"}}]"#,
    ];

    for (idx, seed) in seeds.iter().enumerate() {
        assert!(
            parse_scan_snapshot(seed).is_ok(),
            "JSON snapshot seed {idx} must parse cleanly"
        );
    }

    // Explicit deep-nesting, invalid surrogate, and huge-number edge cases must error cleanly.
    let deep_objects = format!(
        "{}{}",
        "{\"a\":".repeat(200),
        "1".to_string() + &"}".repeat(200)
    );
    let deep_arrays = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let edge_cases = [
        deep_objects.as_str(),
        deep_arrays.as_str(),
        "",
        "   \n\t ",
        "null",
        "123",
        "[]",
        "{}",
        r#"{"path":"a","elf":{"machine":"x86_64"},"bad":"\uD800"}"#,
        r#"{"path":"a","elf":{"machine":"x86_64"},"bad":"\uD800\u0041"}"#,
        r#"{"path":"a","elf":{"machine":"x86_64"},"bad":"\uDC00"}"#,
        r#"{"path":"a","elf":{"machine":"x86_64"},"bad":"\uZZZZ"}"#,
        r#"{"path":"a\uD83D\uDE00","elf":{"machine":"x86_64","x86_isa_level":"v999999999999999999999"}}"#,
        r#"{"results":"not-an-array"}"#,
        r#"{"results":[123]}"#,
        r#"{"path":"a","elf":{"machine":"x86_64"},"max_versions":{"GLIBC":"not-a-ver"}}"#,
        r#"{"path":"a","elf":{"machine":"x86_64"},"requirements":[{"library":"libc.so.6","tag":"GLIBC_2.34","symbols":[{"name":"f"}]}]} trailing"#,
    ];
    for case in &edge_cases {
        let _ = parse_scan_snapshot(case);
    }

    const TOKENS: [&str; 20] = [
        "{",
        "}",
        "[",
        "]",
        ":",
        ",",
        "\"",
        "\\",
        "true",
        "false",
        "null",
        "0",
        "-1e999",
        "\"\\uD800\"",
        "\"\\u0000\"",
        "\"elf\"",
        "\"results\"",
        "\"max_versions\"",
        "\"requirements\"",
        "\n",
    ];

    let mut rng = XorShift64::new(0xface_b00c_9876_5432);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for iter in 0..2_200usize {
        let mutated = if iter % 8 == 7 {
            let count = 1 + rng.next_usize(32);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(TOKENS[rng.next_usize(TOKENS.len())]);
                if rng.next_usize(3) == 0 {
                    s.push(' ');
                }
            }
            s
        } else {
            let mut chars: Vec<char> = seeds[iter % seeds.len()].chars().collect();
            let ops = 1 + rng.next_usize(6);
            for _ in 0..ops {
                if chars.is_empty() {
                    break;
                }
                match rng.next_usize(4) {
                    0 => {
                        let idx = rng.next_usize(chars.len());
                        chars[idx] = (32 + rng.next_usize(95)) as u8 as char;
                    }
                    1 => {
                        let idx = rng.next_usize(chars.len());
                        let tok = TOKENS[rng.next_usize(TOKENS.len())];
                        let tail = chars.split_off(idx);
                        chars.extend(tok.chars());
                        chars.extend(tail);
                    }
                    2 => {
                        let new_len = rng.next_usize(chars.len());
                        chars.truncate(new_len);
                    }
                    _ => {
                        let idx = rng.next_usize(chars.len());
                        chars.remove(idx);
                    }
                }
            }
            chars.into_iter().collect()
        };

        match parse_scan_snapshot(&mutated) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }

    assert_eq!(ok_count + err_count, 2_200);
    assert!(err_count > 0);
}

fn seed_verdef_dso(le: bool, strip_sections: bool) -> (Vec<u8>, usize) {
    let mut dynstr = StrTab::new();
    let s_soname = dynstr.push("libfuzz.so.1");
    let s_v1 = dynstr.push("FUZZ_1.0");
    let s_v2 = dynstr.push("FUZZ_2.0");
    let s_sym1 = dynstr.push("fuzz_a");
    let s_sym2 = dynstr.push("fuzz_b");

    // 3 verdef entries: BASE (28 bytes), FUZZ_1.0 (28 bytes), FUZZ_2.0 -> FUZZ_1.0 (36 bytes)
    let mut verdef = Vec::new();
    // [1] BASE
    put_u16(&mut verdef, 1, le);
    put_u16(&mut verdef, 1, le); // VER_FLG_BASE
    put_u16(&mut verdef, 1, le);
    put_u16(&mut verdef, 1, le);
    put_u32(&mut verdef, 0x1111, le);
    put_u32(&mut verdef, 20, le);
    put_u32(&mut verdef, 28, le);
    put_u32(&mut verdef, s_soname, le);
    put_u32(&mut verdef, 0, le);
    // [2] FUZZ_1.0
    put_u16(&mut verdef, 1, le);
    put_u16(&mut verdef, 0, le);
    put_u16(&mut verdef, 2, le);
    put_u16(&mut verdef, 1, le);
    put_u32(&mut verdef, 0x2222, le);
    put_u32(&mut verdef, 20, le);
    put_u32(&mut verdef, 28, le);
    put_u32(&mut verdef, s_v1, le);
    put_u32(&mut verdef, 0, le);
    // [3] FUZZ_2.0 -> FUZZ_1.0
    put_u16(&mut verdef, 1, le);
    put_u16(&mut verdef, 0, le);
    put_u16(&mut verdef, 3, le);
    put_u16(&mut verdef, 2, le);
    put_u32(&mut verdef, 0x3333, le);
    put_u32(&mut verdef, 20, le);
    put_u32(&mut verdef, 0, le);
    put_u32(&mut verdef, s_v2, le);
    put_u32(&mut verdef, 8, le);
    put_u32(&mut verdef, s_v1, le);
    put_u32(&mut verdef, 0, le);

    let mut dynsym = Vec::new();
    let mut versym = Vec::new();
    dynsym.extend_from_slice(&[0u8; 24]);
    put_u16(&mut versym, 0, le);
    for (name_off, vidx) in [(s_sym1, 2u16), (s_sym2, 3u16)] {
        put_u32(&mut dynsym, name_off, le);
        dynsym.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        dynsym.push(0); // STV_DEFAULT
        put_u16(&mut dynsym, 1, le);
        put_u64(&mut dynsym, 0x1000, le);
        put_u64(&mut dynsym, 32, le);
        put_u16(&mut versym, vidx, le);
    }

    let mut hash = Vec::new();
    put_u32(&mut hash, 1, le);
    put_u32(&mut hash, 3, le);
    for _ in 0..4 {
        put_u32(&mut hash, 0, le);
    }

    let phoff = 64usize;
    let payload_start = 64 + 2 * 56;
    let mut body = vec![0u8; payload_start];
    let dynstr_off = body.len();
    body.extend_from_slice(&dynstr.bytes);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let dynsym_off = body.len();
    body.extend_from_slice(&dynsym);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let versym_off = body.len();
    body.extend_from_slice(&versym);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let verdef_off = body.len();
    body.extend_from_slice(&verdef);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let hash_off = body.len();
    body.extend_from_slice(&hash);
    while body.len() % 8 != 0 {
        body.push(0);
    }

    let mut dynamic = Vec::new();
    for (tag, val) in [
        (14i64, u64::from(s_soname)),
        (5, dynstr_off as u64),
        (10, dynstr.bytes.len() as u64),
        (6, dynsym_off as u64),
        (11, 24),
        (4, hash_off as u64),
        (0x6fff_fff0, versym_off as u64),
        (0x6fff_fffc, verdef_off as u64),
        (0x6fff_fffd, 3),
        (0, 0),
    ] {
        put_i64(&mut dynamic, tag, le);
        put_u64(&mut dynamic, val, le);
    }
    let dynamic_off = body.len();
    body.extend_from_slice(&dynamic);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let load_end = body.len();

    let (shoff, shnum) = if strip_sections {
        (0u64, 0u16)
    } else {
        let sh_table_off = body.len() as u64;
        push_shdr(&mut body, le, 0, 0, 0, 0, 0, 0, 0);
        push_shdr(
            &mut body,
            le,
            0,
            3,
            dynstr_off as u64,
            dynstr.bytes.len() as u64,
            0,
            1,
            0,
        );
        push_shdr(
            &mut body,
            le,
            0,
            11,
            dynsym_off as u64,
            dynsym.len() as u64,
            1,
            8,
            24,
        );
        push_shdr(
            &mut body,
            le,
            0,
            0x6fff_ffff,
            versym_off as u64,
            versym.len() as u64,
            2,
            2,
            2,
        );
        push_shdr(
            &mut body,
            le,
            0,
            0x6fff_fffd,
            verdef_off as u64,
            verdef.len() as u64,
            1,
            8,
            0,
        );
        push_shdr(
            &mut body,
            le,
            0,
            6,
            dynamic_off as u64,
            dynamic.len() as u64,
            1,
            8,
            16,
        );
        (sh_table_off, 6u16)
    };

    let mut ehdr = Vec::with_capacity(64);
    ehdr.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }, 1, 0]);
    ehdr.extend_from_slice(&[0u8; 8]);
    put_u16(&mut ehdr, 3, le);
    put_u16(&mut ehdr, 62, le);
    put_u32(&mut ehdr, 1, le);
    put_u64(&mut ehdr, 0, le);
    put_u64(&mut ehdr, phoff as u64, le);
    put_u64(&mut ehdr, shoff, le);
    put_u32(&mut ehdr, 0, le);
    put_u16(&mut ehdr, 64, le);
    put_u16(&mut ehdr, 56, le);
    put_u16(&mut ehdr, 2, le);
    put_u16(&mut ehdr, if strip_sections { 0 } else { 64 }, le);
    put_u16(&mut ehdr, shnum, le);
    put_u16(&mut ehdr, 0, le);
    body[0..64].copy_from_slice(&ehdr);

    let mut phdrs = Vec::new();
    for (ty, flags, off, sz) in [
        (1u32, 5u32, 0u64, load_end as u64),
        (2u32, 6u32, dynamic_off as u64, dynamic.len() as u64),
    ] {
        put_u32(&mut phdrs, ty, le);
        put_u32(&mut phdrs, flags, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, off, le);
        put_u64(&mut phdrs, sz, le);
        put_u64(&mut phdrs, sz, le);
        put_u64(&mut phdrs, 0x1000, le);
    }
    body[phoff..phoff + phdrs.len()].copy_from_slice(&phdrs);

    (body, verdef_off)
}

#[test]
fn deterministic_verdef_fuzz_stress_corpus_never_panics() {
    let (seed_sec_le, vd_off_le) = seed_verdef_dso(true, false);
    let (seed_strip_le, _) = seed_verdef_dso(true, true);
    let (seed_sec_be, _) = seed_verdef_dso(false, false);
    let (seed_strip_be, _) = seed_verdef_dso(false, true);

    // Sanity check all 4 seeds parse cleanly
    for seed in [&seed_sec_le, &seed_strip_le, &seed_sec_be, &seed_strip_be] {
        let parsed = analyze_bytes(seed).unwrap();
        assert_eq!(parsed.verdefs.len(), 3);
        assert_eq!(parsed.exported_symbols.len(), 2);
    }

    // Explicit corrupt DT_VERDEF cases must return Err cleanly (never hang or panic):
    // 1. Unsupported vd_version != 1
    let mut bad_ver = seed_sec_le.clone();
    bad_ver[vd_off_le..vd_off_le + 2].copy_from_slice(&2u16.to_le_bytes());
    assert!(analyze_bytes(&bad_ver).is_err());

    // 2. vd_cnt == 0
    let mut zero_cnt = seed_sec_le.clone();
    zero_cnt[vd_off_le + 6..vd_off_le + 8].copy_from_slice(&0u16.to_le_bytes());
    assert!(analyze_bytes(&zero_cnt).is_err());

    // 3. Duplicate vd_ndx (entry 2 given index 1)
    let mut dup_ndx = seed_sec_le.clone();
    dup_ndx[vd_off_le + 28 + 4..vd_off_le + 28 + 6].copy_from_slice(&1u16.to_le_bytes());
    assert!(analyze_bytes(&dup_ndx).is_err());

    // 4. Cyclic vd_next pointing backward to entry 0
    let mut cyclic_vd = seed_sec_le.clone();
    let back_step = (-28i32) as u32;
    cyclic_vd[vd_off_le + 28 + 16..vd_off_le + 28 + 20].copy_from_slice(&back_step.to_le_bytes());
    assert!(analyze_bytes(&cyclic_vd).is_err());

    // 5. Cyclic vda_next in entry 3 (vd_cnt = 2, second aux points back -8 bytes)
    let mut cyclic_vda = seed_sec_le.clone();
    let entry3 = vd_off_le + 56;
    let back_aux = (-8i32) as u32;
    cyclic_vda[entry3 + 20 + 4..entry3 + 20 + 8].copy_from_slice(&0u32.to_le_bytes()); // vda_next == 0 with more cnt
    assert!(analyze_bytes(&cyclic_vda).is_err());
    let mut cyclic_vda_loop = seed_sec_le.clone();
    cyclic_vda_loop[entry3 + 20 + 4..entry3 + 20 + 8].copy_from_slice(&back_aux.to_le_bytes());
    assert!(analyze_bytes(&cyclic_vda_loop).is_err());

    // 6. Deterministic 1,600-case mutation + truncation stress corpus over sectioned and stripped DSO seeds
    let seeds = [seed_sec_le, seed_strip_le, seed_sec_be, seed_strip_be];
    let mut rng = XorShift64::new(0x7e4d_ef00_c0de_2026);
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for iter in 0..1_600usize {
        let mut buf = seeds[iter % seeds.len()].clone();
        match iter % 5 {
            0 => {
                // Truncate at arbitrary offset
                let cut = rng.next_usize(buf.len());
                buf.truncate(cut);
            }
            1 => {
                // Mutate bytes specifically inside the verdef / dynamic region
                let start = vd_off_le.min(buf.len().saturating_sub(1));
                let span = buf.len().saturating_sub(start).max(1);
                for _ in 0..(1 + rng.next_usize(10)) {
                    let pos = start + rng.next_usize(span);
                    if pos < buf.len() {
                        buf[pos] = rng.next_u8();
                    }
                }
            }
            2 => {
                // Inject extreme u32 offsets (0xffff_ffff, 0x8000_0000, 0x0000_0000) into verdef bytes
                let patterns = [
                    0u32,
                    1,
                    20,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_fffe,
                    0xffff_ffff,
                ];
                for _ in 0..3 {
                    if buf.len() >= 68 {
                        let pos = 64 + rng.next_usize(buf.len() - 68);
                        let pat = patterns[rng.next_usize(patterns.len())].to_le_bytes();
                        buf[pos..pos + 4].copy_from_slice(&pat);
                    }
                }
            }
            _ => {
                // General random byte flips across the binary
                for _ in 0..(1 + rng.next_usize(12)) {
                    let pos = rng.next_usize(buf.len());
                    buf[pos] ^= 1u8 << (rng.next_usize(8));
                }
            }
        }
        match analyze_bytes(&buf) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }

    assert_eq!(ok_count + err_count, 1_600);
    assert!(err_count > 0);
}

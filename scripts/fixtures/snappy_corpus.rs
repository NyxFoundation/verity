//! Deterministic varied receive workloads; synthetic SSZ shapes are not vectors.
use std::collections::HashSet;
use std::path::Path;

pub struct Case {
    pub name: String,
    pub blocks: Vec<Vec<u8>>,
}

fn next(seed: &mut u64) -> u8 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed as u8
}

fn windows(bytes: &[u8], size: usize) -> Vec<Vec<u8>> {
    (0..64)
        .map(|i| {
            let start = i * (bytes.len() - size) / 63;
            bytes[start..start + size].to_vec()
        })
        .collect()
}

fn synthetic(size: usize, kind: &str, seed: &mut u64, block: u8) -> Vec<u8> {
    let stride = match kind {
        "signed-block" => 256,
        "vote" => 144,
        "column-46k" => 160,
        _ => 1,
    };
    (0..size)
        .map(|i| {
            let byte = next(seed);
            match kind {
                "random" => byte,
                "repeat7" => block.wrapping_add((i % 7) as u8),
                _ => match i % stride {
                    0..=7 => {
                        if i % stride < 3 {
                            byte
                        } else {
                            0
                        }
                    }
                    8..=135 => byte, // opaque root followed by 96-byte signature
                    _ => {
                        if i % 8 < 2 {
                            byte % 16
                        } else {
                            0
                        }
                    }
                },
            }
        })
        .collect()
}

pub fn cases() -> Vec<Case> {
    let source = std::env::var("SNAPPY_CORPUS_DIR")
        .expect("set SNAPPY_CORPUS_DIR to the hash-verified receive benchmark corpus");
    let mut cases = Vec::new();
    for name in ["alice29.txt", "urls.10K"] {
        let bytes = std::fs::read(Path::new(&source).join(name)).unwrap();
        for size in [4096, 65536] {
            cases.push(Case {
                name: name.into(),
                blocks: windows(&bytes, size),
            });
        }
    }
    let mut seed = 0x1234_5678_9abc_def0;
    for (kind, size) in [
        ("signed-block", 65536),
        ("signed-block", 2 * 1024 * 1024),
        ("vote", 256),
        ("column-46k", 46 * 1024),
        ("random", 80),
        ("random", 4096),
        ("random", 65536),
        ("random", 2 * 1024 * 1024),
        ("repeat7", 65536),
        ("repeat7", 2 * 1024 * 1024),
    ] {
        let blocks = (0..64)
            .map(|i| synthetic(size, kind, &mut seed, i))
            .collect();
        cases.push(Case {
            name: kind.into(),
            blocks,
        });
    }
    for case in &cases {
        assert_eq!(case.blocks.iter().collect::<HashSet<_>>().len(), 64);
    }
    cases
}

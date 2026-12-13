//! What the reference test runners share: finding the cases, and reading their files.
//!
//! Set `VERITY_PQ_REFTESTS` to a reference test tree, the directory that holds
//! `<preset>/<fork>/<runner>/`; without it every runner passes without checking anything. The
//! preset is the one this build was compiled with.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

use verity_crypto::{AsmBls, Bls, LeanXmss, StubBls, StubXmss, Xmss};
use verity_types::{
    Config,
    preset::PRESET_BASE,
    ssz::{Ssz, decode},
};

/// The prefix of the error a runner returns for a case it cannot run.
pub const SKIP: &str = "SKIP: ";

/// One case directory.
pub struct Case {
    pub path: PathBuf,
    /// `handler/suite/case`.
    pub name: String,
    pub handler: String,
}

impl Case {
    pub fn has(&self, file: &str) -> bool {
        self.path.join(file).exists()
    }

    /// `<name>.ssz_snappy`, decompressed.
    pub fn bytes(&self, name: &str) -> Result<Vec<u8>, String> {
        let path = self.path.join(format!("{name}.ssz_snappy"));
        let compressed = fs::read(&path).map_err(|e| format!("{name}: {e}"))?;
        snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .map_err(|e| format!("{name}: snappy: {e}"))
    }

    /// `<name>.ssz_snappy`, decoded.
    pub fn ssz<T: Ssz>(&self, name: &str) -> Result<T, String> {
        decode(&self.bytes(name)?).map_err(|e| format!("{name}: decode: {e}"))
    }

    /// `<name>.ssz_snappy` if the case has one.
    pub fn ssz_opt<T: Ssz>(&self, name: &str) -> Result<Option<T>, String> {
        if self.has(&format!("{name}.ssz_snappy")) {
            self.ssz(name).map(Some)
        } else {
            Ok(None)
        }
    }

    /// `meta.yaml`, a flat mapping, as text values. Empty when the case has none.
    pub fn meta(&self) -> BTreeMap<String, String> {
        let text = fs::read_to_string(self.path.join("meta.yaml")).unwrap_or_default();
        text.replace(['{', '}'], "")
            .split([',', '\n'])
            .filter_map(|pair| pair.split_once(':'))
            .map(|(key, value)| {
                (
                    key.trim().to_owned(),
                    value.trim().trim_matches('\'').to_owned(),
                )
            })
            .collect()
    }

    pub fn meta_u64(&self, key: &str) -> Option<u64> {
        self.meta().get(key).and_then(|value| value.parse().ok())
    }

    /// The case's `config.yaml` over the preset's configuration.
    pub fn config(&self) -> Result<Config, String> {
        match fs::read_to_string(self.path.join("config.yaml")) {
            Ok(yaml) => Config::preset().with_yaml(&yaml).map_err(|e| e.to_string()),
            Err(_) => Ok(Config::preset()),
        }
    }

    /// The signature scheme the case was generated for: `bls_setting: 2` means signing was
    /// switched off and the vectors carry placeholders; anything else carries real signatures.
    pub fn xmss(&self) -> &'static dyn Xmss {
        if self.meta_u64("bls_setting") == Some(2) {
            &StubXmss
        } else {
            &LeanXmss
        }
    }

    /// `bls` for the case, by the same `bls_setting`.
    pub fn bls(&self) -> &'static dyn Bls {
        if self.meta_u64("bls_setting") == Some(2) {
            &StubBls
        } else {
            &AsmBls
        }
    }
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<_> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Every case of `runner`, or `None` when no reference tests are configured.
pub fn cases(runner: &str) -> Option<Vec<Case>> {
    cases_of("pq", runner)
}

/// Every case of `runner` of `fork`, or `None` when no reference tests are configured.
pub fn cases_of(fork: &str, runner: &str) -> Option<Vec<Case>> {
    let root = PathBuf::from(env::var_os("VERITY_PQ_REFTESTS")?);
    let runner_dir = root.join(PRESET_BASE).join(fork).join(runner);
    assert!(
        runner_dir.is_dir(),
        "{} has no {PRESET_BASE}/{fork}/{runner}",
        root.display()
    );
    let only = env::var("VERITY_REFTEST_CASE").ok();
    let mut out = Vec::new();
    for handler in subdirs(&runner_dir) {
        for suite in subdirs(&handler) {
            for case in subdirs(&suite) {
                let name = format!(
                    "{}/{}/{}",
                    file_name(&handler),
                    file_name(&suite),
                    file_name(&case)
                );
                if only
                    .as_ref()
                    .is_some_and(|only| !name.contains(only.as_str()))
                {
                    continue;
                }
                out.push(Case {
                    path: case,
                    name,
                    handler: file_name(&handler),
                });
            }
        }
    }
    Some(out)
}

/// Run `check` over every case of `runner` and fail with the list of cases it refused.
pub fn run(runner: &str, check: impl FnMut(&Case) -> Result<(), String>) {
    run_of("pq", runner, check)
}

/// The same for the runner of another fork.
pub fn run_of(fork: &str, runner: &str, mut check: impl FnMut(&Case) -> Result<(), String>) {
    let label = format!("{fork}/{runner}");
    let Some(cases) = cases_of(fork, runner) else {
        eprintln!("VERITY_PQ_REFTESTS is not set: {label} reference tests skipped");
        return;
    };
    let mut failures = Vec::new();
    let mut empty = 0;
    let mut skipped = Vec::new();
    for case in &cases {
        // The generator writes some cases with no data at all (the test checks something in
        // Python and yields nothing). There is nothing to run; they are counted, not hidden.
        if !case.has("pre.ssz_snappy")
            && !case.has("post.ssz_snappy")
            && !case.has("anchor_state.ssz_snappy")
            && !case.has("meta.yaml")
        {
            empty += 1;
            continue;
        }
        match check(case) {
            Ok(()) => {}
            // A case this build cannot run, with the reason: counted and printed, not passed.
            Err(error) if error.starts_with(SKIP) => {
                skipped.push(format!("{}: {error}", case.name))
            }
            Err(error) => failures.push(format!("{}: {error}", case.name)),
        }
    }
    eprintln!(
        "{label}: {} cases, {} without data, {} not run, {} failed",
        cases.len(),
        empty,
        skipped.len(),
        failures.len()
    );
    for line in &skipped {
        eprintln!("  not run: {line}");
    }
    assert!(
        failures.is_empty(),
        "{label}: {} of {} cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
    assert!(
        !cases.is_empty() || env::var_os("VERITY_REFTEST_CASE").is_some(),
        "{label}: no cases found"
    );
}

//! Generates the assembly for `schemas.txt` with ssz-asm's `ssz-gen`, assembles it and links
//! it.
//!
//! `ssz-gen` is a Lean program, so this needs Lean: `lake` from [elan], which fetches the
//! version ssz-asm names. The generator is built once per ssz-asm revision, from the source
//! cargo has already checked out for the `ssz-asm` dependency, so the revision in the
//! workspace's Cargo.toml is the only one there is. That first build downloads Lean's
//! libraries and takes minutes; every later one only runs the program.
//!
//! The program is kept under `ssz-gen/` in the target directory, or in
//! `VERITY_SSZ_GEN_DIR`, which worktrees, CI and images use to share it.
//!
//! [elan]: https://github.com/leanprover/elan

use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// The prefix of the generated symbols.
const SYMBOLS: &str = "ssz_verity";

/// What of ssz-asm the generator is built from.
const SOURCES: [&str; 6] = [
    "Examples",
    "SszAsm",
    "SszAsm.lean",
    "lake-manifest.json",
    "lakefile.toml",
    "lean-toolchain",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=schemas.txt");
    println!("cargo:rerun-if-env-changed=VERITY_SSZ_GEN_DIR");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    // The same list as `src/lib.rs`. Elsewhere the crate is empty and its users keep libssz.
    if !matches!(
        (arch.as_str(), os.as_str()),
        ("x86_64" | "aarch64", "linux") | ("aarch64", "macos")
    ) {
        return;
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas.txt");
    let generated = out.join("generated");
    replace_directory(&generated);
    run(Command::new(generator(&out))
        .arg(&schemas)
        .arg(&generated)
        .arg(SYMBOLS));
    // `ssz_asm_build` has cargo watch the generated files. They must not look newer than this
    // run, or cargo would repeat it at every build.
    for entry in fs::read_dir(&generated).expect("the generated directory") {
        let path = entry.expect("a generated file").path();
        File::options()
            .append(true)
            .open(&path)
            .and_then(|file| file.set_modified(SystemTime::UNIX_EPOCH))
            .unwrap_or_else(|error| panic!("cannot date {}: {error}", path.display()));
    }
    ssz_asm_build::build(&generated);
}

/// `ssz-gen` of the pinned ssz-asm, built if it is not there yet.
fn generator(out: &Path) -> PathBuf {
    let source = ssz_asm_source();
    // cargo names a git checkout by its abbreviated revision.
    let revision = source
        .file_name()
        .expect("a checkout's name")
        .to_string_lossy();
    let directory = env::var_os("VERITY_SSZ_GEN_DIR")
        .map_or_else(|| target_directory(out).join("ssz-gen"), PathBuf::from);
    fs::create_dir_all(&directory)
        .unwrap_or_else(|error| panic!("cannot create {}: {error}", directory.display()));
    let program = directory.join(format!("ssz-gen-{revision}"));

    // Builds of several profiles, and cargo beside Kani, may come here at once.
    let lock = File::create(directory.join("lock")).expect("the generator's lock file");
    lock.lock().expect("the generator's lock");
    if program.exists() {
        return program;
    }
    let work = directory.join(format!("build-{revision}"));
    fs::create_dir_all(&work).expect("the generator's build directory");
    for name in SOURCES {
        copy(&source.join(name), &work.join(name));
    }
    run(Command::new("lake")
        .args(["build", "ssz-gen"])
        .current_dir(&work));
    // Under its final name only when whole.
    let partial = directory.join("partial");
    fs::copy(work.join(".lake/build/bin/ssz-gen"), &partial).expect("the built generator");
    fs::rename(&partial, &program).expect("the generator's place");
    // Gigabytes of Lean libraries, which the program does not need.
    fs::remove_dir_all(&work).expect("the generator's build directory");
    program
}

/// The repository of the `ssz-asm` dependency, as cargo checked it out.
fn ssz_asm_source() -> PathBuf {
    let output = Command::new(env::var_os("CARGO").expect("cargo sets CARGO"))
        .args([
            "metadata",
            "--format-version=1",
            "--locked",
            // Without it cargo wants the crates of every platform, which a machine that has
            // only ever built for its own does not have.
            "--filter-platform",
        ])
        .arg(env::var_os("TARGET").expect("cargo sets TARGET"))
        .arg("--manifest-path")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .output()
        .expect("cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata = String::from_utf8(output.stdout).expect("UTF-8 from cargo metadata");
    metadata
        .split("\"manifest_path\":\"")
        .filter_map(|rest| rest.split('"').next())
        .find_map(|path| path.strip_suffix("/rust/ssz-asm/Cargo.toml"))
        .map(PathBuf::from)
        .expect("the ssz-asm dependency")
}

/// The outermost directory above `out` that cargo marked as its own.
fn target_directory(out: &Path) -> &Path {
    out.ancestors()
        .filter(|directory| directory.join("CACHEDIR.TAG").exists())
        .last()
        .unwrap_or(out)
}

fn replace_directory(directory: &Path) {
    if directory.exists() {
        fs::remove_dir_all(directory).expect("the last generated files");
    }
    fs::create_dir_all(directory).expect("a directory for the generated files");
}

fn copy(from: &Path, to: &Path) {
    let result = if from.is_dir() {
        fs::create_dir_all(to).expect("a source directory");
        fs::read_dir(from)
            .expect("a source directory")
            .for_each(|entry| {
                let entry = entry.expect("a source file");
                copy(&entry.path(), &to.join(entry.file_name()));
            });
        Ok(0)
    } else {
        fs::copy(from, to)
    };
    result.unwrap_or_else(|error| panic!("cannot copy {}: {error}", from.display()));
}

fn run(command: &mut Command) {
    let status = command.status().unwrap_or_else(|error| {
        panic!(
            "cannot run {command:?}: {error}. The SSZ functions are generated by a Lean program: \
             install elan (https://github.com/leanprover/elan)"
        )
    });
    assert!(status.success(), "{command:?}: {status}");
}

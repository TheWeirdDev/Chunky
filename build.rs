//! Stamps build metadata into the binary for the startup log (see `src/build_info`).
//!
//! Emitted environment variables (always set, `unknown` when unavailable):
//! - `CHUNKY_GIT_COMMIT`: short commit hash, suffixed with `-dirty` when tracked files changed
//! - `CHUNKY_BUILD_DATE`: RFC 3339 UTC; honours `SOURCE_DATE_EPOCH` for reproducible builds
//! - `CHUNKY_BUILD_TARGET`, `CHUNKY_BUILD_PROFILE`, `CHUNKY_RUSTC_VERSION`

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "src/build_info/epoch.rs"]
mod epoch;

const UNKNOWN: &str = "unknown";

fn main() {
    let manifest_dir = PathBuf::from(env_or_unknown("CARGO_MANIFEST_DIR"));

    for path in ["build.rs", "src", "Cargo.toml", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");

    let commit = git_commit(&manifest_dir);
    emit("CHUNKY_GIT_COMMIT", commit.as_deref().unwrap_or(UNKNOWN));
    emit("CHUNKY_BUILD_DATE", &epoch::format_utc(build_epoch()));
    emit("CHUNKY_BUILD_TARGET", &env_or_unknown("TARGET"));
    emit("CHUNKY_BUILD_PROFILE", &env_or_unknown("PROFILE"));
    emit(
        "CHUNKY_RUSTC_VERSION",
        rustc_version().as_deref().unwrap_or(UNKNOWN),
    );
}

fn emit(key: &str, value: &str) {
    println!("cargo:rustc-env={key}={value}");
}

fn env_or_unknown(key: &str) -> String {
    env::var(key).unwrap_or_else(|_| UNKNOWN.to_string())
}

/// `SOURCE_DATE_EPOCH` when set (reproducible builds), otherwise the current time.
fn build_epoch() -> u64 {
    match env::var("SOURCE_DATE_EPOCH") {
        Ok(raw) => raw.trim().parse().unwrap_or_else(|e| {
            panic!("SOURCE_DATE_EPOCH must be a non-negative integer, got {raw:?}: {e}")
        }),
        Err(env::VarError::NotPresent) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is set before the Unix epoch")
            .as_secs(),
        Err(e) => panic!("SOURCE_DATE_EPOCH is not valid unicode: {e}"),
    }
}

fn rustc_version() -> Option<String> {
    let rustc = env::var("RUSTC").ok()?;
    let out = run(Command::new(rustc).arg("--version"))?;
    // "rustc 1.84.0 (9fc6b4312 2025-01-07)" -> "1.84.0 (9fc6b4312 2025-01-07)"
    Some(out.strip_prefix("rustc ").unwrap_or(&out).to_string())
}

/// The short commit of the checkout this crate lives in. Returns `None` outside a git checkout,
/// without git, or when the crate is vendored inside some other repository.
fn git_commit(manifest_dir: &Path) -> Option<String> {
    let git = |args: &[&str]| run(Command::new("git").current_dir(manifest_dir).args(args));

    let toplevel = PathBuf::from(git(&["rev-parse", "--show-toplevel"])?);
    if !same_path(&toplevel, manifest_dir) {
        return None;
    }

    // Rebuild when HEAD moves (checkout, commit) or the index changes (staging affects `-dirty`).
    let head_ref = git(&["symbolic-ref", "-q", "HEAD"]);
    let watched = ["HEAD", "index", "packed-refs"]
        .into_iter()
        .map(str::to_string)
        .chain(head_ref);
    for name in watched {
        if let Some(path) = git(&["rev-parse", "--git-path", &name]) {
            let path = manifest_dir.join(path);
            // A missing path would make cargo rerun this script on every build.
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }

    let hash = git(&["rev-parse", "--short=10", "HEAD"])?;
    let status = run(Command::new("git").current_dir(manifest_dir).args([
        "status",
        "--porcelain",
        "--untracked-files=no",
    ]));
    Some(match status.as_deref() {
        Some("") => hash,
        Some(_) => format!("{hash}-dirty"),
        None => {
            println!("cargo:warning=git status failed; cannot tell whether {hash} is dirty");
            hash
        }
    })
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Runs a command and returns its trimmed stdout, or `None` if it could not run or failed.
fn run(cmd: &mut Command) -> Option<String> {
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()
        .map(|s| s.trim().to_string())
}

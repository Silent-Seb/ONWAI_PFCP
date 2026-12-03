//! Repository tasks.
//!
//! * `cargo xtask gen` regenerates `crates/pfcp-msg/src/generated/` and `docs/ie-coverage.md` from `specs/model/`.
//! * `cargo xtask check` regenerates in memory and fails if a committed file differs (CI runs it).
//! * `cargo xtask gen --out <dir>` writes the files below `<dir>` instead.

mod emit;
mod model;
mod names;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(task: &str, out: Option<PathBuf>) -> Result<bool, String> {
    let root = root();
    let model = model::load(&root)?;
    let files = emit::generate(&model)?.files;
    match task {
        "gen" => {
            let base: &Path = out.as_deref().unwrap_or(&root);
            for (rel, content) in &files {
                let path = base.join(rel);
                std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
                std::fs::write(&path, content).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            println!("generated {} files", files.len());
            Ok(true)
        }
        _ => {
            let mut stale = Vec::new();
            for (rel, content) in &files {
                let on_disk = std::fs::read_to_string(root.join(rel)).unwrap_or_default();
                if &on_disk != content {
                    stale.push(rel.clone());
                }
            }
            if stale.is_empty() {
                println!("generated code is up to date ({} files)", files.len());
                Ok(true)
            } else {
                eprintln!("generated files are stale, run `cargo xtask gen`: {stale:?}");
                Ok(false)
            }
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let task = args.next().unwrap_or_default();
    let mut out = None;
    while let Some(a) = args.next() {
        if a == "--out" {
            out = args.next().map(PathBuf::from);
        }
    }
    if task != "gen" && task != "check" {
        eprintln!("usage: cargo xtask <gen [--out DIR] | check>");
        return ExitCode::from(2);
    }
    match run(&task, out) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

//! Repository tasks. `gen` and `check` arrive with step 7 of the README checklist (the generator for `pfcp-msg`);
//! until then this binary only exists so that the `cargo xtask` alias resolves.

fn main() {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "gen" | "check" => {
            eprintln!("xtask {task}: not implemented yet (step 7 of the checklist in README.md)");
            std::process::exit(2);
        }
        _ => {
            eprintln!("usage: cargo xtask <gen|check>   (both arrive with step 7, see README.md)");
            std::process::exit(2);
        }
    }
}

//! `cargo xtask check` as a test: the committed `crates/pfcp-msg/src/generated/` and `docs/ie-coverage.md` are exactly what the
//! generator makes of `specs/model/` today.

use std::process::Command;

#[test]
fn generated_code_is_up_to_date() {
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("check")
        .output()
        .expect("run xtask check");
    assert!(
        out.status.success(),
        "xtask check failed (run `cargo xtask gen` and commit the result):\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

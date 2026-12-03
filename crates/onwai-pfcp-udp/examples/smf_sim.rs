//! An SMF simulator for N4: sets up the association, runs a PDU session through establishment, modification, downlink data notification and deletion, releases the association; exit code 0 if all went well.
//!
//! Run: `cargo run -p onwai-pfcp-udp --example smf_sim [UPF address = 127.0.0.2:8805] [bind address = 127.0.0.1:8805]`.

#[path = "common/mod.rs"]
mod common;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    common::cp_main(
        onwai_pfcp::msg::Interface::N4,
        "127.0.0.2:8805",
        "127.0.0.1:8805",
    )
    .await
}

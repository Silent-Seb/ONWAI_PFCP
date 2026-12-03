//! An SGW-C simulator for Sxa: association, a bearer of the SGW-U (S1-U and S5/S8-U tunnels), the eNodeB tunnel update, the downlink data notification, deletion, release; exit code 0 if all went well.
//!
//! Run: `cargo run -p onwai-pfcp-udp --example sgwc_sim [SGW-U address = 127.0.0.4:8805] [bind address = 127.0.0.3:8805]`.

#[path = "common/mod.rs"]
mod common;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    common::cp_main(
        onwai_pfcp::msg::Interface::Sxa,
        "127.0.0.4:8805",
        "127.0.0.3:8805",
    )
    .await
}

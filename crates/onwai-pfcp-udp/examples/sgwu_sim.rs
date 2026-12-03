//! An SGW-U simulator for Sxa (the UP function side of `sgwc_sim`).
//!
//! Run: `cargo run -p onwai-pfcp-udp --example sgwu_sim [bind address = 127.0.0.4:8805] [CP port = 8805]`.

#[path = "common/mod.rs"]
mod common;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    common::up_main(onwai_pfcp::msg::Interface::Sxa, "127.0.0.4:8805").await;
}

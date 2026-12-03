//! A UPF simulator for N4 (the UP function side of `smf_sim`).
//!
//! Run: `cargo run -p onwai-pfcp-udp --example upf_sim [bind address = 127.0.0.2:8805] [CP port = 8805]`.

#[path = "common/mod.rs"]
mod common;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    common::up_main(onwai_pfcp::msg::Interface::N4, "127.0.0.2:8805").await;
}

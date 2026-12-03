# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the
project is pre-alpha and not published to crates.io (`publish = false`), so there are no releases yet and the version stays at 0.0.1.

## [Unreleased]

### Added
- **Step 0, bootstrap:** Cargo workspace (edition 2024, `unsafe` forbidden, clippy `all`), pinned toolchain 1.100.0, `cargo xtask` alias
  (stub), CI (fmt, clippy, tests, rustdoc, cargo-deny), README with the plan and the checklist, `docs/specs.md`. Specifications downloaded
  into the local spec folder: TS 23.007, 23.527, 23.003, 38.415, 29.571, 29.212, 29.213, 23.401 and RFC 768/791/1035/2474/4656/5357/5905/8200/8762.

# ONWAI_PFCP — notes for Claude Code

Rust library for PFCP (TS 29.244 Rel-20 v20.1.0): the control-plane / user-plane interface of 4G CUPS (Sxa, Sxb, Sxc) and 5G (N4, N4mb).
**Read `README.md` first**: scope, crate layout, usage and the step checklist (keep it ticked). `docs/specs.md` says which specs are local.

## Rules of the repo
- **Commit after every step** of the README checklist (same habit as ONWAI_sctp / ONWAI_security). **Do not push unless asked.**
- Every crate is `#![forbid(unsafe_code)]` (workspace lint). tokio's `UdpSocket` is enough; there is no sys layer.
- Write the code from the specifications, not from other PFCP/5G/4G implementations; do not copy or translate them and do not name other
  5G core projects in code, docs, test data or commit messages (say "other public traces" if needed). Scan hex payloads and pcaps for
  such strings before committing a capture.
- The specs live in `/home/sebastian/workspace/specs/TS_spec/` and are **not vendored**. Convert with a small `python3 -I` script into the
  git-ignored `/specs-text/` or the session scratchpad; never commit extracted spec text. `specs/model/*.json` (structure tables only) is the
  one committed extract; never edit it by hand (`tools/extract_29244_model.py`, hashes pinned in `codegen/spec-source.toml`).
  Rules from documents that are not local are marked **verify** in code docs and in the README.
- Generated code (`crates/pfcp-msg/src/generated/` and `docs/ie-coverage.md`, `@generated`) is never edited by hand: change the generator
  (`crates/xtask`) or the model, run `cargo xtask gen`, commit both; `cargo xtask check` must pass (it is also a test and a CI step). The
  hand-written core of `pfcp-msg` is `error.rs`, `group.rs` (`Slots`, `Member`, `Grouped`) and `interface.rs`. A new leaf IE in `pfcp-ie` needs
  to be added to the `registry!` list in `crates/pfcp-ie/src/lib.rs` (the generator reads the Rust type names from it).
- Leaf IEs (`crates/pfcp-ie`) are hand-written: each has a doc comment quoting the clause and Table/Figure, a round-trip test, and at least
  one vector that does not come from our own encoder. Reserved/spare bits: set to 0 on encode, ignored on decode (clause 8.1.1), but a
  re-encode of a decoded IE keeps what the spec says must be kept. Extension octets after the defined ones are tolerated on decode.
- Every new leaf IE is added to the `registry!` list in `crates/pfcp-ie/src/lib.rs` (it feeds `IMPLEMENTED`, `RUST_TYPE_NAMES`, `roundtrip_value`,
  `strict_value`; the tests in `tests/model.rs` fail if one is forgotten) (`tests/model.rs` then checks its type value and name against
  Table 8.1.2-1) and gets a hand-vector test whose bytes are written from the clause's figure, not produced by the encoder.
- An IE or message we cannot decode must not be lost: it is kept as a raw TLV (`RawIe`) and re-encoded byte-identical.
- Presence (M/C/O), multiplicity and per-interface applicability come from the model, never from memory. Mandatory presence, malformed
  length/flags, interface applicability and the stateless conditional rules (`validate.rs`: exclusions, at-least-one, trigger companions, Cause-decided IEs) are checked;
  conditional rules that need state are a permanent limit, documented.
- Timers (T1, N1, heartbeat) are implementation-specific in the spec: configurable, with documented defaults; the sans-IO core takes
  `Instant`s from the caller and never reads the clock or opens a socket.
- Before each commit: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
  `cargo test --workspace --all-features`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`, and (from step 7)
  `cargo xtask check`. The host has 30 GB / 14 cores, so no `-j2`; `export PATH=$HOME/.cargo/bin:$PATH` first.
- README code blocks are excerpts of the examples (`<!-- from: PATH -->`); `python3 -I tools/check_readme_examples.py` checks them (CI step). Change an example, update the README.
- `fuzz/` is its own workspace (nightly + cargo-fuzz, see `fuzz/README.md`); `cargo run -p pfcp-msg --example fuzz_seeds -- fuzz/corpus` seeds it. Before a release run every target for five minutes. A crash becomes a unit test; do not weaken a property to hide it.
- CI (`.github/workflows/ci.yml`): `permissions: contents: read`, third-party actions pinned to a commit hash (look up with
  `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`).
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Python tools run as `python3 -I`, stdlib only (`tools/check_scapy.py` and `gen_scapy_vectors.py` are the exception: they import scapy, so no `-I`); the host has no pip (an oracle such as scapy is installed by unzipping its wheel into the
  scratchpad, and is only needed to regenerate vectors, never to run the tests).

## Facts worth knowing
- TS 29.244 has 25 message types (1-17, 50-57) and 406 defined IE types (Table 8.1.2-1, values up to 408); 284 are leaf IEs (all in `pfcp-ie`),
  the rest are grouped IEs that step 7 generates. Secret-bearing IEs (HMAC key, shared secret) must not print their value in `Debug`.
- UDP port 8805 for requests; the response goes to the request's source port (clause 4.2). Header: version 1, flags FO/MP/S, 24-bit sequence number.
- Applicability columns of the tables are Sxa, Sxb, Sxc, N4, N4mb; they are what `Interface` is generated from.

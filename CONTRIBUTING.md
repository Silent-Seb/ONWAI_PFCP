# Contributing

Thanks for looking. Please read [`README.md`](README.md) (scope, layout, plan, checklist) and [`CLAUDE.md`](CLAUDE.md) (the rules of the
repo, written for any contributor, human or not) first. The short version:

## Scope
PFCP of TS 29.244 for 4G CUPS (Sxa/Sxb/Sxc) and 5G (N4/N4mb): a message/IE codec, the sans-IO node procedures (association, heartbeat,
retransmission, load/overload), and a tokio UDP transport. **Not** in scope: a rule/session store, packet forwarding, GTP-U, GTPv2-C, NAS,
selection functions (DNS based UP/CP selection). Open an issue before growing the scope.

## The one big rule: generated code is never edited
`crates/pfcp-msg` is generated from `specs/model/` and committed. To change it, change the generator or the hand-written leaf IEs in
`crates/pfcp-ie`, run `cargo xtask gen`, and commit both. `cargo xtask check` must say *generated code is up to date*.
`specs/model/` is extracted from the Word document by `tools/extract_29244_model.py`; never edit it by hand.

## Before you open a pull request
```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo xtask check
cargo deny check        # `cargo install cargo-deny --locked`; CI runs it
```

## Documentation
- The code in `README.md` is excerpted from the examples; after changing an example run `python3 -I tools/check_readme_examples.py` (CI does).
- Crate-level docs, `docs/architecture.md` (where to change what), `docs/procedures.md` and `docs/testing.md` say what the code does and what is not covered; change them with the code.
- Public items that are not self-evident get a doc comment that quotes the clause (`RUSTDOCFLAGS="-D warnings" cargo doc` fails on broken links); a rule from a document that is not local is marked **verify**.
- One commit per change that passes the checks above, with a message that says why.

## Tests
- Every IE and message gets a round-trip test; flag-driven IEs get a test per flag combination that the clause allows.
- Prefer vectors from an independent source (the spec figures, an independent PFCP implementation, a real capture) over vectors our own
  encoder produced; say which one it is in the test.
- Property tests use `proptest`; a failing case it prints is the one to turn into a plain unit test. A crash found by `fuzz/` (see `fuzz/README.md`) becomes a unit test too, and the property is not weakened to make it pass.
- Tests do not need Python or a network beyond loopback. Python (`python3 -I`, stdlib only) is for the tools that regenerate data.

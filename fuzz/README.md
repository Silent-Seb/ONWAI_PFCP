# Coverage-guided fuzzing

Needs a nightly toolchain and `cargo-fuzz` (neither is part of the pinned stable toolchain):

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked --version 0.13.2
```

Seed the corpus (the independent vectors, the captured session and one valid value of every leaf IE; the corpus is git-ignored), then run
a target:

```sh
cargo run -q -p pfcp-msg --example fuzz_seeds -- fuzz/corpus
cargo +nightly fuzz run decode_message -- -max_total_time=300
```

| Target | Input | Properties |
|---|---|---|
| `decode_message` | a UDP payload | `receive` on all five reference points never panics; frames are consecutive slices of the input; the answer to a bad request builds; a delivered message can be checked and cut into IEs |
| `decode_ie` | IE type (2 octets; the top bit picks one of the implemented types) and a value | the lenient decoder never panics; decode-encode is a fixed point; a strictly valid value is read the same by both decoders; the TLV layer re-encodes the octets it read |
| `roundtrip` | reference point (1 octet) and a payload | what is delivered and can be encoded is delivered again as the same message with the same findings, and encodes to the same octets; bundles of delivered session messages come apart the same |
| `node_datagrams` | a script of datagrams from two peers, passing time, answers and the application's own calls (association update and release, load and overload advertising, single and bundled session requests, node reports; see the target) | the sans-IO `Node` never panics in any role or reference point, and nothing it sends is refused by its own receiver |

A crash is saved in `fuzz/artifacts/`; reproduce it with `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, fix the
code and add the input as a unit test (the cases found so far are in the CHANGELOG). Do not weaken a property to make a crash go away:
the two relaxations that exist (an IE the lenient decoder takes but strict encoding refuses is not re-encoded; findings are compared as
a set, because encoding writes the IEs in table order) are written into the target and say why.

CI runs every target for a minute on the seed corpus (`fuzz-smoke`). Before a release, run each for five minutes or more.

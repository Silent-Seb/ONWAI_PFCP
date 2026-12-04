# NOTICE

ONWAI_PFCP
Copyright 2026 the ONWAI_PFCP contributors. The code in this repository is licensed under the
Apache License, Version 2.0 (see [`LICENSE`](LICENSE)).

## Referenced material (not vendored, not copied)

The protocol implemented here is specified in:

- 3GPP TS 29.244, "Interface between the Control Plane and the User Plane nodes; Stage 3", Release 20, version 20.1.0 (`29244-k10`)
  - Source: <https://www.3gpp.org/ftp/Specs/archive/29_series/29.244/>
  - The Word document is not vendored (default `specs/29244-k10.docx`, git-ignored; `codegen/spec-source.toml` records its SHA-256).
    The *structure* tables extracted from it (message types, IE types, which IEs a message or grouped IE carries, presence, and
    per-interface applicability) are committed in `specs/model/` as facts about the protocol (names, numbers, M/C/O letters); the
    explanatory text of the specification is not copied. Rust code generated from the model (`@generated` files) carries the notice below.
- Related documents read while writing the code, none included here: 3GPP TS 23.214, 23.401, 23.501, 23.502, 23.503, 23.007, 23.527,
  23.003, 29.274, 29.281, 29.212, 29.213, 29.571, 38.415, 24.193, 24.501 (see `docs/specs.md` for versions and what is local)
- IETF RFC 768, 791, 1035, 2474, 4656, 5357, 5905, 8200, 8762

## Tools that were run, not included

- scapy 2.8.0 (GPL-2.0-or-later) and Wireshark/tshark (GPL-2.0-or-later) are used as independent oracles by `tools/gen_scapy_vectors.py`, `tools/check_scapy.py`
  and `tools/check_wireshark.py`. They are run, not linked or copied: what is committed from them is data (the octets of messages that scapy built,
  `crates/pfcp-msg/tests/vectors/scapy.txt`), not code. The tests need neither of them.
- cargo-fuzz and `proptest` (MIT or Apache-2.0) are development tools; the fuzz crate is its own workspace.

> © 2026, 3GPP Organizational Partners (ARIB, ATIS, CCSA, ETSI, TSDSI, TTA, TTC). All rights reserved.

The specifications are not covered by this repository's Apache-2.0 licence and remain subject to the terms stated by 3GPP and the IETF.
Where this repository and a specification disagree, the specification wins. The code is written from the specifications, not translated
from another implementation.

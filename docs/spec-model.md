# The extracted spec model (`specs/model/`)

`tools/extract_29244_model.py <29244-k10.docx> specs/model [--toml=codegen/spec-source.toml] [--check]` reads the Word document
(stdlib only: `zipfile` + `xml.etree`, run as `python3 -I`) and writes four deterministic JSON files. They hold **structure only**
(names, numbers, M/C/O letters, X marks); the explanatory text of the specification is neither stored nor copied.

| File | Source | Content |
|---|---|---|
| `message_types.json` | Table 7.3-1 | `{type, name, appl{sxa,sxb,sxc,n4,n4mb}}` for 25 messages plus Reserved |
| `ie_types.json` | Table 8.1.2-1 | `{type, name, ref, fixed_octets}` for IE type values 0-408 (406 defined) |
| `features.json` | Tables 8.2.25-1 and 8.2.58-1 | the UP / CP Function Features bits: `{octet, bit, name, interfaces, mo}` (90 and 11 rows); `pfcp-ie` checks its hand-written bit lists against it |
| `tables.json` | Tables 7.4.x and 7.5.x | 24 message tables, 123 grouped-IE tables (`kind`), rows with `p`, `ie` (resolved IE type), `multi`, `appl`, `see`, `cont` |

Rows and how they are read:
- **`ie`** is the IE type of a row. The "IE Type" column of the spec is a loose label (case, typos, context suffixes such as
  "Usage Report (Session Modification Response)"), so it is resolved in this order: a "See Table x" in the row pointing at a grouped IE,
  an exact normalised match, a match after stripping the context suffix, the same inside the table's message context, then the row's own name.
  The tool fails if a row is unresolved or ambiguous; the `ALIASES` list in the tool holds the three labels that need a fix by hand
  (`DNN` is IE `APN/DNN`; `Redundant Transmission Detection Parameters` is IE `Redundant Transmission Parameters`; `MAC Addressed Detected` is a typo).
- **`multi`** is a heuristic: the Condition/Comment column says "Several IEs with the same IE type may be present" or an equivalent wording ("Two IEs with the same IE type", "Up to two IEs", "may be present up to 16 times", "One IE with this type shall be included per PDR ID"). Check it by listing the rows whose comment mentions repetition and are not `multi`: it is the way six rows that the first wording missed were found.
  `MULTI_FIXES` in the tool adds the rows that say it another way: the Update PDR and Update 3GPP Access Forwarding Action Information ("the list of all the URR IDs / QER IDs") and the Update URR ("the full set of Additional Monitoring Times IE(s)").
  The spec has no multiplicity column. The decoder must therefore tolerate a repeated IE that is not flagged `multi` (keep the first, keep the rest raw).
- **`cont`** marks a continuation line of the previous row (a vertically merged cell: the same IE with a different presence for other
  interfaces, e.g. the N4mb-only source IP address). **`appl`** of a flags IE listed per flag is "applicable" if any line is X.
- **`same_as`** on a table: "Same IEs and requirements as defined in Table x" (Update/Create Non-3GPP Access Forwarding Action Information).
- **IE type fix** (`IE_FIXES`): the Packet Rate Status Report row of Table 7.5.5.1-1 (Session Modification Response) says just that, which is IE 252; its own grouped
  table 7.5.5.4-1 is IE Type 264 "Packet Rate Status Report IE within PFCP Session Modification Response", and so is Table 8.1.2-1. The row is IE 264 (as the Usage Report has 78, 79 and 80).
- **Applicability fixes** (`APPL_FIXES` in the tool): Table 7.5.2.3-1 (Create FAR) marks the Redundant Transmission Forwarding Parameters for no interface, against
  its own comment, clause 5.2.3.1 and the Update FAR table (N4); the model has it on N4. It is the only row of a PFCP message table with no interface, apart
  from the two Data Network Access Identifier rows, which the text says are N16a only ("shall not be sent over N4").
- Presence cell blank in the spec: `RAT Type` in Table 7.5.4.1-1 is taken as C (`PRESENCE_FIXES`).

Quirks of the specification that the tool absorbs (and that the generator must not trip over):
- Table 7.4.2.2-1 is the caption of two tables (Heartbeat Response and Session Set Modification Response); `idx` (document order) is unique, `id` is not.
- Table 7.3-1 spells message 17 "Modifcation"; the model has the corrected name.
- The Version Not Supported Response (11) has no IE table.
- Some "IE Type" references in Table 8.1.2-1 point at a neighbouring table number (e.g. 7.5.4.18-2 for Direct Reporting Information, 7.5.8.7-1 for IE 214);
  the octet row inside each grouped table (`Create PDR IE Type = 1`) is authoritative.
- Captions have a non-breaking space, a stray leading "T ", or a trailing dot ("Table 7.5.2.9-5.").

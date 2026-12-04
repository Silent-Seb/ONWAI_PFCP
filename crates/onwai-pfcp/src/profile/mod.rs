//! Builders for the messages of the 4G CUPS interfaces ([`eps`]: Sxa and Sxb; [`tdf`]: Sxc) and of N4 ([`fivegs`]).
//!
//! They only **assemble `pfcp_msg` types** from a few typed parameters; they own no state, send nothing and decide nothing (the
//! session and rule store is the application's, as the README says). Every function returns the plain generated struct, so the
//! caller can set any further field before the message is sent. The shared rule builders (a PDR for a GTP-U tunnel, a forwarding
//! FAR, a QER, a volume URR) are in [`rules`].
//!
//! The rules the builders follow come from clauses 5.2 and 5.3 (rule model), 7.5 (message tables) and the stage 2 descriptions
//! TS 23.214 (CUPS) and TS 23.501 / 23.502 (5GS). Which IEs the messages need on each reference point is not written down here: the
//! tests check every built message against the per-interface tables with [`pfcp_msg::Message::encode_for`].

pub mod eps;
pub mod fivegs;
pub mod rules;
pub mod tdf;

pub use rules::Tunnel;

//! The leaf information elements of PFCP (3GPP TS 29.244 clause 8.2), one Rust type per IE with its encoder and decoder.
//!
//! Every IE implements [`Ie`]: a `TYPE` (Table 8.1.2-1), `decode_value` / `encode_value` for the octets after the 4-octet IE header,
//! and `decode` / `encode` that handle the header. Grouped IEs (messages, "Create PDR", ...) are not here; the generated `pfcp-msg`
//! crate builds them from these.
//!
//! **Step 3 of the plan** (this part): identity, node and association level IEs: [`Cause`], [`NodeId`], [`Fseid`], [`Fteid`],
//! [`FqCsid`], [`RecoveryTimeStamp`], [`UpFunctionFeatures`] / [`CpFunctionFeatures`] (every bit of the Rel-20 tables), the
//! `PFCP..-Flags` IEs, [`NodeReportType`], [`RemoteGtpuPeer`], timers and sequence numbers, the rule identifiers and
//! [`FailedRuleId`], SMF/CP addresses and a few more. Steps 4 to 6 add the rest.
//!
//! Policy (see [`Ie`]): decoding is lenient (spare bits ignored, extension octets skipped, unnamed bits of flag and feature IEs kept),
//! encoding is strict (spare bits 0, `validate` first). `#![forbid(unsafe_code)]`.

mod basic;
mod bitmap;
mod cause;
mod error;
mod features;
mod flags;
mod fteid;
mod ie;
mod macros;
mod misc;
mod node;
mod util;

pub use basic::*;
pub use bitmap::{Bit, Bitmap};
pub use cause::Cause;
pub use error::IeError;
pub use features::{CpFunctionFeatures, UpFunctionFeatures};
pub use flags::*;
pub use fteid::Fteid;
pub use ie::Ie;
pub use misc::*;
pub use node::*;
pub use util::{Fqdn, NtpTimestamp};

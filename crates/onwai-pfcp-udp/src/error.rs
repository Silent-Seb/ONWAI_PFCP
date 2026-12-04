use onwai_pfcp::NodeError;
use onwai_pfcp::msg::ie::Cause;

/// Why a request of the [`crate::Endpoint`] did not end with a response.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The node refused the request (no association, wrong role, throttled, invalid message, ...).
    Node(NodeError),
    /// No response after the retransmissions of clause 6.4 (T1 and N1 of the configuration).
    TimedOut,
    /// The peer answered with a Version Not Supported Response.
    VersionNotSupported,
    /// The peer answered, but the response could not be used or is a rejection that lacks IEs (clause 7.2.3.2): `Cause` says why.
    Unusable(Cause),
    /// The association with the peer ended (path failure, restart of the peer, release) before the response came.
    AssociationEnded,
    /// An Association Setup Request was answered with a rejecting Cause.
    Rejected(Cause),
    /// A failure that this version of the endpoint does not know (the node's failure enums can grow); the text is its `Debug` form.
    Failed(String),
    /// The endpoint has been shut down.
    Closed,
    /// The socket failed.
    Io(std::io::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Node(e) => write!(f, "{e}"),
            Error::TimedOut => write!(f, "no response from the peer (retransmissions used up)"),
            Error::VersionNotSupported => write!(f, "the peer does not support this PFCP version"),
            Error::Unusable(c) => write!(f, "unusable response ({c:?})"),
            Error::AssociationEnded => write!(f, "the association with the peer ended meanwhile"),
            Error::Rejected(c) => write!(f, "rejected ({c:?})"),
            Error::Failed(what) => write!(f, "the request failed: {what}"),
            Error::Closed => write!(f, "the endpoint is closed"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<NodeError> for Error {
    fn from(e: NodeError) -> Self {
        Error::Node(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

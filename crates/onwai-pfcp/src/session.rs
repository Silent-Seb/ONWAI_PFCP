//! SEID bookkeeping for one PFCP session (clauses 7.2.2.4.2 and 5.2.1).
//!
//! A PFCP session has two SEIDs, one chosen by each side. The SEID in the header of a message is the **receiver's** SEID, so a sender
//! needs the one the peer chose. The only message that cannot have it is the Session Establishment Request, which carries 0 (the peer
//! has none yet); the peer learns ours from the F-SEID in the request and we learn its SEID from the F-SEID in the response.
//! [`SessionIds`] keeps the two and applies the rule. It is the only per-session state the library offers; what the session contains is
//! the application's.

use pfcp_msg::wire::Seid;
use pfcp_msg::{Body, SessionEstablishmentRequest, SessionEstablishmentResponse};

use crate::SessionRequest;

/// The two SEIDs of a PFCP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionIds {
    /// The SEID we chose: the one in the headers of what the peer sends to us.
    pub local: Seid,
    /// The SEID the peer chose; unknown until the establishment is answered (or, on the UP side, taken from the request).
    pub remote: Option<Seid>,
}

impl SessionIds {
    /// A session we start (CP side): we know only our SEID.
    pub fn new(local: Seid) -> Self {
        SessionIds {
            local,
            remote: None,
        }
    }

    /// The UP side of a session that a Session Establishment Request announced: the CP function's SEID is the one in its F-SEID.
    pub fn from_establishment_request(local: Seid, request: &SessionEstablishmentRequest) -> Self {
        SessionIds {
            local,
            remote: Some(request.cp_f_seid.seid),
        }
    }

    /// The CP side after the Session Establishment Response: the UP function's SEID is the one in its F-SEID. Returns false (and
    /// changes nothing) if the response has none, which a rejection may.
    pub fn learn_from_response(&mut self, response: &SessionEstablishmentResponse) -> bool {
        match &response.up_f_seid {
            Some(f) => {
                self.remote = Some(f.seid);
                true
            }
            None => false,
        }
    }

    /// The SEID for the header of a request we send: the peer's, or 0 if we do not know it yet (the Session Establishment Request).
    pub fn request_seid(&self) -> Seid {
        self.remote.unwrap_or(Seid(0))
    }

    /// The SEID for the header of a response to the peer's request: the peer's, or 0 if it could not be determined (clause 7.2.2.4.2:
    /// a response to a request that had no usable F-SEID).
    pub fn response_seid(&self) -> Seid {
        self.remote.unwrap_or(Seid(0))
    }

    /// Wrap a request body for [`crate::Node::send_session_request`] with the right header SEID.
    pub fn request(&self, body: Body) -> SessionRequest {
        SessionRequest::new(self.request_seid(), body)
    }
}

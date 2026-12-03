use crate::{Header, RawIe, WireError, Writer, parse_ies};

/// One PFCP message cut out of a datagram: header, body (the IEs, still bytes) and the exact octets of the whole message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub header: Header,
    /// The octets after the header: zero or more IEs. Read them with [`crate::parse_ies`] or [`crate::IeIter`].
    pub body: &'a [u8],
    /// Header and body exactly as received (keep this to retransmit or to cache a response byte-identical).
    pub raw: &'a [u8],
}

/// The messages of one UDP payload. A payload normally holds one message; with bundling (clauses 6.5, 7.2.1A) several.
///
/// `frames` holds every message that was complete and well-formed **before** the first problem; `error` is that problem, if any.
/// The messages before it are valid and can be processed; the part after it is lost (its extent is unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub frames: Vec<Frame<'a>>,
    pub error: Option<WireError>,
}

impl<'a> Datagram<'a> {
    pub fn parse(buf: &'a [u8]) -> Datagram<'a> {
        let mut frames = Vec::new();
        let mut off = 0;
        loop {
            let rest = &buf[off..];
            let (header, total) = match Header::decode(rest) {
                Ok(x) => x,
                Err(e) => {
                    return Datagram {
                        frames,
                        error: Some(e),
                    };
                }
            };
            frames.push(Frame {
                header,
                body: &rest[header.len()..total],
                raw: &rest[..total],
            });
            off += total;
            if header.follow_on {
                if off == buf.len() {
                    return Datagram {
                        frames,
                        error: Some(WireError::FollowOnWithoutMessage),
                    };
                }
            } else {
                // clause 7.6.3: the datagram must be exactly as long as the Length field says
                let error = (off != buf.len()).then_some(WireError::LengthMismatch {
                    declared: off,
                    actual: buf.len(),
                });
                return Datagram { frames, error };
            }
        }
    }

    /// The only message of a datagram that holds exactly one and has no problem.
    pub fn single(&self) -> Option<&Frame<'a>> {
        match (self.frames.as_slice(), &self.error) {
            ([f], None) => Some(f),
            _ => None,
        }
    }
}

/// A message without interpretation: header and IEs. Every PFCP message is one; the layers above give it a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub header: Header,
    pub ies: Vec<RawIe>,
}

impl RawMessage {
    pub fn from_frame(frame: &Frame<'_>) -> Result<Self, WireError> {
        Ok(RawMessage {
            header: frame.header,
            ies: parse_ies(frame.body)?,
        })
    }

    /// Decode a datagram that holds exactly one message.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let d = Datagram::parse(buf);
        if let Some(e) = d.error {
            return Err(e);
        }
        match d.frames.as_slice() {
            [f] => Self::from_frame(f),
            // a bundle: not a single message; the first message's FO flag is set, which Datagram::parse accepted
            _ => Err(WireError::LengthMismatch {
                declared: d.frames.first().map_or(0, |f| f.raw.len()),
                actual: buf.len(),
            }),
        }
    }

    pub fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        let mut body = Writer::new();
        for ie in &self.ies {
            ie.encode(&mut body)?;
        }
        self.header.encode(body.len(), w)?;
        w.put_bytes(body.as_slice());
        Ok(())
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, WireError> {
        let mut w = Writer::new();
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }
}

/// Several session related messages in one UDP payload (clause 7.2.1A): the FO flag is set on every message but the last, whatever
/// the headers say. Node related messages cannot be bundled (clause 6.5). Whether the peer agreed to bundling (the MPAS/PFCP
/// features of the Association procedures) is for the caller to know.
pub fn encode_bundle(messages: &[RawMessage]) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new();
    for (i, m) in messages.iter().enumerate() {
        if m.header.seid.is_none() {
            return Err(WireError::NodeMessageInBundle);
        }
        let mut m = m.clone();
        m.header.follow_on = i + 1 < messages.len();
        m.encode(&mut w)?;
    }
    Ok(w.into_vec())
}

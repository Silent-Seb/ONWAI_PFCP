use crate::{Reader, VENDOR_IE_TYPE_MIN, WireError, Writer};

/// An information element as it is on the wire (clause 8.1.1, Figures 8.1.1-1 to 8.1.1-3), content not interpreted.
///
/// This is also what a decoder keeps for an IE it does not know, so that nothing is lost: [`RawIe::encode`] gives back the same octets.
/// A grouped IE is a `RawIe` whose `data` is a sequence of IEs; read it with [`parse_ies`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawIe {
    /// 0-32767: defined by 3GPP; 32768-65535: vendor-specific (then `enterprise_id` is `Some`).
    pub ie_type: u16,
    /// The IANA enterprise number of the vendor of a vendor-specific IE (clause 8.1.1; 10415 is not to be used).
    pub enterprise_id: Option<u16>,
    /// The content: after the 4-octet IE header and, for a vendor IE, after the Enterprise ID.
    pub data: Vec<u8>,
}

impl RawIe {
    /// A 3GPP-defined IE. Fails for a type in the vendor-specific range.
    pub fn new(ie_type: u16, data: impl Into<Vec<u8>>) -> Result<Self, WireError> {
        if ie_type >= VENDOR_IE_TYPE_MIN {
            return Err(WireError::VendorMismatch { ie_type });
        }
        Ok(RawIe {
            ie_type,
            enterprise_id: None,
            data: data.into(),
        })
    }

    /// A vendor-specific IE. Fails for a type below 32768.
    pub fn vendor(
        ie_type: u16,
        enterprise_id: u16,
        data: impl Into<Vec<u8>>,
    ) -> Result<Self, WireError> {
        if ie_type < VENDOR_IE_TYPE_MIN {
            return Err(WireError::VendorMismatch { ie_type });
        }
        Ok(RawIe {
            ie_type,
            enterprise_id: Some(enterprise_id),
            data: data.into(),
        })
    }

    pub fn is_vendor(&self) -> bool {
        self.ie_type >= VENDOR_IE_TYPE_MIN
    }

    /// Octets this IE takes on the wire.
    pub fn wire_len(&self) -> usize {
        4 + if self.enterprise_id.is_some() { 2 } else { 0 } + self.data.len()
    }

    /// Append the IE. Fails if the vendor flag and the type disagree or the content does not fit the 16-bit length.
    pub fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        if self.is_vendor() != self.enterprise_id.is_some() {
            return Err(WireError::VendorMismatch {
                ie_type: self.ie_type,
            });
        }
        w.tlv(self.ie_type, self.enterprise_id, |w| {
            w.put_bytes(&self.data);
            Ok(())
        })
    }

    pub fn as_ref(&self) -> IeRef<'_> {
        IeRef {
            ie_type: self.ie_type,
            enterprise_id: self.enterprise_id,
            data: &self.data,
        }
    }
}

/// An IE borrowed from the input: the same fields as [`RawIe`] without the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeRef<'a> {
    pub ie_type: u16,
    pub enterprise_id: Option<u16>,
    pub data: &'a [u8],
}

impl IeRef<'_> {
    pub fn to_raw(&self) -> RawIe {
        RawIe {
            ie_type: self.ie_type,
            enterprise_id: self.enterprise_id,
            data: self.data.to_vec(),
        }
    }

    /// A reader over the content, for a leaf IE decoder or for the children of a grouped IE.
    pub fn reader(&self) -> Reader<'_> {
        Reader::new(self.data)
    }
}

/// Read one IE. The errors carry the IE type where it is known, because clause 7.6.7 wants it in the "Invalid length" response:
/// an IE whose Length is larger than what is left of the message can be identified (the Offending IE), a shorter one often cannot.
pub fn read_ie<'a>(r: &mut Reader<'a>) -> Result<IeRef<'a>, WireError> {
    if r.remaining() < 4 {
        return Err(WireError::IeHeaderTruncated {
            available: r.remaining(),
        });
    }
    let ie_type = r.u16()?;
    let declared = usize::from(r.u16()?);
    if declared > r.remaining() {
        return Err(WireError::IeLength {
            ie_type,
            declared,
            available: r.remaining(),
        });
    }
    let mut body = r.sub(declared)?;
    let enterprise_id = if ie_type >= VENDOR_IE_TYPE_MIN {
        if declared < 2 {
            return Err(WireError::VendorIeTooShort { ie_type, declared });
        }
        Some(body.u16()?)
    } else {
        None
    };
    Ok(IeRef {
        ie_type,
        enterprise_id,
        data: body.rest(),
    })
}

/// Iterator over the IEs of a message body or of a grouped IE's content. After the first error it yields nothing more.
#[derive(Debug, Clone)]
pub struct IeIter<'a> {
    r: Reader<'a>,
    failed: bool,
}

impl<'a> IeIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        IeIter {
            r: Reader::new(buf),
            failed: false,
        }
    }
}

impl<'a> Iterator for IeIter<'a> {
    type Item = Result<IeRef<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.r.is_empty() {
            return None;
        }
        let item = read_ie(&mut self.r);
        self.failed = item.is_err();
        Some(item)
    }
}

/// All IEs of a body, in order (order and repeated IEs are kept: a repeated IE is a list member, clause 7.6.10).
pub fn parse_ies(buf: &[u8]) -> Result<Vec<RawIe>, WireError> {
    IeIter::new(buf).map(|ie| ie.map(|i| i.to_raw())).collect()
}

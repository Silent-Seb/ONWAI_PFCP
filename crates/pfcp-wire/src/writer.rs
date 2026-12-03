use crate::{VENDOR_IE_TYPE_MIN, WireError};

/// A growing output buffer with big-endian puts and length-prefixed IEs (the length is patched in after the content is written).
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Self {
        Writer {
            buf: Vec::with_capacity(n),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Low 24 bits of `v`, big-endian; the caller has checked the range.
    pub fn put_u24(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes()[1..]);
    }

    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    /// Write a 3GPP-defined IE (type below 32768): type, length, then whatever `body` writes. The length is patched afterwards.
    pub fn ie<F>(&mut self, ie_type: u16, body: F) -> Result<(), WireError>
    where
        F: FnOnce(&mut Writer) -> Result<(), WireError>,
    {
        if ie_type >= VENDOR_IE_TYPE_MIN {
            return Err(WireError::VendorMismatch { ie_type });
        }
        self.tlv(ie_type, None, body)
    }

    /// Write a vendor-specific IE (type 32768 and up): type, length, Enterprise ID, then `body`. The length counts the Enterprise ID.
    pub fn vendor_ie<F>(
        &mut self,
        ie_type: u16,
        enterprise_id: u16,
        body: F,
    ) -> Result<(), WireError>
    where
        F: FnOnce(&mut Writer) -> Result<(), WireError>,
    {
        if ie_type < VENDOR_IE_TYPE_MIN {
            return Err(WireError::VendorMismatch { ie_type });
        }
        self.tlv(ie_type, Some(enterprise_id), body)
    }

    /// Like [`Writer::ie`] for a body that fails with its own error type (it must be convertible from [`WireError`]); a failing body
    /// leaves nothing behind. This is what the IE codecs use.
    pub fn ie_try<E, F>(&mut self, ie_type: u16, body: F) -> Result<(), E>
    where
        E: From<WireError>,
        F: FnOnce(&mut Writer) -> Result<(), E>,
    {
        if ie_type >= VENDOR_IE_TYPE_MIN {
            return Err(WireError::VendorMismatch { ie_type }.into());
        }
        self.tlv(ie_type, None, body)
    }

    pub(crate) fn tlv<E, F>(
        &mut self,
        ie_type: u16,
        enterprise_id: Option<u16>,
        body: F,
    ) -> Result<(), E>
    where
        E: From<WireError>,
        F: FnOnce(&mut Writer) -> Result<(), E>,
    {
        let start = self.buf.len();
        self.put_u16(ie_type);
        self.put_u16(0);
        if let Some(e) = enterprise_id {
            self.put_u16(e);
        }
        if let Err(e) = body(self) {
            self.buf.truncate(start);
            return Err(e);
        }
        let n = self.buf.len() - start - 4;
        match u16::try_from(n) {
            Ok(n) => {
                self.buf[start + 2..start + 4].copy_from_slice(&n.to_be_bytes());
                Ok(())
            }
            Err(_) => {
                self.buf.truncate(start);
                Err(WireError::ValueTooLarge {
                    what: "IE length",
                    value: n as u64,
                    max: u64::from(u16::MAX),
                }
                .into())
            }
        }
    }
}

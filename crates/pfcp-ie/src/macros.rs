/// An IE that is one integer (unsigned, or signed two's complement when `$int` is `i32`/`i64`) in the first octets of its value (`$len` octets, big-endian); further octets are skipped.
macro_rules! int_ie {
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, $int:ty, range $lo:expr, $hi:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(pub $int);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                const N: usize = ::core::mem::size_of::<$int>();
                match data.first_chunk::<N>() {
                    Some(b) => Ok($name(<$int>::from_be_bytes(*b))),
                    None => Err($crate::IeError::Length {
                        ie: $label,
                        expected: concat!("at least ", stringify!($int), " width"),
                        got: data.len(),
                    }),
                }
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_bytes(&self.0.to_be_bytes());
                Ok(())
            }

            fn validate(&self) -> Result<(), $crate::IeError> {
                if !($lo..=$hi).contains(&self.0) {
                    return Err($crate::IeError::invalid($label, concat!("the value is outside ", stringify!($lo), " to ", stringify!($hi))));
                }
                Ok(())
            }
        }
    };
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, $int:ty
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(pub $int);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                const N: usize = ::core::mem::size_of::<$int>();
                match data.first_chunk::<N>() {
                    Some(b) => Ok($name(<$int>::from_be_bytes(*b))),
                    None => Err($crate::IeError::Length {
                        ie: $label,
                        expected: concat!("at least ", stringify!($int), " width"),
                        got: data.len(),
                    }),
                }
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_bytes(&self.0.to_be_bytes());
                Ok(())
            }
        }
    };
}
pub(crate) use int_ie;

/// An IE whose value is an octet string, kept as it is (`pub Vec<u8>`).
macro_rules! bytes_ie {
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, Debug)]
        pub struct $name(pub Vec<u8>);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                Ok($name(data.to_vec()))
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_bytes(&self.0);
                Ok(())
            }
        }
    };
}
pub(crate) use bytes_ie;

/// An IE that is an octet string whose text format the clause names: `check` (a function from the octets to `Err(reason)`) is run by
/// `validate`, i.e. when sending; decoding takes any octets.
macro_rules! text_ie {
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, check $check:path
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, Debug)]
        pub struct $name(pub Vec<u8>);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                Ok($name(data.to_vec()))
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_bytes(&self.0);
                Ok(())
            }

            fn validate(&self) -> Result<(), $crate::IeError> {
                $check(&self.0).map_err(|reason| $crate::IeError::invalid($label, reason))
            }
        }
    };
}
pub(crate) use text_ie;

/// An IE that is one NTP timestamp in seconds (4 octets, RFC 5905 clause 6).
macro_rules! ntp_ie {
    ($(#[$meta:meta])* $name:ident, type $ty:expr, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub $crate::NtpTimestamp);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                Ok($name($crate::NtpTimestamp(::pfcp_wire::Reader::new(data).u32()?)))
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_u32((self.0).0);
                Ok(())
            }
        }
    };
}
pub(crate) use ntp_ie;

/// An IE that is a small unsigned value in the low `$mask` bits of the first octet; the other bits are spare (ignored on decode, 0 on
/// encode). Values above the mask are refused on encode. The constants and names of the table are added with a separate `impl`.
macro_rules! bits_ie {
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, mask $mask:expr, range $lo:expr, $hi:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(pub u8);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                Ok($name(::pfcp_wire::Reader::new(data).u8()? & $mask))
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_u8(self.0);
                Ok(())
            }

            fn validate(&self) -> Result<(), $crate::IeError> {
                if !($lo..=$hi).contains(&self.0) {
                    return Err($crate::IeError::invalid($label, concat!("the value is outside ", stringify!($lo), " to ", stringify!($hi))));
                }
                Ok(())
            }
        }
    };
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, mask $mask:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(pub u8);

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                Ok($name(::pfcp_wire::Reader::new(data).u8()? & $mask))
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_u8(self.0);
                Ok(())
            }

            fn validate(&self) -> Result<(), $crate::IeError> {
                if self.0 > $mask {
                    return Err($crate::IeError::invalid($label, concat!("the value has only ", stringify!($mask), " as its largest value")));
                }
                Ok(())
            }
        }
    };
}
pub(crate) use bits_ie;

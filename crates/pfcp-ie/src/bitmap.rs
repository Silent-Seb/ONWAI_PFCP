use core::fmt;

/// One bit of a flag or feature IE, named as in the specification's figures and tables: `octet` counts as in the IE figures (the first
/// octet after the 4-octet IE header is octet 5, e.g. "5/1" in Table 8.2.25-1) and `bit` is 1 (least significant) to 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bit {
    pub octet: u8,
    pub bit: u8,
    pub name: &'static str,
}

impl Bit {
    pub const fn new(octet: u8, bit: u8, name: &'static str) -> Bit {
        assert!(octet >= 5 && bit >= 1 && bit <= 8);
        Bit { octet, bit, name }
    }

    fn index(self) -> usize {
        usize::from(self.octet - 5)
    }

    fn mask(self) -> u8 {
        1 << (self.bit - 1)
    }
}

/// The octets of a flag or feature value. Octets and bits this crate has no name for are kept, so decode then encode is lossless.
///
/// Two values are **equal** if the same bits are set: zero octets at the end do not count (a value built with `new()` has none, the same
/// value decoded from the wire has the zero octets that pad it to its minimum length).
#[derive(Clone, Default)]
pub struct Bitmap {
    octets: Vec<u8>,
}

impl Bitmap {
    fn significant(&self) -> &[u8] {
        let n = self
            .octets
            .iter()
            .rposition(|&o| o != 0)
            .map_or(0, |i| i + 1);
        &self.octets[..n]
    }
}

impl PartialEq for Bitmap {
    fn eq(&self, other: &Self) -> bool {
        self.significant() == other.significant()
    }
}

impl Eq for Bitmap {}

impl core::hash::Hash for Bitmap {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.significant().hash(state);
    }
}

impl Bitmap {
    pub fn from_octets(octets: impl Into<Vec<u8>>) -> Self {
        Bitmap {
            octets: octets.into(),
        }
    }

    pub fn octets(&self) -> &[u8] {
        &self.octets
    }

    pub fn get(&self, bit: Bit) -> bool {
        self.octets
            .get(bit.index())
            .is_some_and(|o| o & bit.mask() != 0)
    }

    /// Set or clear a bit; setting a bit in an octet beyond the current end extends the value with zero octets.
    pub fn set(&mut self, bit: Bit, on: bool) {
        if on {
            if self.octets.len() <= bit.index() {
                self.octets.resize(bit.index() + 1, 0);
            }
            self.octets[bit.index()] |= bit.mask();
        } else if let Some(o) = self.octets.get_mut(bit.index()) {
            *o &= !bit.mask();
        }
    }

    /// True if no bit at all is set (octets that are all zero count as empty).
    pub fn is_empty(&self) -> bool {
        self.octets.iter().all(|&o| o == 0)
    }

    /// The octets to put on the wire: at least `min` of them.
    pub(crate) fn padded(&self, min: usize) -> Vec<u8> {
        let mut v = self.octets.clone();
        if v.len() < min {
            v.resize(min, 0);
        }
        v
    }

    /// The names of the set bits among `known`, and the number of set bits that are not among them.
    pub fn describe(&self, known: &[Bit]) -> (Vec<&'static str>, u32) {
        let names: Vec<&'static str> = known
            .iter()
            .filter(|b| self.get(**b))
            .map(|b| b.name)
            .collect();
        let total: u32 = self.octets.iter().map(|o| o.count_ones()).sum();
        (names.clone(), total - names.len() as u32)
    }
}

impl fmt::Debug for Bitmap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bitmap(")?;
        for (i, o) in self.octets.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{o:02x}")?;
        }
        f.write_str(")")
    }
}

/// The check of an IE that the table of IE types calls "Fixed" (clause 8.1.2: "a fixed set of fields, and a fixed number of octets"):
/// a value to be sent has no octet beyond the `n` defined ones, which a received value may have (it is kept, not rejected).
pub(crate) fn fixed_octets(
    ie: &'static str,
    octets: &[u8],
    n: usize,
) -> Result<(), crate::IeError> {
    if octets.len() > n {
        return Err(crate::IeError::invalid(
            ie,
            "longer than the fixed number of octets of this IE",
        ));
    }
    Ok(())
}

/// Define a flag or feature IE: a newtype around a [`Bitmap`] with a constant per named bit.
///
/// `min` is the number of octets the value has at least (shorter received values are an invalid length; shorter constructed values
/// are padded with zero octets on encode).
macro_rules! bitmap_ie {
    (
        $(#[$meta:meta])*
        $name:ident, type $ty:expr, $label:expr, min $min:expr;
        $( @check |$chk:ident| $check:block )?
        $( $(#[$bmeta:meta])* $bit:ident = ($octet:expr, $b:expr); )*
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, Default)]
        pub struct $name {
            bits: $crate::Bitmap,
        }

        impl $name {
            $( $(#[$bmeta])* pub const $bit: $crate::Bit = $crate::Bit::new($octet, $b, stringify!($bit)); )*
            /// Every bit this crate names, in the order of the specification.
            pub const KNOWN: &'static [$crate::Bit] = &[ $( Self::$bit ),* ];

            pub fn new() -> Self {
                Self::default()
            }

            /// The value with `bit` set (builder style).
            #[must_use]
            pub fn with(mut self, bit: $crate::Bit) -> Self {
                self.bits.set(bit, true);
                self
            }

            pub fn contains(&self, bit: $crate::Bit) -> bool {
                self.bits.get(bit)
            }

            pub fn insert(&mut self, bit: $crate::Bit) {
                self.bits.set(bit, true);
            }

            pub fn remove(&mut self, bit: $crate::Bit) {
                self.bits.set(bit, false);
            }

            /// True if no bit is set.
            pub fn is_empty(&self) -> bool {
                self.bits.is_empty()
            }

            /// The value as octets, first octet = octet 5 of the IE.
            pub fn octets(&self) -> &[u8] {
                self.bits.octets()
            }

            pub fn from_octets(octets: impl Into<Vec<u8>>) -> Self {
                $name { bits: $crate::Bitmap::from_octets(octets) }
            }

            /// Names of the set bits this crate knows.
            pub fn names(&self) -> Vec<&'static str> {
                self.bits.describe(Self::KNOWN).0
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                let (names, unknown) = self.bits.describe(Self::KNOWN);
                write!(f, "{}{:?}", $label, names)?;
                if unknown > 0 {
                    write!(f, "+{unknown} unnamed")?;
                }
                Ok(())
            }
        }

        impl $crate::Ie for $name {
            const TYPE: u16 = $ty;
            const NAME: &'static str = $label;

            fn decode_value(data: &[u8]) -> Result<Self, $crate::IeError> {
                if data.len() < $min {
                    return Err($crate::IeError::Length { ie: $label, expected: concat!("at least ", $min), got: data.len() });
                }
                Ok($name { bits: $crate::Bitmap::from_octets(data) })
            }

            fn encode_value(&self, w: &mut ::pfcp_wire::Writer) -> Result<(), $crate::IeError> {
                w.put_bytes(&self.bits.padded($min));
                Ok(())
            }

            $(
                fn validate(&self) -> Result<(), $crate::IeError> {
                    let $chk = self;
                    $check
                }
            )?
        }
    };
}
pub(crate) use bitmap_ie;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_zero_octets_do_not_make_values_different() {
        let a = Bitmap::from_octets(vec![0x04]);
        let b = Bitmap::from_octets(vec![0x04, 0x00, 0x00]);
        assert_eq!(a, b);
        assert_ne!(a, Bitmap::from_octets(vec![0x04, 0x01]));
        assert_ne!(a, Bitmap::from_octets(vec![0x00, 0x04]));
        assert_eq!(Bitmap::default(), Bitmap::from_octets(vec![0, 0]));
        // the octets themselves are kept for the encoder
        assert_eq!(b.octets(), &[0x04, 0x00, 0x00]);
    }
}

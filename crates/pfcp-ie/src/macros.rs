/// An IE that is one unsigned integer in the first octets of its value (`$len` octets, big-endian); further octets are skipped.
macro_rules! uint_ie {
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
pub(crate) use uint_ie;

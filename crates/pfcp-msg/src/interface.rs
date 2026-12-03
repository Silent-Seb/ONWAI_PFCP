/// A PFCP reference point. TS 29.244 tables mark, for every message and IE, on which of these it applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Interface {
    /// SGW-C to SGW-U (4G CUPS).
    Sxa,
    /// PGW-C to PGW-U (4G CUPS).
    Sxb,
    /// TDF-C to TDF-U (4G CUPS).
    Sxc,
    /// SMF to UPF (5G).
    N4,
    /// MB-SMF to MB-UPF (5G multicast/broadcast).
    N4mb,
}

impl Interface {
    pub const ALL: [Interface; 5] = [
        Interface::Sxa,
        Interface::Sxb,
        Interface::Sxc,
        Interface::N4,
        Interface::N4mb,
    ];

    /// The position of this interface in the `appl` arrays of the generated tables (Sxa, Sxb, Sxc, N4, N4mb).
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn name(self) -> &'static str {
        match self {
            Interface::Sxa => "Sxa",
            Interface::Sxb => "Sxb",
            Interface::Sxc => "Sxc",
            Interface::N4 => "N4",
            Interface::N4mb => "N4mb",
        }
    }

    /// True for the EPC CUPS reference points.
    pub const fn is_4g(self) -> bool {
        matches!(self, Interface::Sxa | Interface::Sxb | Interface::Sxc)
    }
}

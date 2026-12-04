/// A PFCP reference point. TS 29.244 tables mark, for every message and IE, on which of these it applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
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
    /// A combined SGW-C/PGW-C to SGW-U/PGW-U pair with one association for both reference points (4G CUPS). A message or IE is accepted if
    /// Sxa **or** Sxb defines it; a mandatory IE is required only where Sxa **and** Sxb both define it (the sender may be on either).
    /// Not part of [`Interface::ALL`], which lists the five reference points of the specification.
    SxaSxb,
}

impl Interface {
    pub const ALL: [Interface; 5] = [
        Interface::Sxa,
        Interface::Sxb,
        Interface::Sxc,
        Interface::N4,
        Interface::N4mb,
    ];

    /// The positions in the `appl` arrays of the generated tables (Sxa, Sxb, Sxc, N4, N4mb) that this interface stands for.
    const fn positions(self) -> &'static [usize] {
        match self {
            Interface::Sxa => &[0],
            Interface::Sxb => &[1],
            Interface::Sxc => &[2],
            Interface::N4 => &[3],
            Interface::N4mb => &[4],
            Interface::SxaSxb => &[0, 1],
        }
    }

    /// Does an item with this applicability (`appl`: Sxa, Sxb, Sxc, N4, N4mb) exist on this interface? On [`Interface::SxaSxb`]: on Sxa or
    /// on Sxb.
    pub fn applies_in(self, appl: &[bool; 5]) -> bool {
        self.positions().iter().any(|&p| appl[p])
    }

    /// Does it exist on every reference point this interface stands for (the same as [`Interface::applies_in`] except for
    /// [`Interface::SxaSxb`], where it has to be on Sxa and on Sxb)? A mandatory IE is required only then.
    pub fn applies_everywhere_in(self, appl: &[bool; 5]) -> bool {
        self.positions().iter().all(|&p| appl[p])
    }

    pub const fn name(self) -> &'static str {
        match self {
            Interface::Sxa => "Sxa",
            Interface::Sxb => "Sxb",
            Interface::Sxc => "Sxc",
            Interface::N4 => "N4",
            Interface::N4mb => "N4mb",
            Interface::SxaSxb => "Sxa/Sxb",
        }
    }

    /// True for the EPC CUPS reference points.
    pub const fn is_4g(self) -> bool {
        matches!(
            self,
            Interface::Sxa | Interface::Sxb | Interface::Sxc | Interface::SxaSxb
        )
    }
}

//! The tables of the store.

use core::fmt;

/// A table. Every key is fixed-width except in [`ColumnFamily::Metadata`], so a range over a
/// table's big-endian slot prefix is a range over slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ColumnFamily {
    /// Block root → SSZ `SignedBeaconBlock`.
    Blocks,
    /// Block root → SSZ `SignedExecutionPayloadEnvelope` of that block.
    Envelopes,
    /// Block root → SSZ `BeaconState`, the block's post-state. Held for the anchor only.
    States,
    /// Slot → root of the canonical block at that slot.
    CanonicalBlocks,
    /// Slot ‖ block root → nothing: the blocks to replay into fork choice after a restart,
    /// in slot order.
    ForkChoiceBlocks,
    /// XMSS public key → the next unused leaf of that key.
    XmssLeaves,
    /// Named single values.
    Metadata,
}

impl ColumnFamily {
    pub const ALL: [Self; 7] = [
        Self::Blocks,
        Self::Envelopes,
        Self::States,
        Self::CanonicalBlocks,
        Self::ForkChoiceBlocks,
        Self::XmssLeaves,
        Self::Metadata,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Blocks => "blocks",
            Self::Envelopes => "envelopes",
            Self::States => "states",
            Self::CanonicalBlocks => "canonical_blocks",
            Self::ForkChoiceBlocks => "fork_choice_blocks",
            Self::XmssLeaves => "xmss_leaves",
            Self::Metadata => "metadata",
        }
    }

    /// Whether the table's values are worth compressing. XMSS signatures and payloads are
    /// most of a block and of an envelope, and are close to random; a state is not.
    #[must_use]
    pub const fn compressed(self) -> bool {
        match self {
            Self::Blocks | Self::Envelopes | Self::XmssLeaves => false,
            Self::States | Self::CanonicalBlocks | Self::ForkChoiceBlocks | Self::Metadata => true,
        }
    }

    /// The width of the table's keys, where it is fixed.
    #[must_use]
    pub const fn key_width(self) -> Option<usize> {
        match self {
            Self::Blocks | Self::Envelopes | Self::States => Some(32),
            Self::CanonicalBlocks => Some(8),
            Self::ForkChoiceBlocks => Some(40),
            Self::XmssLeaves => Some(36),
            Self::Metadata => None,
        }
    }
}

impl fmt::Display for ColumnFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The range check: the hidden range the configuration names must lie
//! inside the partition the hidden kernel's own sysfs reports, and that
//! partition inside its disk; a range on a whole disk is accepted only on a
//! disk with no partition, so it can overlap none. A wrong `d0` is the one
//! failure no layer of the fence would refuse, so the check is proved with
//! Kani for every `u64` (`range_proofs.rs`), not only tested, and so is
//! [`translate`], which places a crypt layer's sectors on the whole disk.

/// A span of 512-byte sectors on a whole disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Its first sector.
    pub start: u64,
    /// Its length.
    pub len: u64,
}

/// Why a range is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// A range of no sector.
    Empty,
    /// A span whose end does not fit a `u64`.
    Overflow,
    /// The range leaves its partition.
    OutsidePartition,
    /// The partition leaves its disk.
    PartitionOutsideDisk,
    /// The range leaves its partitionless disk.
    OutsideDisk,
    /// A whole-disk range on a disk with partitions.
    Partitioned,
}

/// A range that [`inside`] accepted; nothing else makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HiddenRange(Span);

impl HiddenRange {
    /// The accepted span.
    pub fn span(self) -> Span {
        self.0
    }
}

fn end(span: Span) -> Result<u64, Bad> {
    span.start.checked_add(span.len).ok_or(Bad::Overflow)
}

/// Check `range` against `partition` (`None` for a whole-disk range) and
/// the disk's `capacity`, `partitioned` saying whether it has partitions.
pub fn inside(
    range: Span,
    partition: Option<Span>,
    capacity: u64,
    partitioned: bool,
) -> Result<HiddenRange, Bad> {
    let range_end = end(range)?;
    let (outer, why) = match partition {
        Some(partition) if end(partition)? > capacity => return Err(Bad::PartitionOutsideDisk),
        Some(partition) => (partition, Bad::OutsidePartition),
        None if partitioned => return Err(Bad::Partitioned),
        None => (Span { start: 0, len: capacity }, Bad::OutsideDisk),
    };
    if range.len == 0 {
        return Err(Bad::Empty);
    }
    if range.start < outer.start || range_end > end(outer)? {
        return Err(why);
    }
    Ok(HiddenRange(range))
}

/// The span on the whole disk of a crypt layer that maps `len` sectors from
/// `offset` on the device it lies on: `partition`, or the whole disk when
/// `None`. The span holds exactly the layer's sectors, so that `d0`, which
/// maps it alone, reaches none before them (a VeraCrypt outer volume's data
/// in front of its hidden volume) and none after; checked as [`inside`]
/// checks it.
pub fn translate(
    partition: Option<Span>,
    offset: u64,
    len: u64,
    capacity: u64,
    partitioned: bool,
) -> Result<HiddenRange, Bad> {
    let base = partition.map_or(0, |partition| partition.start);
    let start = base.checked_add(offset).ok_or(Bad::Overflow)?;
    inside(Span { start, len }, partition, capacity, partitioned)
}

#[cfg(kani)]
#[path = "range_proofs.rs"]
mod proofs;

#[cfg(test)]
#[path = "range_tests.rs"]
mod tests;

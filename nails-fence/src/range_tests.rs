// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn span(start: u64, len: u64) -> Span {
    Span { start, len }
}

/// Partition 2 of a 4 GiB disk, sectors 2048 to 4196351.
const PART: Span = Span { start: 2048, len: 4194304 };
const DISK: u64 = 8388608;

#[test]
fn a_range_inside_its_partition_is_accepted_up_to_both_edges() {
    for range in [PART, span(2048, 1), span(4196351, 1), span(4096, 8192)] {
        let accepted = inside(range, Some(PART), DISK, true).unwrap();
        assert_eq!(accepted.span(), range);
    }
}

#[test]
fn a_range_one_sector_off_either_edge_is_refused() {
    for range in [span(2047, 1), span(2047, 4194305), span(2048, 4194305), span(4196352, 1)] {
        assert_eq!(inside(range, Some(PART), DISK, true), Err(Bad::OutsidePartition), "{range:?}");
    }
}

#[test]
fn a_partition_that_ends_where_its_disk_ends_is_inside_it() {
    assert_eq!(inside(PART, Some(PART), 4196352, true).unwrap().span(), PART);
}

#[test]
fn a_partition_past_its_disk_or_an_overflowing_span_is_refused() {
    assert_eq!(inside(PART, Some(PART), 4196351, true), Err(Bad::PartitionOutsideDisk));
    let huge = span(u64::MAX, 1);
    assert_eq!(inside(huge, Some(PART), DISK, true), Err(Bad::Overflow));
    assert_eq!(inside(PART, Some(huge), u64::MAX, true), Err(Bad::Overflow));
    assert_eq!(inside(span(2048, 0), Some(PART), DISK, true), Err(Bad::Empty));
}

#[test]
fn a_whole_disk_range_is_accepted_only_on_a_disk_without_partitions() {
    let whole = span(0, DISK);
    assert_eq!(inside(whole, None, DISK, false).unwrap().span(), whole);
    assert_eq!(inside(span(2048, 8), None, DISK, false).unwrap().span(), span(2048, 8));
    assert_eq!(inside(whole, None, DISK, true), Err(Bad::Partitioned));
    assert_eq!(inside(span(1, DISK), None, DISK, false), Err(Bad::OutsideDisk));
    assert_eq!(inside(span(0, 0), None, DISK, false), Err(Bad::Empty));
}

#[test]
fn translate_adds_the_partition_start_to_the_layer_offset() {
    let accepted = translate(Some(PART), 1_000_000, 2048, DISK, true).unwrap();
    assert_eq!(accepted.span(), span(1_002_048, 2048));
    assert_eq!(translate(None, 64, 100, 1000, false).unwrap().span(), span(64, 100));
}

#[test]
fn translate_refuses_a_layer_past_its_device_or_an_overflowing_offset() {
    assert_eq!(translate(Some(PART), 4194304, 1, DISK, true), Err(Bad::OutsidePartition));
    assert_eq!(translate(Some(PART), 4194303, 1, DISK, true).unwrap().span(), span(4196351, 1));
    assert_eq!(translate(Some(PART), u64::MAX, 1, DISK, true), Err(Bad::Overflow));
    assert_eq!(translate(None, 900, 101, 1000, false), Err(Bad::OutsideDisk));
    assert_eq!(translate(None, 0, 1, 1000, true), Err(Bad::Partitioned));
}

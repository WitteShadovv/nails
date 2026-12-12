// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The range check proved with Kani (`just kani`) for every input.

use super::*;

fn any_span() -> Span {
    Span { start: kani::any(), len: kani::any() }
}

/// An accepted range is the given one, not empty, and lies inside its
/// partition, which lies inside the disk; or, with no partition, inside a
/// disk that has none. The sums are taken in `u128`, where they cannot
/// overflow.
#[kani::proof]
fn an_accepted_range_lies_inside_its_partition_and_disk() {
    let range = any_span();
    let partition = if kani::any() { Some(any_span()) } else { None };
    let capacity: u64 = kani::any();
    let partitioned: bool = kani::any();
    let Ok(accepted) = inside(range, partition, capacity, partitioned) else {
        return;
    };
    let wide = |x: u64| u128::from(x);
    let span = accepted.span();
    assert_eq!(span, range);
    assert!(span.len > 0);
    let span_end = wide(span.start) + wide(span.len);
    match partition {
        Some(part) => {
            kani::cover!(true, "a range in a partition is accepted");
            let part_end = wide(part.start) + wide(part.len);
            assert!(part.start <= span.start && span_end <= part_end);
            assert!(part_end <= wide(capacity));
        }
        None => {
            kani::cover!(true, "a range on a whole disk is accepted");
            assert!(!partitioned);
            assert!(span_end <= wide(capacity));
        }
    }
}

/// A translated span is exactly the layer's sectors on the whole disk: it
/// starts at the device's start plus the layer's offset and is as long as
/// the layer, so every sector the layer maps is in it and no sector in front
/// of the offset (an outer volume's data) or past the layer's end is; and it
/// lies inside the device. Sums in `u128`.
#[kani::proof]
fn a_translated_span_is_exactly_the_layers_sectors() {
    let partition = if kani::any() { Some(any_span()) } else { None };
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let capacity: u64 = kani::any();
    let partitioned: bool = kani::any();
    let Ok(accepted) = translate(partition, offset, len, capacity, partitioned) else {
        return;
    };
    let wide = |x: u64| u128::from(x);
    let span = accepted.span();
    let base = partition.map_or(0, |part| part.start);
    assert_eq!(wide(span.start), wide(base) + wide(offset));
    assert_eq!(span.len, len);
    let sector: u64 = kani::any();
    let on_disk = wide(span.start) + wide(sector);
    if sector < len {
        assert!(on_disk < wide(span.start) + wide(span.len));
    }
    let disk_sector: u64 = kani::any();
    let mapped = wide(disk_sector) >= wide(span.start)
        && wide(disk_sector) < wide(span.start) + wide(span.len);
    if wide(disk_sector) < wide(base) + wide(offset) {
        assert!(!mapped);
    }
    match partition {
        Some(part) => {
            kani::cover!(offset > 0, "a layer past an outer volume's data is translated");
            assert!(wide(span.start) + wide(span.len) <= wide(part.start) + wide(part.len));
        }
        None => {
            kani::cover!(true, "a layer on a whole disk is translated");
            assert!(!partitioned);
            assert!(wide(span.start) + wide(span.len) <= wide(capacity));
        }
    }
}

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

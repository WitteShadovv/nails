// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tripwire's rule proved with Kani (`just kani`) for every counter.

use super::*;

fn any_counters() -> Counters {
    Counters { written: kani::any(), discarded: kani::any() }
}

fn any_base() -> Baseline {
    let dev = DevNum { major: kani::any(), minor: kani::any() };
    Baseline { disk: (dev, any_counters()), d0: (dev, any_counters()) }
}

fn any_sample() -> Sample {
    Sample {
        d0: [any_counters(), any_counters()],
        in_flight: [kani::any(), kani::any()],
        disk: any_counters(),
        max_sectors_kb: kani::any(),
        counted: kani::any(),
    }
}

/// While the mapping is quiet, one sector written to the disk past the
/// mapping is an alarm: a sample passes only when the disk wrote exactly as
/// many sectors since the baseline as the mapping did, and neither
/// discarded one.
#[kani::proof]
fn a_quiet_sample_passes_only_without_a_single_foreign_sector() {
    let (base, now) = (any_base(), any_sample());
    let seen = Seen { disk: any_counters(), d0: any_counters() };
    let quiet = now.in_flight == [0, 0] && now.d0[0].written == now.d0[1].written;
    kani::assume(quiet);
    if judge(&base, &seen, &now).is_ok() {
        let disk = now.disk.written - base.disk.1.written;
        let mapped = now.d0[0].written - base.d0.1.written;
        assert!(disk == mapped);
        assert!(now.disk.discarded == base.disk.1.discarded);
        assert!(now.d0[1].discarded == base.d0.1.discarded);
        assert!(now.counted);
        kani::cover!(disk > 0, "a disk written through the mapping passes");
    }
}

/// While the mapping writes, the sectors that pass unexplained are at most
/// what its writes under way can account for, and a counter that went back
/// is an alarm: for up to 255 writes under way and requests of up to 64 MiB,
/// both past what a kernel's queue takes. Sums in `u128`.
#[kani::proof]
fn a_busy_sample_passes_only_what_writes_under_way_can_explain() {
    let few = || u64::from(kani::any::<u8>());
    let max_sectors_kb = u64::from(kani::any::<u16>());
    let (base, now) = (any_base(), any_sample());
    let now = Sample { in_flight: [few(), few()], max_sectors_kb, ..now };
    let seen = Seen { disk: any_counters(), d0: any_counters() };
    let Ok(next) = judge(&base, &seen, &now) else {
        return;
    };
    let wide = |x: u64| u128::from(x);
    let foreign = now.disk.written - base.disk.1.written - (now.d0[0].written - base.d0.1.written);
    let writes = wide(now.in_flight[0].max(now.in_flight[1]));
    let each = wide(WRITE_FLOOR).max(2 * wide(now.max_sectors_kb));
    let counted = wide(now.d0[1].written) - wide(now.d0[0].written);
    assert!(wide(foreign) <= writes * each + counted);
    assert!(now.disk.written >= seen.disk.written && now.d0[0].written >= seen.d0.written);
    assert!(next.disk == now.disk && next.d0 == now.d0[1]);
    kani::cover!(foreign > 0, "a write under way passes");
}

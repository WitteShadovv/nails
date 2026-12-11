// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// The reference vector of the SipHash paper (key 00..0f, the message
/// 00..0e).
#[test]
fn siphash24_gives_the_reference_value() {
    let key: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let message: Vec<u8> = (0..15).collect();
    assert_eq!(siphash24(&message, &key), 0xa129_ca61_49be_45e5);
    assert_eq!(siphash24(&[], &key), 0x726f_db47_dd0e_0e31);
}

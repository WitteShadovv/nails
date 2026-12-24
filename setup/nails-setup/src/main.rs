// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The `nails-setup` binary.
//!
//! `nails-setup card` prints the posture card ([`nails_setup::card`]). The
//! guided create flow is not available yet: without an argument, the
//! binary reports its version and that.

fn main() {
    if std::env::args().nth(1).as_deref() == Some("card") {
        print!("{}", nails_setup::card::render());
        return;
    }
    println!(
        "nails-setup {}: guided setup for a nails hidden volume.",
        env!("CARGO_PKG_VERSION")
    );
    println!("The guided create flow is not available in this build yet.");
    println!("`nails-setup card` prints the posture card for the decoy, step 0.");
}

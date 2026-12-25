// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! How the operator puts words on this system's kernel command line.

/// What to do to add `words`, for every way a supported system sets its
/// kernel command line. The first way that fits is the one: an Arch whose
/// GRUB starts a unified kernel image has `/etc/default/grub` too, and what
/// that says does nothing there.
pub fn add(words: &[&str]) -> String {
    let line = words.join(" ");
    format!(
        "add {line} to the kernel command line, then restart: in a Nix configuration, \
         boot.kernelParams = [ \"{}\" ]; and rebuild; with grubby, grubby --update-kernel=ALL \
         --args=\"{line}\"; with /etc/kernel/cmdline, which Arch can have with GRUB too, add it \
         there, then build the boot image again (mkinitcpio -P or kernel-install add-all); \
         without that file and with /etc/default/grub, add it to GRUB_CMDLINE_LINUX there, then \
         run update-grub or grub-mkconfig -o /boot/grub/grub.cfg; with systemd-boot otherwise, \
         add it to the options line of the boot entry",
        words.join("\" \"")
    )
}

/// What turns the IOMMU on. Of the two words each acts only on its own
/// vendor's processors.
pub fn iommu_on() -> String {
    format!(
        "turn on VT-d (on AMD: the IOMMU) in the firmware's settings, and {}; without its word a \
         kernel that is off by default leaves devices in passthrough even when the firmware \
         turned VT-d on; do not use iommu=pt or iommu.passthrough=1",
        add(&["intel_iommu=on", "amd_iommu=force_isolation"])
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_place_names_every_word() {
        let text = super::add(&["a=on", "b"]);
        for part in [
            "add a=on b to the kernel command line",
            "boot.kernelParams = [ \"a=on\" \"b\" ];",
            "/etc/default/grub",
            "update-grub or grub-mkconfig -o /boot/grub/grub.cfg",
            "grubby --update-kernel=ALL --args=\"a=on b\"",
            "/etc/kernel/cmdline",
            "mkinitcpio -P",
            "the options line of the boot entry",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(
            text.find("/etc/kernel/cmdline") < text.find("/etc/default/grub"),
            "{text}"
        );
    }
}

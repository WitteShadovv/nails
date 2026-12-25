// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_constant_holds_every_word_once_and_nothing_that_selects_output() {
    let words: Vec<&str> = HIDDEN.split(' ').collect();
    assert_eq!(
        words,
        [
            "efi=noruntime",
            "erst_disable",
            "init_on_free=1",
            "sysctl.kernel.ctrl-alt-del=0",
            "sysctl.kernel.kexec_load_disabled=1",
            "nohibernate",
            "raid=noautodetect",
            "luks=no",
            "fstab=no",
            "systemd.gpt_auto=0",
            "systemd.restore_state=0",
            "pstore.backend=none",
            "ipmi_msghandler.panic_op=none",
            "panic=0",
            "oops=panic",
            "intel_iommu=on",
            "amd_iommu=force_isolation",
            "iommu.passthrough=0",
            "iommu.strict=1",
            "pci_stub.ids=10de:ffffffff",
            "module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,nouveau,nova_core,nova_drm,\
             pvpanic_mmio,pvpanic_pci,firmware_attributes_class,gsmi",
        ]
    );
    assert!(words.iter().all(|word| !is_output(word)));
}

#[test]
fn only_the_output_words_are_output_words() {
    for word in [
        "quiet",
        "loglevel=0",
        "loglevel=7",
        "console=tty0",
        "console=tty1",
        "console=ttyS0",
        "console=ttyS0,115200",
        "console=ttyS0,115200n8",
        "console=ttyAMA0,115200",
        "console=ttyUSB12",
    ] {
        assert!(is_output(word), "{word}");
    }
    for word in [
        "",
        "Quiet",
        "quiet=1",
        "loglevel=8",
        "loglevel=",
        "loglevel=07",
        "console=",
        "console=tty",
        "console=ttyS",
        "console=hvc0",
        "console=ttyS0,",
        "console=ttyS0,115200 n8",
        "console=ttyS0,115200,n8",
        "console=ttyS0x",
        "console=\"ttyS0\"",
        "console=tty0;",
        "dm-mod.create=d0,,,rw,0 8 linear 8:0 0",
        "pstore_blk.blkdev=/dev/sda",
        "init=/bin/sh",
        "rd.break",
        "single",
    ] {
        assert!(!is_output(word), "{word:?}");
    }
}

#[test]
fn compose_keeps_only_the_decoy_s_output_words_in_their_order() {
    let decoy = "BOOT_IMAGE=/vmlinuz root=UUID=x ro console=tty0 quiet splash \
                 console=ttyS0,115200n8 loglevel=3 rd.luks.uuid=y";
    assert_eq!(
        compose(decoy, ",nvme,vmd", PROFILE_INIT),
        format!("{HIDDEN},nvme,vmd console=tty0 quiet loglevel=3")
    );
    for storage in STORAGE {
        assert_eq!(compose("", storage, PROFILE_INIT), format!("{HIDDEN}{storage}"));
        let line = check(&compose(decoy, storage, PROFILE_INIT)).unwrap();
        assert_eq!(line, (storage, false));
    }
}

#[test]
fn the_storage_forms_keep_the_nvme_and_vmd_drivers_unless_the_disk_needs_them() {
    assert_eq!(STORAGE, [",nvme,vmd", ",vmd", ""]);
    assert!(HIDDEN.ends_with(
        " module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,\
                              nouveau,nova_core,nova_drm,pvpanic_mmio,pvpanic_pci,\
                              firmware_attributes_class,gsmi"
    ));
    for storage in STORAGE {
        let line = format!("{HIDDEN}{storage} console=ttyS0");
        assert_eq!(check(&line).unwrap().0, storage, "{line}");
        assert_eq!(line.matches("module_blacklist=").count(), 1);
    }
    for bad in [
        ",nvme",
        ",vmd,nvme",
        ",nvme,vmd,nvme",
        ",nvme,nvme,vmd",
        ",vmd,vmd",
        ",nvme,vmd,",
        ",",
        ",nvme,vmd module_blacklist=nouveau",
        " module_blacklist=nvme,vmd",
        ",nvme,vmd module_blacklist=",
    ] {
        let line = format!("{HIDDEN}{bad}");
        assert!(check(&line).is_err(), "{line:?}");
    }
}

#[test]
fn the_check_accepts_the_constant_and_output_words_with_any_spacing() {
    for good in [
        HIDDEN.to_string(),
        format!("{HIDDEN},nvme,vmd\n"),
        format!("{HIDDEN},vmd \n"),
        format!("{HIDDEN}  quiet\tconsole=ttyS0\n"),
        format!("{HIDDEN},nvme,vmd console=ttyS0 console=tty0 loglevel=4 quiet"),
    ] {
        assert!(check(&good).is_ok(), "{good:?}");
    }
}

#[test]
fn the_check_refuses_an_extra_missing_or_moved_word() {
    let words: Vec<&str> = HIDDEN.split(' ').collect();
    let mut swapped = words.clone();
    swapped.swap(0, 1);
    let mut missing = words.clone();
    missing.remove(5);
    for bad in [
        String::new(),
        swapped.join(" "),
        missing.join(" "),
        words[..words.len() - 1].join(" "),
        format!("{HIDDEN} dm-mod.create=d0,,,rw,0"),
        format!("{HIDDEN} quiet dm-mod.create=\"d0,,,rw,0 8 linear 8:0 0\""),
        format!("{HIDDEN} pstore_blk.blkdev=/dev/sda"),
        format!("{HIDDEN} quiet init=/bin/sh"),
        format!("dm-mod.create=d0 {HIDDEN}"),
        format!("{HIDDEN} {HIDDEN}"),
        HIDDEN.replace("panic=0", "panic=1"),
        HIDDEN.replace(" sysctl.kernel.ctrl-alt-del=0", ""),
        HIDDEN.replace("ctrl-alt-del=0", "ctrl-alt-del=1"),
        HIDDEN.replace(",gsmi", ""),
        HIDDEN.replace(" pstore.backend=none", ""),
        HIDDEN.replace(" ipmi_msghandler.panic_op=none", ""),
        HIDDEN.replace("panic_op=none", "panic_op=event"),
        HIDDEN.replace("pstore.backend=none", "pstore.backend=efi_pstore"),
        HIDDEN.replace(" systemd.restore_state=0", ""),
        HIDDEN.replace("panic=0", "panic=0\u{b}rd.break"),
        HIDDEN.replace(" oops=panic", ""),
        HIDDEN.replace(" intel_iommu=on", ""),
        HIDDEN.replace("iommu.passthrough=0", "iommu.passthrough=1"),
        HIDDEN.replace("intel_iommu=on", "intel_iommu=off"),
        HIDDEN.replace(" amd_iommu=force_isolation", ""),
        HIDDEN.replace("amd_iommu=force_isolation", "amd_iommu=off"),
        HIDDEN.replace(
            "intel_iommu=on amd_iommu=force_isolation",
            "amd_iommu=force_isolation intel_iommu=on",
        ),
        HIDDEN.replace(" iommu.strict=1", ""),
        HIDDEN.replace("iommu.strict=1", "iommu.strict=0"),
        format!("{HIDDEN} iommu=pt"),
    ] {
        assert!(check(&bad).is_err(), "{bad:?}");
    }
}

/// Every line one character away from the constant, and every line with one
/// word left out, doubled or moved: the check accepts one only when its
/// words are still the constant's.
#[test]
fn the_check_accepts_no_line_one_edit_away() {
    let line = format!("{HIDDEN},nvme,vmd");
    let words: Vec<&str> = line.split(' ').collect();
    let same = |text: &str| text.split_ascii_whitespace().eq(words.iter().copied());
    let judge = |text: &str| assert_eq!(check(text).is_ok(), same(text), "{text:?}");
    let bytes = line.as_bytes();
    let mut spaced = 0;
    for at in 0..=bytes.len() {
        let (front, back) = line.split_at(at);
        for other in (b' '..=b'~').chain(*b"\t").map(char::from) {
            let inserted = format!("{front}{other}{back}");
            judge(&inserted);
            spaced += usize::from(same(&inserted));
            if let Some(rest) = back.get(1..) {
                judge(&format!("{front}{other}{rest}"));
            }
        }
        if let Some(rest) = back.get(1..) {
            judge(&format!("{front}{rest}"));
        }
    }
    assert!(spaced > words.len(), "more blanks change no word");
    for from in 0..words.len() {
        let mut without = words.clone();
        let word = without.remove(from);
        judge(&without.join(" "));
        for to in 0..=without.len() {
            let mut moved = without.clone();
            moved.insert(to, word);
            judge(&moved.join(" "));
            let mut doubled = words.clone();
            doubled.insert(to, word);
            judge(&doubled.join(" "));
        }
    }
}

/// With EFI runtime services the hidden kernel reads shim's MokList again
/// and trusts a key the decoy's owner enrolled: a module signed with it
/// loads in the session. `efi=noruntime` is what refuses it, so it is the
/// first word of every hidden command line, and the check refuses one
/// without it or with a later `efi=` word.
#[test]
fn efi_noruntime_is_always_on_the_hidden_command_line() {
    assert_eq!(HIDDEN.split(' ').next(), Some("efi=noruntime"));
    for decoy in ["", "quiet efi=runtime", "efi=noruntime=0 noefi", "BOOT_IMAGE=/vmlinuz efi=debug"]
    {
        let line = compose(decoy, "", PROFILE_INIT);
        assert!(line.starts_with("efi=noruntime "), "{line}");
        assert_eq!(line.matches("efi=").count(), 1, "no decoy efi= word carried: {line}");
        assert!(check(&line).is_ok(), "{line}");
    }
    let without = compose("", "", PROFILE_INIT).replacen("efi=noruntime ", "", 1);
    assert!(check(&without).is_err());
    let later = format!("{} efi=runtime", compose("", "", PROFILE_INIT));
    assert!(check(&later).is_err());
}

/// A clone boots with `lockdown=integrity` right after the constant: Arch
/// leaves its kernel unlocked even under Secure Boot. A Nix profile boots
/// without it. The check takes the word only there, once, and tells it.
#[test]
fn a_clone_boots_locked_down_and_a_nix_profile_does_not() {
    assert_eq!(LOCKDOWN, "lockdown=integrity");
    assert!(!locks_down(PROFILE_INIT));
    for init in ["/usr/lib/systemd/systemd", "/sbin/init", ""] {
        assert!(locks_down(init), "{init}");
    }
    let decoy = "quiet lockdown=none console=ttyS0";
    for storage in STORAGE {
        let line = compose(decoy, storage, "/usr/lib/systemd/systemd");
        assert_eq!(line, format!("{HIDDEN}{storage} lockdown=integrity quiet"));
        assert_eq!(check(&line).unwrap(), (storage, true));
        let nix = compose(decoy, storage, PROFILE_INIT);
        assert_eq!(nix, format!("{HIDDEN}{storage} quiet"));
        assert_eq!(check(&nix).unwrap(), (storage, false));
    }
    let base = format!("{HIDDEN},vmd");
    for bad in [
        format!("{base} lockdown=integrity lockdown=integrity"),
        format!("{base} quiet lockdown=integrity"),
        format!("{base} lockdown=none"),
        format!("{base} lockdown=confidentiality"),
        format!("lockdown=integrity {base}"),
    ] {
        assert!(check(&bad).is_err(), "{bad}");
    }
}

/// A storage driver's parameter the hidden disk may need is carried, by its
/// exact name (dashes read as underscores) and a value of plain bytes; any
/// other word, a quoted value or an input driver's word is dropped.
#[test]
fn a_storage_drivers_parameter_is_carried_and_nothing_else() {
    let decoy = "quiet usb-storage.quirks=152d:0578:u,0bc2:2322:u i8042.debug=1 \
        i8042.unmask_kbd_data=1 libata.force=1.00:noncq,3.0:nolpm \
        usbcore.quirks=\"046d:c52b:u\" nvme_core.io_timeout=999999999 \
        nvme_core.default_ps_max_latency_us=0 nvme_core.io_timeout=4294967295 \
        nvme_core.io_timeout=1x libata.force=NONCQ";
    let line = compose(decoy, ",nvme,vmd", PROFILE_INIT);
    let tail = line.strip_prefix(&format!("{HIDDEN},nvme,vmd ")).expect("the constant first");
    assert_eq!(
        tail,
        "quiet usb-storage.quirks=152d:0578:u,0bc2:2322:u libata.force=1.00:noncq,3.0:nolpm \
         nvme_core.io_timeout=999999999 nvme_core.default_ps_max_latency_us=0"
    );
    assert_eq!(check(&line).unwrap(), (",nvme,vmd", false));
    for dropped in ["i8042.debug=1", "i8042.unmask_kbd_data=1", "usbcore.quirks=\"046d:c52b:u\""] {
        assert!(!is_carried(dropped), "{dropped}");
        assert!(check(&format!("{line} {dropped}")).is_err(), "{dropped}");
    }
    assert!(!is_carried(&format!("libata.force={}", "a".repeat(65))));
    assert!(is_carried(&format!("libata.force={}", "a".repeat(64))));
    assert!(!is_carried("nvme_core.io_timeout=1000000000"));
    assert!(!is_carried("nvme_core.io_timeout="));
    assert!(!is_carried("libata.force"));
}

/// The words that decide the network cards' names are carried, each with its
/// plain values only.
#[test]
fn the_words_that_name_the_network_cards_are_carried() {
    let decoy = "root=x net.ifnames=0 biosdevname=0 net.naming_scheme=rhel-9.0 ro";
    let line = compose(decoy, ",vmd", PROFILE_INIT);
    let tail = "net.ifnames=0 biosdevname=0 net.naming_scheme=rhel-9.0";
    assert_eq!(line, format!("{HIDDEN},vmd {tail}"));
    assert_eq!(check(&line).unwrap(), (",vmd", false));
    for word in ["net.ifnames", "net.ifnames=no", "net.ifnames=off", "net.ifnames=False"] {
        assert!(is_carried(word), "{word}");
        assert!(compose(word, "", PROFILE_INIT).ends_with(&format!(" {word}")));
    }
    for dropped in [
        "net.ifnames=",
        "net.ifnames=\"0\"",
        "net.ifnamesx",
        "net.naming_scheme=\"v257\"",
        "net.x=1",
    ] {
        assert!(!is_carried(dropped), "{dropped}");
        assert!(check(&format!("{line} {dropped}")).is_err(), "{dropped}");
    }
}

#[test]
fn a_modules_parameters_are_its_carried_words_without_its_name() {
    let line = "quiet nvme-core.io_timeout=30 usb_storage.quirks=152d:0578:u nvme_core.x=1 \
        usb-storage.quirks=0bc2:2322:u";
    assert_eq!(params(line, "nvme-core"), "io_timeout=30");
    assert_eq!(params(line, "nvme_core"), "io_timeout=30");
    assert_eq!(params(line, "usb-storage"), "quirks=152d:0578:u quirks=0bc2:2322:u");
    assert_eq!(params(line, "usb"), "");
    assert_eq!(params(line, "uas"), "");
}

#[test]
fn the_claim_gives_every_nvidia_function_to_the_stub_and_its_module_its_ids() {
    // Vendor 10de, any device (PCI_ANY_ID): a function that comes after the
    // entry, or that the entry never saw, is the stub's too.
    assert_eq!(CLAIM, "pci_stub.ids=10de:ffffffff");
    assert_eq!(HIDDEN.split_ascii_whitespace().filter(|word| *word == CLAIM).count(), 1);
    let line = format!("{HIDDEN},nvme,vmd console=ttyS0");
    assert_eq!(params(&line, "pci-stub"), "ids=10de:ffffffff");
    assert_eq!(params(&line, "pci_stub"), "ids=10de:ffffffff");
    assert_eq!(params(&line, "pci_pf_stub"), "");
    // Only the constant's word: the decoy's own ids are never carried.
    assert!(!is_carried("pci_stub.ids=8086:ffffffff"));
    assert_eq!(params("pci_stub.ids=8086:ffffffff", "pci_stub"), "");
}

/// A serial line is one another machine can record: the entry carries no
/// console on one, whatever its driver, while nails-init takes the word a
/// harness wrote.
#[test]
fn no_serial_console_is_carried_and_a_screen_is() {
    for word in ["console=ttyS0", "console=ttyS0,115200n8", "console=ttyUSB0", "console=ttyAMA0"] {
        assert!(is_output(word) && !is_carried(word), "{word}");
        assert_eq!(compose(word, "", PROFILE_INIT), HIDDEN);
        assert!(check(&format!("{HIDDEN} {word}")).is_ok(), "{word}");
    }
    for word in ["console=tty0", "console=tty12", "quiet", "loglevel=4"] {
        assert!(is_carried(word), "{word}");
    }
}

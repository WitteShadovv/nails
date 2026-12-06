// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::filesystem::MockFilesystem;

/// The documented layout: the mapping `data`, mounted at `/mnt/data`.
const ROOT: &str = "/mnt/data";
const DATA_MOUNTINFO: &str =
    "36 35 254:0 / /mnt/data rw,relatime shared:1 - ext4 /dev/mapper/data rw\n";

/// The `configuration.nix` that `nixos-generate-config` writes on a UEFI
/// machine without a desktop preset: the template from Nixpkgs, under its MIT
/// licence (see the snippet tags). NixOS 26.05 and 26.11 write the same
/// file apart from the release in `system.stateVersion` (their templates in
/// nixos/modules/installer/tools/tools.nix are identical), so `{release}`
/// stands for it. The one line the generator fills with two spaces is left
/// empty here. Its stateVersion comment holds the word "data" twice.
// SPDX-SnippetBegin
// SPDX-SnippetCopyrightText: Eelco Dolstra and the Nixpkgs/NixOS contributors
// SPDX-License-Identifier: MIT
const STOCK_CONFIGURATION: &str = r#"# Edit this configuration file to define what should be installed on
# your system. Help is available in the configuration.nix(5) man page, on
# https://search.nixos.org/options and in the NixOS manual (`nixos-help`).

{ config, lib, pkgs, ... }:

{
  imports =
    [ # Include the results of the hardware scan.
      ./hardware-configuration.nix
    ];

  # Use the systemd-boot EFI boot loader.
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  # networking.hostName = "nixos"; # Define your hostname.

  # Configure network connections interactively with nmcli or nmtui.
  networking.networkmanager.enable = true;

  # Set your time zone.
  # time.timeZone = "Europe/Amsterdam";

  # Configure network proxy if necessary
  # networking.proxy.default = "http://user:password@proxy:port/";
  # networking.proxy.noProxy = "127.0.0.1,localhost,internal.domain";

  # Select internationalisation properties.
  # i18n.defaultLocale = "en_US.UTF-8";
  # console = {
  #   font = "Lat2-Terminus16";
  #   keyMap = "us";
  #   useXkbConfig = true; # use xkb.options in tty.
  # };

  # Enable the X11 windowing system.
  # services.xserver.enable = true;




  # Configure keymap in X11
  # services.xserver.xkb.layout = "us";
  # services.xserver.xkb.options = "eurosign:e,caps:escape";

  # Enable CUPS to print documents.
  # services.printing.enable = true;

  # Enable sound.
  # services.pulseaudio.enable = true;
  # OR
  # services.pipewire = {
  #   enable = true;
  #   pulse.enable = true;
  # };

  # Enable touchpad support (enabled default in most desktopManager).
  # services.libinput.enable = true;

  # Define a user account. Don't forget to set a password with ‘passwd’.
  # users.users.alice = {
  #   isNormalUser = true;
  #   extraGroups = [ "wheel" ]; # Enable ‘sudo’ for the user.
  #   packages = with pkgs; [
  #     tree
  #   ];
  # };

  # programs.firefox.enable = true;

  # List packages installed in system profile.
  # You can use https://search.nixos.org/ to find more packages (and options).
  # environment.systemPackages = with pkgs; [
  #   vim # Do not forget to add an editor to edit configuration.nix! The Nano editor is also installed by default.
  #   wget
  # ];

  # Some programs need SUID wrappers, can be configured further or are
  # started in user sessions.
  # programs.mtr.enable = true;
  # programs.gnupg.agent = {
  #   enable = true;
  #   enableSSHSupport = true;
  # };

  # List services that you want to enable:

  # Enable the OpenSSH daemon.
  # services.openssh.enable = true;

  # Open ports in the firewall.
  # networking.firewall.allowedTCPPorts = [ ... ];
  # networking.firewall.allowedUDPPorts = [ ... ];
  # Or disable the firewall altogether.
  # networking.firewall.enable = false;

  # Copy the NixOS configuration file and link it from the resulting system
  # (/run/current-system/configuration.nix). This is useful in case you
  # accidentally delete configuration.nix.
  # system.copySystemConfiguration = true;

  # This option defines the first version of NixOS you have installed on this particular machine,
  # and is used to maintain compatibility with application data (e.g. databases) created on older NixOS versions.
  #
  # Most users should NEVER change this value after the initial install, for any reason,
  # even if you've upgraded your system to a new NixOS release.
  #
  # This value does NOT affect the Nixpkgs version your packages and OS are pulled from,
  # so changing it will NOT upgrade your system - see https://nixos.org/manual/nixos/stable/#sec-upgrading for how
  # to actually do that.
  #
  # This value being lower than the current NixOS release does NOT mean your system is
  # out of date, out of support, or vulnerable.
  #
  # Do NOT change this value unless you have manually inspected all the changes it would make to your configuration,
  # and migrated your data accordingly.
  #
  # For more information, see `man configuration.nix` or https://nixos.org/manual/nixos/stable/options#opt-system.stateVersion .
  system.stateVersion = "{release}"; # Did you read the comment?

}
"#;
// SPDX-SnippetEnd

/// The `hardware-configuration.nix` `nixos-generate-config` writes for a
/// virtual machine, with the decoy's own filesystems only.
// SPDX-SnippetBegin
// SPDX-SnippetCopyrightText: Eelco Dolstra and the Nixpkgs/NixOS contributors
// SPDX-License-Identifier: MIT
const STOCK_HARDWARE_CONFIGURATION: &str = r#"# Do not modify this file!  It was generated by ‘nixos-generate-config’
# and may be overwritten by future invocations.  Please make changes
# to /etc/nixos/configuration.nix instead.
{ config, lib, pkgs, modulesPath, ... }:

{
  imports =
    [ (modulesPath + "/profiles/qemu-guest.nix")
    ];

  boot.initrd.availableKernelModules = [ "ahci" "xhci_pci" "virtio_pci" "sr_mod" "virtio_blk" ];
  boot.initrd.kernelModules = [ ];
  boot.kernelModules = [ "kvm-amd" ];
  boot.extraModulePackages = [ ];

  fileSystems."/" =
    { device = "/dev/disk/by-uuid/0f6c1a3e-2b51-4c0e-9d9a-4f1b0a7d2c11";
      fsType = "ext4";
    };

  fileSystems."/boot" =
    { device = "/dev/disk/by-uuid/5A1B-2C3D";
      fsType = "vfat";
      options = [ "fmask=0077" "dmask=0077" ];
    };

  swapDevices = [ ];

  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
}
"#;
// SPDX-SnippetEnd

/// The `flake.nix` `nixos-generate-config --flake` writes on a host called
/// `nixos`.
// SPDX-SnippetBegin
// SPDX-SnippetCopyrightText: Eelco Dolstra and the Nixpkgs/NixOS contributors
// SPDX-License-Identifier: MIT
const STOCK_FLAKE: &str = r#"{
  inputs = {
    # This is pointing to an unstable release.
    # If you prefer a stable release instead, you can change the word unstable to the latest number shown here: https://nixos.org/download
    # i.e. nixos-24.11
    # Use `nix flake update` to update the flake to the latest revision of the chosen release channel.
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";
  };
  outputs = inputs@{ self, nixpkgs, ... }: {
    # NOTE: 'nixos' is the default hostname
    nixosConfigurations.nixos = nixpkgs.lib.nixosSystem {
      modules = [ ./configuration.nix ];
    };
  };
}
"#;
// SPDX-SnippetEnd

/// A host whose `/etc/nixos` holds `files` and whose mount table is
/// `mountinfo`.
fn host(files: &[(&str, &str)], mountinfo: &str) -> MockFilesystem {
    let fs = MockFilesystem::new();
    for (path, content) in files {
        fs.mock_set_file_content(path, content);
    }
    let paths: Vec<&Path> = files.iter().map(|(path, _)| Path::new(*path)).collect();
    fs.mock_set_files_with_pattern("/etc/nixos", ".nix", &paths);
    fs.mock_set_file_content(SELF_MOUNTINFO, mountinfo);
    fs
}

fn scan_at(fs: &MockFilesystem, root: &str) -> BaseConfigScan {
    verify_base_config_clean(fs, Path::new(root)).unwrap()
}

/// The documented layout with `content` as the decoy's `configuration.nix`.
fn scan_configuration(content: &str) -> BaseConfigScan {
    let fs = host(&[("/etc/nixos/configuration.nix", content)], DATA_MOUNTINFO);
    scan_at(&fs, ROOT)
}

/// The one reference `scan` holds, as (line, text, kind).
fn only_reference(scan: &BaseConfigScan) -> (usize, &str, ReferenceKind) {
    assert_eq!(scan.references.len(), 1, "{scan:#?}");
    let found = &scan.references[0];
    (found.line, found.text.as_str(), found.kind)
}

#[test]
fn the_stock_configuration_of_nixos_26_05_and_26_11_is_clean() {
    for release in ["26.05", "26.11"] {
        let configuration = STOCK_CONFIGURATION.replace("{release}", release);
        let fs = host(
            &[
                ("/etc/nixos/configuration.nix", configuration.as_str()),
                (
                    "/etc/nixos/hardware-configuration.nix",
                    STOCK_HARDWARE_CONFIGURATION,
                ),
                ("/etc/nixos/flake.nix", STOCK_FLAKE),
            ],
            DATA_MOUNTINFO,
        );
        let scan = scan_at(&fs, ROOT);
        assert!(scan.is_clean(), "{release}: {scan:#?}");
        assert_eq!(scan.files_read, 3);
    }
}

/// The leak forms that name the mapping without its device path, beside the
/// device path itself in a comment: each is still refused, commented out or
/// not.
#[test]
fn every_leak_form_of_the_mapper_name_is_refused() {
    use ReferenceKind::{Device, DeviceUnit, MapperName, MountUnit};
    let cases = [
        (
            "{ boot.initrd.luks.devices.data.device = \"/dev/disk/by-uuid/1\"; }",
            (1, "data", MapperName),
        ),
        (
            "{ boot.initrd.luks.devices.\"data\".device = \"/dev/disk/by-uuid/1\"; }",
            (1, "data", MapperName),
        ),
        (
            "{ boot.initrd.luks.devices = {\n  data = { device = \"/dev/disk/by-uuid/1\"; };\n}; }",
            (2, "data", MapperName),
        ),
        (
            "{ environment.etc.crypttab.text = \"data /dev/sdb2 none tcrypt\"; }",
            (1, "data", MapperName),
        ),
        (
            "{ systemd.services.x.script = \"cryptsetup open /dev/sdb2 data\"; }",
            (1, "data", MapperName),
        ),
        (
            "{ }\n# mount /dev/mapper/data before work\n",
            (2, "/dev/mapper/data", Device),
        ),
        (
            "{ }\n# boot.initrd.luks.devices.data.device = \"/dev/disk/by-uuid/7d2c9e14\";\n",
            (2, "data", MapperName),
        ),
        (
            "{ }\n# boot.initrd.luks.devices.\"data\".device = \"/dev/disk/by-uuid/7d2c9e14\";\n",
            (2, "data", MapperName),
        ),
        (
            "{ }\n/* boot.initrd.luks.devices.data.device = \"/dev/sdb2\"; */\n",
            (2, "data", MapperName),
        ),
        (
            "{ }\n# boot.initrd.luks.devices = {\n#   data = {\n#     device = \"/dev/sdb2\";\n#   };\n# };\n",
            (3, "data", MapperName),
        ),
        (
            "{ }\n# cryptsetup open /dev/sdb2 data\n",
            (2, "data", MapperName),
        ),
        (
            "{ }\n# environment.etc.crypttab.text = \"data /dev/sdb2 none tcrypt\";\n",
            (2, "data", MapperName),
        ),
        (
            "{ environment.etc.crypttab.text = ''\n  data UUID=7d2c9e14 none luks\n''; }",
            (2, "data", MapperName),
        ),
        (
            "{ systemd.services.x.requires = [ \"systemd-cryptsetup@data.service\" ]; }",
            (1, "data", MapperName),
        ),
        (
            "{ systemd.services.x.after = [ \"mnt-data.mount\" ]; }",
            (1, "mnt-data.mount", MountUnit),
        ),
        (
            "{ systemd.services.x.after = [ \"mnt-data.automount\" ]; }",
            (1, "mnt-data.automount", MountUnit),
        ),
        (
            "{ systemd.services.x.requires = [ \"dev-mapper-data.device\" ]; }",
            (1, "dev-mapper-data.device", DeviceUnit),
        ),
        (
            "{ fileSystems.\"/srv\".device = \"/dev/disk/by-id/dm-name-data\"; }",
            (1, "/dev/disk/by-id/dm-name-data", Device),
        ),
        (
            "{ boot.initrd.luks = { devices.data.device = \"/dev/disk/by-uuid/1\"; }; }",
            (1, "data", MapperName),
        ),
        (
            "{\n  boot = {\n    initrd = {\n      luks = {\n        devices = {\n          \
             data = { device = \"/dev/disk/by-uuid/1\"; };\n        };\n      };\n    };\n  };\n}",
            (6, "data", MapperName),
        ),
        (
            "{ }\n# boot.initrd.luks = {\n#   devices.data.device = \"/dev/sdb2\";\n# };\n",
            (3, "data", MapperName),
        ),
        (
            "{ boot.initrd.luks = {\n  devices.\"data\" = { device = \"/dev/sdb2\"; };\n}; }",
            (2, "data", MapperName),
        ),
        (
            "{ boot.initrd.luks.devices = { inherit data; }; }",
            (1, "data", MapperName),
        ),
        (
            "{ }\n# device = \"/dev/disk/by-id/dm-uuid-CRYPT-LUKS2-7d2c9e14e8a14b3c9f6b0e1a2d3c4b5a-data\";\n",
            (
                2,
                "/dev/disk/by-id/dm-uuid-CRYPT-LUKS2-7d2c9e14e8a14b3c9f6b0e1a2d3c4b5a-data",
                Device,
            ),
        ),
        (
            "{ environment.etc.crypttab.text = ''\n  data /var/lib/vault.img none luks\n''; }",
            (2, "data", MapperName),
        ),
        (
            "{ }\n# boot.initrd.luks.devices = [ { name = \"data\"; device = \"/dev/disk/by-uuid/1\"; } ];\n",
            (2, "data", MapperName),
        ),
        (
            "{ boot.initrd.clevis.devices.data.secretFile = ./data.jwe; }",
            (1, "data", MapperName),
        ),
        (
            "{ fileSystems.\"/srv/x\" = {\n  device = \"/dev/disk/by-label/x\";\n  encrypted = { enable = \
             true; label = \"data\"; blkDev = \"/dev/sdb9\"; };\n}; }\n",
            (3, "data", MapperName),
        ),
        (
            "{ systemd.services.x.script = ''\n  cryptsetup open --type luks \\\n    \
             /dev/disk/by-id/ata-DISK_SERIAL-part2 data\n''; }\n",
            (3, "data", MapperName),
        ),
        (
            "{ environment.etc.crypttab.text = \"data\\t/dev/sdb2\\tnone\\tluks\"; }",
            (1, "data", MapperName),
        ),
        (
            "{ environment.etc.\"crypttab\" = {\n  text = \"data UUID=7d2c none luks\";\n}; }\n",
            (2, "data", MapperName),
        ),
        (
            "{\n  programs.bash.promptInit = ''PS1=\"\\[\\e[1;32m\\]\\u@\\h\\[\\e[0m\\] \"'';\n  \
             boot.initrd.luks = {\n    devices.data.device = \"/dev/disk/by-uuid/1\";\n  };\n}\n",
            (4, "data", MapperName),
        ),
        (
            "{ lib, ... }: {\n  boot.initrd.luks.devices = with lib; mkForce {\n    \
             data.device = \"/dev/disk/by-uuid/1\";\n  };\n}\n",
            (3, "data", MapperName),
        ),
        (
            "{ }\n# keep [ for later\n# boot.initrd.luks = {\n#   devices.data.device = \
             \"/dev/disk/by-uuid/1\";\n# };\n",
            (4, "data", MapperName),
        ),
        (
            "{\n  boot.initrd.luks.devices = {\n    root = { device = \"/dev/sda2\"; postOpenCommands \
             = ''echo \"{\"''; };\n    data.device = \"/dev/disk/by-uuid/1\";\n  };\n}\n",
            (4, "data", MapperName),
        ),
    ];
    for (content, expected) in cases {
        let scan = scan_configuration(content);
        assert_eq!(only_reference(&scan), expected, "{content}");
    }
}

/// A block commented out line by line over a blank comment line, as an
/// editor's `gc` (`#`) and `sed 's/^/# /'` (`# `) write it, or without
/// indentation of its own: each is refused as the indented block is.
#[test]
fn commented_out_blocks_as_tools_write_them_are_refused() {
    let cases = [
        (
            "{\n  # boot.initrd.luks.devices = {\n  #\n  #   data = {\n  #     device = \
             \"/dev/disk/by-uuid/1234\";\n  #   };\n  # };\n}\n",
            4,
        ),
        (
            "{\n#   boot.initrd.luks.devices = {\n# \n#     data.device = \
             \"/dev/disk/by-uuid/1234\";\n#   };\n}\n",
            4,
        ),
        (
            "{ }\n# boot.initrd.luks = {\n# devices.data.device = \"/dev/disk/by-uuid/1234\";\n# \
             };\n",
            3,
        ),
    ];
    for (content, line) in cases {
        let scan = scan_configuration(content);
        assert_eq!(
            only_reference(&scan),
            (line, "data", ReferenceKind::MapperName),
            "{content}"
        );
    }
}

/// A keyword in a commented-out block is read in any case, as it was when
/// the scan read lowercased text: `INHERIT`, `Inherit`, `WITH` and `LET …
/// IN` still lead to the mapping's name, on one line and over several, and
/// so do the keywords in lower case and an attribute path in upper case.
#[test]
fn a_keyword_in_a_comment_is_read_in_any_case() {
    for (content, line, text) in [
        (
            "{ }\n# boot.initrd.luks.devices = { inherit data; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = { INHERIT data; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = { Inherit data; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = {\n#   INHERIT data;\n# };\n",
            3,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = with lib; mkForce { data = { }; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = WITH lib; mkForce { data = { }; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = WITH lib;\n#   mkForce {\n#     data = { };\n#   };\n",
            4,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = LET x = 1; IN { data = { }; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = let x = 1; in { data = { }; };\n",
            2,
            "data",
        ),
        (
            "{ }\n# BOOT.INITRD.LUKS.DEVICES.DATA.DEVICE = \"/dev/x\";\n",
            2,
            "DATA",
        ),
        (
            "{ }\n# boot.initrd.luks.devices = [ { NAME = \"data\"; } ];\n",
            2,
            "data",
        ),
        (
            "{ }\n# fileSystems.\"/x\".ENCRYPTED.LABEL = \"data\";\n",
            2,
            "data",
        ),
        (
            "let\n  In = 1;\n  x = In;\n  luks.devices.data = { };\nin { }\n",
            4,
            "data",
        ),
        (
            "{\n  x = With;\n  boot.initrd.luks.devices.data = { };\n}\n",
            3,
            "data",
        ),
        (
            "{\n  x = Let;\n  boot.initrd.luks.devices.data = { };\n}\n",
            3,
            "data",
        ),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(
            only_reference(&scan),
            (line, text, ReferenceKind::MapperName),
            "{content}"
        );
    }
}

/// cryptsetup's other names for an open and a close: `create`, the obsolete
/// plain open that takes the name first, and the `…Close` forms. Each is
/// refused as `open` and `close` are, in a script and in a comment.
#[test]
fn the_aliases_of_cryptsetup_s_open_and_close_are_refused() {
    let cases = [
        (
            "{ systemd.services.v.script = \"cryptsetup create data $DEV\"; }",
            1,
        ),
        (
            "{ systemd.services.v.script = \"cryptsetup plainClose data\"; }",
            1,
        ),
        ("{ }\n# cryptsetup tcryptClose data\n", 2),
    ];
    for (content, line) in cases {
        let scan = scan_configuration(content);
        assert_eq!(
            only_reference(&scan),
            (line, "data", ReferenceKind::MapperName),
            "{content}"
        );
    }
}

/// A mount point or a mapping with a `-` in it: systemd escapes the `-` in
/// the names of its units, and a double-quoted Nix string must double the
/// backslash. Both spellings are refused.
#[test]
fn escaped_unit_names_are_refused_in_either_spelling() {
    use ReferenceKind::{DeviceUnit, MapperName, MountUnit};
    let mountinfo = "36 35 254:0 / /mnt/my-data rw - ext4 /dev/mapper/vg-data rw\n";
    let cases = [
        (
            "{ systemd.services.x.after = [ \"mnt-my\\\\x2ddata.mount\" ]; }",
            ("mnt-my\\\\x2ddata.mount", MountUnit),
        ),
        (
            "{ systemd.services.x.after = [ ''mnt-my\\x2ddata.mount'' ]; }",
            ("mnt-my\\x2ddata.mount", MountUnit),
        ),
        (
            "{ systemd.services.x.requires = [ \"systemd-cryptsetup@vg\\\\x2ddata.service\" ]; }",
            ("vg\\\\x2ddata", MapperName),
        ),
        (
            "{ systemd.services.x.requires = [ ''systemd-cryptsetup@vg\\x2ddata.service'' ]; }",
            ("vg\\x2ddata", MapperName),
        ),
        (
            "{ systemd.services.x.requires = [ \"dev-mapper-vg\\\\x2ddata.device\" ]; }",
            ("dev-mapper-vg\\\\x2ddata.device", DeviceUnit),
        ),
        (
            "{ systemd.services.x.requires = [ ''dev-mapper-vg\\x2ddata.device'' ]; }",
            ("dev-mapper-vg\\x2ddata.device", DeviceUnit),
        ),
    ];
    for (content, (text, kind)) in cases {
        let fs = host(&[("/etc/nixos/configuration.nix", content)], mountinfo);
        let scan = scan_at(&fs, "/mnt/my-data");
        assert_eq!(only_reference(&scan), (1, text, kind), "{content}");
    }
}

/// Ordinary configuration passes: the mapping name as a word or a
/// directory, and words and options that merely look related.
#[test]
fn ordinary_uses_of_the_mapper_name_pass() {
    for content in [
        "{ services.postgresql.dataDir = \"/var/lib/postgresql/data\"; }",
        "{ fileSystems.\"/srv/data\".device = \"/dev/sdb1\"; }",
        "{ }\n# keep user data on /home\n",
        "{ }\n/* the data disk\n   is mounted elsewhere */\n",
        "{ services.evolution-data-server.enable = true; }",
        "{ fileSystems.\"/mnt/data2\".device = \"/dev/sdb1\"; }",
        "{ swapDevices = [ { device = \"/dev/mapper/data-swap\"; } ]; }",
        "{ systemd.services.backup.description = \"Back up user data\"; }",
        "{ users.users.alice = {\n  data = 1;\n}; }",
        "{ services.plausible.enable = true; }",
        "{ }\n# an implausible setting\n",
        "{ }\n# plausible deniability\n",
        "{ systemd.services.x.after = [ \"srv-mnt-data.mount\" ]; }",
        "{ networking.hostName = \"data\"; }",
        "{ boot.initrd.luks.devices.\"luks-0f6c1a3e\".device = \"/dev/disk/by-uuid/0f6c1a3e\"; }",
        "{ boot.initrd.luks.devices.root.device = \"/dev/sda2\";\n  services.foo = {\n    data = 1;\n  }; }",
        "{ boot.initrd.luks = {\n  devices.root.device = \"/dev/sda2\";\n  data = 1;\n}; }",
        "{ }\n# data /home is backed up nightly\n",
        "{ environment.systemPackages = with pkgs; [ cryptsetup data ]; }",
        "{ }\n# cryptsetup keeps the data safe\n",
        "{ fileSystems.\"/srv\".device = \
         \"/dev/disk/by-id/dm-uuid-CRYPT-LUKS2-0123456789abcdef0123456789abcdef-user-data\"; }",
        "{ fileSystems.\"/srv\".label = \"data\"; }",
    ] {
        let scan = scan_configuration(content);
        assert!(scan.is_clean(), "{content}: {scan:#?}");
    }
}

/// A path written with doubled slashes is the same path: the mount point,
/// the device and its links are refused however many slashes part them,
/// with the text as the file writes it. Another path that only has doubled
/// slashes too passes, and so does one that holds the mount point after a
/// doubled slash (`/srv//mnt/data` is `/srv/mnt/data`).
#[test]
fn a_path_with_doubled_slashes_is_refused() {
    use ReferenceKind::{Device, MountPoint};
    for (content, expected) in [
        (
            "{ fileSystems.\"/mnt//data\".device = \"/dev/sdb1\"; }",
            (1, "/mnt//data", MountPoint),
        ),
        (
            "{ imports = [ /mnt///data/nixos/extra.nix ]; }",
            (1, "/mnt///data", MountPoint),
        ),
        ("{ x = \"//mnt/data\"; }", (1, "/mnt/data", MountPoint)),
        (
            "{ }\n# mount /dev/mapper//data before work\n",
            (2, "/dev/mapper//data", Device),
        ),
        (
            "{ fileSystems.\"/srv\".device = \"/dev/disk/by-id//dm-name-data\"; }",
            (1, "/dev/disk/by-id//dm-name-data", Device),
        ),
        (
            "{ }\n# device = \"/dev//disk/by-id/dm-uuid-CRYPT-LUKS2-7d2c9e14e8a14b3c9f6b0e1a2d3c4b5a-data\";\n",
            (
                2,
                "/dev//disk/by-id/dm-uuid-CRYPT-LUKS2-7d2c9e14e8a14b3c9f6b0e1a2d3c4b5a-data",
                Device,
            ),
        ),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(only_reference(&scan), expected, "{content}");
    }
    for content in [
        "{ fileSystems.\"/mnt//data2\".device = \"/dev/sdb1\"; }",
        "{ swapDevices = [ { device = \"/dev/mapper//data-swap\"; } ]; }",
        "{ fileSystems.\"/srv//mnt/data\".device = \"/dev/sdb1\"; }",
        "{ services.postgresql.dataDir = \"/var/lib/postgresql//data\"; }",
    ] {
        let scan = scan_configuration(content);
        assert!(scan.is_clean(), "{content}: {scan:#?}");
    }
}

/// A path with a `.` or `..` part right after its leading slash is the path
/// without it, as the kernel reads it and as Nix reads a path literal, and
/// is refused as the plain path is.
#[test]
fn a_path_with_a_dot_part_after_its_leading_slash_is_refused() {
    use ReferenceKind::{Device, MountPoint};
    for (content, expected) in [
        ("{ x = \"/./mnt/data\"; }", (1, "/./mnt/data", MountPoint)),
        ("{ x = /./mnt/data; }", (1, "/./mnt/data", MountPoint)),
        (
            "{ imports = [ /../mnt/data/extra.nix ]; }",
            (1, "/../mnt/data", MountPoint),
        ),
        (
            "{ fileSystems.\"/srv\".device = \"/./dev/mapper/data\"; }",
            (1, "/./dev/mapper/data", Device),
        ),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(only_reference(&scan), expected, "{content}");
    }
    let scan = scan_configuration("{ x = \"/.../mnt/data\"; }");
    assert!(scan.is_clean(), "{scan:#?}");
}

/// NixOS writes a `fileSystems` entry's device, mount point and options
/// into `/etc/fstab` as Nix reads them, and libmount decodes fstab's octal
/// escapes there (`\141` is `a`). A name written with them is refused as
/// the plain name is, in a `"…"` string that writes the backslash as `\\`,
/// in a `''…''` string and in a comment. `\\\\141`, which libmount reads as
/// a backslash and `a`, names nothing.
#[test]
fn a_name_written_with_fstab_s_octal_escapes_is_refused() {
    use ReferenceKind::{Device, MountPoint};
    for (content, expected) in [
        (
            "{ fileSystems.\"/x\".device = \"/dev/mapper/d\\\\141ta\"; }",
            (1, "/dev/mapper/d\\\\141ta", Device),
        ),
        (
            "{ fileSystems.\"/mnt/d\\\\141ta\".device = \"/dev/sdc1\"; }",
            (1, "/mnt/d\\\\141ta", MountPoint),
        ),
        (
            "{ fileSystems.\"/x\".device = ''/dev/mapper/\\144\\141\\164\\141''; }",
            (1, "/dev/mapper/\\144\\141\\164\\141", Device),
        ),
        (
            "{ fileSystems.\"/x\".device = \"/DEV/MAPPER/D\\\\101TA\"; }",
            (1, "/DEV/MAPPER/D\\\\101TA", Device),
        ),
        (
            "{ }\n# device = /dev/mapper/d\\141ta\n",
            (2, "/dev/mapper/d\\141ta", Device),
        ),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(only_reference(&scan), expected, "{content}");
    }
    for content in [
        "{ fileSystems.\"/x\".device = \"/dev/mapper/d\\\\\\\\141ta\"; }",
        "{ fileSystems.\"/x\".device = \"/dev/mapper/d\\\\14ta\"; }",
        "{ fileSystems.\"/x\".device = \"/dev/mapper/d\\\\141ta2\"; }",
    ] {
        let scan = scan_configuration(content);
        assert!(scan.is_clean(), "{content}: {scan:#?}");
    }
}

/// The mapping name counts in a `luks.devices` block after a place where
/// Nix's lexer ends a comment or a token otherwise than a scan that knows
/// only strings and brackets would: an odd quote in a block comment, a block
/// comment right after a word, a `#` comment a carriage return ends, and
/// `''` in a name or a URI.
#[test]
fn a_mapping_after_a_comment_or_a_token_nix_ends_is_refused() {
    for before in [
        "x = 1; /* a 5\" disk */",
        "y = true/* a 5\" disk */;",
        "x = 1; # a note\r",
        "y = let a'' = 1; in a'';",
        "y = http://example.org/a'';",
    ] {
        let content = format!(
            "{{ {before} boot.initrd.luks.devices = {{ data = {{ device = \"/dev/sdc1\"; }}; }}; }}"
        );
        let scan = scan_configuration(&content);
        assert_eq!(
            only_reference(&scan),
            (1, "data", ReferenceKind::MapperName),
            "{content:?}"
        );
    }
}

/// A name right after an operator, with no blank between them, is a name to
/// Nix, `''` in it too: the mapping counts in a `luks.devices` block after
/// `2 +a''`, `[ ] ++a''`, `{ } //a''`, `{ b ? 1 }@a''` and `{ b ? 1 }:a''`,
/// which Nix 2.36 reads as the mapping `data`.
#[test]
fn a_mapping_after_a_name_right_after_an_operator_is_refused() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for (before, entry) in [
        ("y = let a'' = 1; in 2 +a'';", entry),
        ("y = let a'' = [ ]; in [ ] ++a'';", entry),
        ("y = let a'' = { }; in { } //a'';", entry),
        ("f = { b ? 1 }@a'': 1;", entry),
        ("f = let a'' = 1; in { b ? 1 }:a'';", entry),
        (
            "y = let a'' = 1; in 2 +a'';",
            "boot.initrd.luks.devices = { inherit data; };",
        ),
    ] {
        for content in [
            format!("{{\n  {before}\n  {entry}\n}}\n"),
            format!("{{ {before} {entry} }}"),
        ] {
            let scan = scan_configuration(&content);
            assert_eq!(
                shown_lines(&scan),
                [ReferenceKind::MapperName],
                "{content:?}"
            );
        }
    }
}

/// Nix reads a carriage return in code as a blank, so a `luks.devices`
/// block after one names its mapping: after `x = 1;` or a comment that a
/// carriage return ends, and in a file whose lines end in a carriage return
/// alone.
#[test]
fn a_mapping_after_a_carriage_return_in_code_is_refused() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for content in [
        format!("{{\n  x = 1;\r{entry}\n}}\n"),
        format!("{{\n  x = 1; # note\r\r{entry}\n}}\n"),
        format!("{{\n  x = 1; /* a */\r{entry}\n}}\n"),
        "{\r  boot.initrd.luks.devices = {\r    data = { device = \"/dev/sdc1\"; };\r  };\r}\r"
            .to_string(),
    ] {
        let scan = scan_configuration(&content);
        assert_eq!(
            shown_lines(&scan),
            [ReferenceKind::MapperName],
            "{content:?}"
        );
    }
}

/// Nix reads a float only as `[1-9][0-9]*.[0-9]*` or `0?.[0-9]+` with an
/// exponent after it, so `0.e5''` is the integer 0, a `.` and the name
/// `e5''`, and no string starts there: the mapping counts in a
/// `luks.devices` block after it, as Nix 2.36 reads it.
#[test]
fn a_mapping_after_a_name_nix_reads_after_a_number_is_refused() {
    for number in [
        "0.e5''", "00.e5''", "01.e5''", "0.E5''", "0.e5-''", "0.e-5''", "09.e1''",
    ] {
        for content in [
            format!(
                "let y = {number}; in {{ boot.initrd.luks.devices = {{ data = {{ device = \"/dev/sdc1\"; }}; }}; }}"
            ),
            format!(
                "{{ config, ... }}:\nlet\n  y = {number};\nin\n{{\n  boot.initrd.luks.devices = {{ data = {{ device = \"/dev/sdc1\"; }}; }};\n}}\n"
            ),
        ] {
            let scan = scan_configuration(&content);
            assert_eq!(
                shown_lines(&scan),
                [ReferenceKind::MapperName],
                "{content:?}"
            );
        }
    }
}

/// A carriage return in code is a blank also where an attribute path is
/// read: between its names and around its `=`. A URI inside a run of tokens
/// is read whole (`1a:1''` is the number 1 and the URI `a:1''`), so no
/// string starts in it.
#[test]
fn a_mapping_after_a_carriage_return_in_an_attribute_path_or_a_uri_in_a_run_is_refused() {
    for content in [
        "{ boot.initrd.luks.devices = {\r data\r=\r{ device = \"/dev/sdc1\"; }; }; }",
        "{ boot.initrd.luks.devices = { data\r.device = \"/dev/sdc1\"; }; }",
        "{ boot.initrd.luks.devices = { data.\rdevice = \"/dev/sdc1\"; }; }",
        "{ boot\r.initrd.luks\r.devices\r=\r{ data = { device = \"/dev/sdc1\"; }; }; }",
        "{ y = 1a:1''; boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; }; }",
    ] {
        let scan = scan_configuration(content);
        assert_eq!(
            shown_lines(&scan),
            [ReferenceKind::MapperName],
            "{content:?}"
        );
    }
}

/// Nix reads `0.e5''` as the integer 0, a `.` and the name `e5''`, so the
/// mapping counts in the `luks.devices` block after it, here where only that
/// reading of the number finds it: the reading by quotes opens a string at
/// the `''`, and the entry follows a carriage return, which only the Nix
/// reading takes for a blank. Nix 2.36 reads this file as the mapping `data`.
#[test]
fn a_mapping_only_the_number_rule_reads_is_refused() {
    let scan = scan_configuration(
        "{ y = 0.e5''; boot.initrd.luks.devices = {\rdata = { device = \"/dev/sdc1\"; }; }; }",
    );
    assert_eq!(
        only_reference(&scan),
        (1, "data", ReferenceKind::MapperName)
    );
}

/// A token starts right after a block comment, so `''` in a name or a URI
/// there starts no string, as in Nix, and the mapping counts in the block
/// after it.
#[test]
fn a_mapping_after_a_name_right_after_a_block_comment_is_refused() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for before in [
        "let a'' = 1; in { y = [ /* x */a'' ];",
        "{ y = true/**/http://x/a'';",
        "let s = { a'' = 1; }; in { y = s./* x */a'';",
    ] {
        let content = format!("{before} {entry} }}");
        let scan = scan_configuration(&content);
        assert_eq!(
            shown_lines(&scan),
            [ReferenceKind::MapperName],
            "{content:?}"
        );
    }
}

/// Nix reads the rest of a path after an interpolation in it as path bytes,
/// which a `'` ends, so `./a${x}b''` is a path and a string, and the string
/// ends at the `''` after it. So it reads a path that starts with an
/// interpolation (`/${x}b''`), and slashes in a row next to one
/// (`./a${x}//b''`, `./a//${x}b''`). The mapping counts in the block after
/// that, here after a comment whose quote the reading by quotes takes for a
/// string. Nix 2.35 parses each of these files and sees the mapping.
#[test]
fn a_mapping_after_the_rest_of_a_path_after_an_interpolation_is_refused() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for path in [
        "./a${x}b",
        "./a/${x}b",
        "~/${x}b",
        "./a${x}-b",
        "./a${x}1a",
        "./a${x}b.c",
        "./a${x}.b",
        "./a${x}b${x}c",
        "./a${x}1e5",
        "./a${x}b/c",
        "/${x}b",
        "/${x}${x}b",
        "/${./a${x}b}c",
        "./a${x}//b",
        "./a${x}b//${x}c",
        "./a${x}//${x}b",
        "./a//${x}b",
        "./a/b//${x}c",
        "./a//b${x}c",
        "~/${x}//b",
        // What ends the rest starts a token of its own, here a second path.
        "./a${x}b~/${x}c",
        "./a${x}b~/c${x}d",
        "./a${x}b~/${x}${x}c",
        "./a${x}//b~/c${x}//d",
        "./a${x}b/c~/c~/${x}d",
        "./a${x}-~/${x}d",
        "/a${x}b~/${x}c",
        "~/a${x}b~/${x}b",
        "a/${x}b~/c/${x}d",
    ] {
        let content = format!("let x = \"s\"; p = {path}''; q = ''; /* \" */ in {{ {entry} }}");
        let scan = scan_configuration(&content);
        assert_eq!(
            shown_lines(&scan),
            [ReferenceKind::MapperName],
            "{content:?}"
        );
    }
}

/// Each step of the scan that follows a block counts: an entry commented out
/// in a live block, a set commented out in a list, a comment that closes
/// what an earlier comment line opened, a string after an escape that ends
/// none, `$$` in a string, and a comment line indented less than its block.
#[test]
fn a_mapping_in_a_block_the_scan_follows_step_by_step_is_refused() {
    for (content, line) in [
        (
            "{\n  boot.initrd.luks.devices = {\n    # data = { device = \"/dev/sdc1\"; };\n  };\n}\n",
            3,
        ),
        (
            "{\n  boot.initrd.luks.devices = lib.mkMerge [\n    # {\n    #   data = { device = \"/dev/sdc1\"; };\n    # }\n  ];\n}\n",
            4,
        ),
        (
            "{\n  # boot.initrd.luks.devices = { # a 5\" disk\n  #   data = { device = \"/dev/sdc1\"; };\n  # };\n}\n",
            3,
        ),
        (
            "{\n# boot.initrd.luks.devices = {\n#   foo = [ { ];\n#   data = { device = \"/dev/sdc1\"; };\n# };\n}\n",
            4,
        ),
        (
            "{\n# boot.initrd.luks.devices = {\n#   foo = { a = [ };\n#   data = { device = \"/dev/sdc1\"; };\n# };\n}\n",
            4,
        ),
        (
            "{ fileSystems.\"/x\".label = ''x'''y''; boot.initrd.luks.devices.data = { }; }",
            1,
        ),
        (
            "{\n  # see /* here\n  boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };\n}\n",
            3,
        ),
        (
            "{\n  boot.initrd.luks.devices = {\n    other = {\n      # x = {\n      a = 1;\n    };\n    # data = { device = \"/dev/sdc1\"; };\n  };\n}\n",
            7,
        ),
        (
            "{\n    boot.initrd.luks.devices = {\n# data = { device = \"/dev/sdc1\"; };\n    };\n}\n",
            3,
        ),
        (
            "{ x = \"$$\"; boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; }; }",
            1,
        ),
        (
            "{\n  boot.initrd.luks.devices = {\n    # a = 1; data = { device = \"/dev/sdc1\"; };\n  };\n}\n",
            3,
        ),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(
            only_reference(&scan),
            (line, "data", ReferenceKind::MapperName),
            "{content:?}"
        );
    }
    let scan = scan_configuration(
        "{ x.devices.data = { device = \"/dev/sdc1\"; }; boot.initrd.luks.other.data = 1; }",
    );
    assert!(scan.is_clean(), "{scan:?}");
}

/// The same paths count wherever the scan reads code: inside the
/// interpolation of a string, in a set, in the set after `in`, and right
/// after a block comment.
#[test]
fn a_mapping_after_a_path_tail_inside_an_interpolation_or_a_set_is_refused() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for path in ["/${x}b", "./a${x}//b", "./a//${x}b", "~/${x}//b"] {
        for content in [
            format!(
                "let x = \"s\"; f = a: b: b; p = \"${{f {path}''; q = ''}}\"; /* \" */ in {{ {entry} }}"
            ),
            format!(
                "let x = \"s\"; f = a: b: b; p = {{ y = f {path}''; q = ''; }}; /* \" */ in {{ {entry} }}"
            ),
            format!(
                "let x = \"s\"; f = a: b: b; in {{ p = f {path}''; q = ''; /* \" */ {entry} }}"
            ),
            format!("let x = \"s\"; p = /* x */{path}''; q = ''; /* \" */ in {{ {entry} }}"),
        ] {
            let scan = scan_configuration(&content);
            assert_eq!(
                shown_lines(&scan),
                [ReferenceKind::MapperName],
                "{content:?}"
            );
        }
    }
}

/// The forms the linear-time guards repeat, each a name and a text of `n`
/// units: the prefix, each unit `n` times in turn, and the suffix. Each is
/// one that a reading of the scan once read again from each of its bytes:
/// slashes and `.` parts in a path, dots, words with dots, `+`, a ruler of
/// dashes in a comment, numbers such as `0.e5`, an ellipsis, dashes, quotes
/// and indented quotes in code, the escape of `''` in an indented string,
/// braces, comment lines and block comments. The last ones nest: each set
/// once kept the whole path of the sets around it, so a definition took
/// time that grew with the length of that path, and a `]` or a `}` looked
/// through every frame below it for the one it closes.
pub(super) const LINEAR_FORMS: &[(&str, &str, &[&str], &str)] = &[
    ("slashes", "{ x = \"", &["/"], "\"; }"),
    ("slash dots", "{ x = \"", &["/."], "\"; }"),
    ("dot slashes", "{ x = \"", &["./"], "\"; }"),
    ("mount slashes", "{ x = \"/mnt", &["/"], "x\"; }"),
    ("dots", "{ x = ", &["."], "; }"),
    ("word dots", "{ x = ", &["a."], "a; }"),
    ("plus", "{ x = ", &["+"], "; }"),
    ("ruler", "{ }\n# ", &["-"], "\n"),
    ("numbers", "{ x = ", &["0.e5"], "; }"),
    ("ellipsis", "{ x = ", &["..."], "; }"),
    ("dashes", "{ x = ", &["-"], "; }"),
    ("quotes", "{ x = ", &["\""], "; }"),
    ("indented quotes", "{ x = ", &["''"], "; }"),
    ("escaped indented quotes", "{ x = ''", &["'''"], "''; }"),
    ("braces", "", &["{"], ""),
    ("comment lines", "{\n", &["# a = 1; b = [ ];\n"], "}\n"),
    ("block comments", "{ ", &["/* \" */ "], "}"),
    (
        "definitions in a long path",
        "{ ",
        &["a.", "b = { c = 1; "],
        "",
    ),
    ("brackets after sets", "", &["{ ", "] "], ""),
    ("braces after lists", "x = ", &["[ ", "} "], ""),
];

/// Asserts that `scan` reads each of `forms` ([`LINEAR_FORMS`]) in time
/// linear in its size: four times `short` units take at most about eight
/// times as long as `short` units, where a reading in time that grows with
/// the square of the size takes about sixteen times as long. The time is
/// the processor time the thread spends on a reading, which a busy machine
/// that holds the thread back does not add to, and the two sizes are read
/// in turn three times, and up to nine times while the bound fails: the
/// fastest reading of each size counts.
pub(super) fn assert_linear(
    forms: &[(&str, &str, &[&str], &str)],
    short: usize,
    scan: impl Fn(&str),
) {
    use std::time::Duration;
    let linear = |[short_time, long_time]: [Duration; 2]| {
        long_time < Duration::from_millis(50) || long_time < short_time * 8
    };
    for (name, prefix, units, suffix) in forms {
        let text = |n: usize| {
            let mut text = prefix.to_string();
            for unit in *units {
                text.push_str(&unit.repeat(n));
            }
            text.push_str(suffix);
            text
        };
        let texts = [text(short), text(4 * short)];
        let mut fastest = [Duration::MAX; 2];
        for round in 1..=9 {
            for (text, fastest) in texts.iter().zip(&mut fastest) {
                *fastest = (*fastest).min(thread_time(|| scan(text)));
            }
            if round >= 3 && linear(fastest) {
                break;
            }
        }
        let [short_time, long_time] = fastest;
        assert!(
            linear(fastest),
            "{name}: {short_time:?} for {short}, {long_time:?} for {}",
            4 * short
        );
    }
}

/// The processor time the calling thread spends running `run`.
fn thread_time(run: impl FnOnce()) -> std::time::Duration {
    use nix::time::ClockId;
    let now = || {
        let time = ClockId::CLOCK_THREAD_CPUTIME_ID.now();
        std::time::Duration::from(time.expect("the thread's processor time"))
    };
    let start = now();
    run();
    now().saturating_sub(start)
}

/// The scan reads each line in time linear in its length.
#[test]
fn the_scan_reads_a_line_in_linear_time() {
    assert_linear(LINEAR_FORMS, 2000, |text| {
        scan_configuration(text);
    });
}

/// Values on one line whose indented strings hold each other: each value's
/// `''${` opens an interpolation that holds the next value, and a reading
/// of the scan once read on from each value's string to the same end. As
/// labels, `encrypted.label` and the `name` of a `luks.devices` entry, after
/// `'''` too, and in a `#` and a `/* … */` comment.
const NESTED_VALUE_FORMS: &[(&str, &str, &[&str], &str)] = &[
    (
        "nested labels",
        "",
        &[
            "{ fileSystems.x.label = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "nested encrypted labels",
        "",
        &[
            "{ fileSystems.x.encrypted.label = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "nested mapping names",
        "",
        &[
            "{ boot.initrd.luks.devices.a.name = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "nested labels after a quote",
        "",
        &[
            "{ fileSystems.x.label = '''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "nested labels in a comment",
        "# ",
        &["{ fileSystems.x.label = ''${ "],
        "",
    ),
    (
        "nested mapping names in a comment",
        "# ",
        &["{ boot.initrd.luks.devices.a.name = ''${ "],
        "",
    ),
    (
        "nested labels in a block comment",
        "{ /* ",
        &["{ fileSystems.x.label = ''${ "],
        " */ }",
    ),
    (
        "nested encrypted labels in a block comment",
        "{ /* ",
        &["{ fileSystems.x.encrypted.label = ''${ "],
        " */ }",
    ),
];

/// The scan reads a line of values whose indented strings hold each other
/// in time linear in its length.
#[test]
fn the_scan_reads_nested_indented_values_in_linear_time() {
    assert_linear(NESTED_VALUE_FORMS, NESTED_UNITS, |text| {
        scan_configuration(text);
    });
}

/// How many units the nested forms read first: a reading in time that grows
/// with the square of the line takes well over the guard's 50 ms for four
/// times as many, also in a release build.
const NESTED_UNITS: usize = 200;

/// The nested forms with a value before each nested one whose reading ends
/// at once: the empty string `''''`, `''\''` and `'''''''`, which the
/// reading of the value around it takes for escapes. A reading of the scan
/// once kept such a reading in place of the long one before it, so each
/// nested value read on by itself again. As labels, `encrypted.label`, a
/// mapping's `name`, both labels in turn, labels in a list, the short value
/// inside the nested set, unclosed, and in a `#` comment, a `/* … */`
/// comment and a block comment for each pair.
const SHORT_VALUE_FORMS: &[(&str, &str, &[&str], &str)] = &[
    (
        "an empty label before each nested label",
        "",
        &[
            "{ fileSystems.x.label = ''''; fileSystems.y.label = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "a backslash label before each nested label",
        "",
        &[
            "{ fileSystems.x.label = ''\\''; fileSystems.y.label = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "a quoted label before each nested label",
        "",
        &[
            "{ fileSystems.x.label = '''''''; fileSystems.y.label = ''${ builtins.typeOf ",
            "{ } }''; }",
        ],
        "",
    ),
    (
        "an empty encrypted label before each nested one",
        "",
        &[
            concat!(
                "{ fileSystems.x.encrypted.label = ''''; ",
                "fileSystems.y.encrypted.label = ''${ builtins.typeOf "
            ),
            "{ } }''; }",
        ],
        "",
    ),
    (
        "an empty mapping name before each nested one",
        "",
        &[
            concat!(
                "{ boot.initrd.luks.devices.a.name = ''''; ",
                "boot.initrd.luks.devices.b.name = ''${ builtins.typeOf "
            ),
            "{ } }''; }",
        ],
        "",
    ),
    (
        "an empty encrypted label before each nested label",
        "",
        &[
            concat!(
                "{ fileSystems.x.encrypted.label = ''''; ",
                "fileSystems.y.label = ''${ builtins.typeOf "
            ),
            "{ } }''; }",
        ],
        "",
    ),
    (
        "an empty label before each nested label in a list",
        "",
        &[
            "{ swapDevices = [ { label = ''''; } { label = ''${ builtins.typeOf ",
            "{ } }''; } ]; }",
        ],
        "",
    ),
    (
        "an empty label inside each nested set",
        "",
        &[
            "{ fileSystems.y.label = ''${ builtins.typeOf { fileSystems.x.label = ''''; z = ",
            "1; } }''; }",
        ],
        "",
    ),
    (
        "an empty label before each nested label, unclosed",
        "",
        &["{ fileSystems.x.label = ''''; fileSystems.y.label = ''${ "],
        "",
    ),
    (
        "an empty label before each nested label in a comment",
        "# ",
        &["{ fileSystems.x.label = ''''; fileSystems.y.label = ''${ "],
        "",
    ),
    (
        "an empty label before each nested label in a block comment",
        "{ /* ",
        &["{ fileSystems.x.label = ''''; fileSystems.y.label = ''${ "],
        " */ }",
    ),
    (
        "an empty label before each nested label in a block comment each",
        "{ ",
        &["/* { fileSystems.x.label = ''''; fileSystems.y.label = ''${ */ "],
        "}",
    ),
];

/// The scan reads a line of nested values in time linear in its length
/// also where a value whose reading ends at once comes before each.
#[test]
fn the_scan_reads_nested_values_after_short_ones_in_linear_time() {
    assert_linear(SHORT_VALUE_FORMS, NESTED_UNITS, |text| {
        scan_configuration(text);
    });
}

/// Values in code and in comments in turn on one line, each of whose
/// indented strings holds the rest of the line: the code first, the comment
/// first, and a `#` comment that a carriage return ends before each value
/// in code. With readings kept for code and comments both, a comment's
/// reading, which ends with the comment, would take the place of the
/// code's, and each value would read on by itself to the end of the line.
const CODE_AND_COMMENT_FORMS: &[(&str, &str, &[&str], &str)] = &[
    (
        "labels in code and in block comments in turn",
        "",
        &["{ fileSystems.x.label = ''${ /* { fileSystems.x.label = ''${ */ "],
        "",
    ),
    (
        "labels in block comments and in code in turn",
        "{ ",
        &["/* { fileSystems.x.label = ''${ */ fileSystems.x.label = ''${ { "],
        "",
    ),
    (
        "labels in code after comments a carriage return ends",
        "",
        &["# { fileSystems.x.label = ''${ \r{ fileSystems.x.label = ''${ "],
        "",
    ),
];

/// The scan reads a line of values in code and in comments in turn in time
/// linear in its length.
#[test]
fn the_scan_reads_values_in_code_and_comments_in_turn_in_linear_time() {
    assert_linear(CODE_AND_COMMENT_FORMS, NESTED_UNITS, |text| {
        scan_configuration(text);
    });
}

/// The kinds of the references `scan` holds, in order.
fn shown_lines(scan: &BaseConfigScan) -> Vec<ReferenceKind> {
    scan.references.iter().map(|found| found.kind).collect()
}

/// Where a reading by quotes and brackets alone parts from Nix's lexer, what
/// it finds counts too: here it takes the quote in the block comment for a
/// string, which runs on to hold `/mnt/d\ata`, and Nix reads the second
/// block comment as a comment with no string in it.
#[test]
fn a_name_that_only_the_reading_by_quotes_finds_still_counts() {
    let scan = scan_configuration("{ x = [ true/* 5\" */ \"a\" ]; /* /mnt/d\\ata */ }");
    assert_eq!(
        only_reference(&scan),
        (1, "/mnt/d\\ata", ReferenceKind::MountPoint)
    );
}

/// A unit's setting that names a file on the hidden volume behind one of
/// systemd's prefixes (`-` for a file that may be missing) names the mount
/// point, and is refused as the bare path is.
#[test]
fn a_path_behind_a_systemd_prefix_is_refused() {
    for content in [
        "{ systemd.services.app.serviceConfig.EnvironmentFile = \"-/mnt/data/app.env\"; }",
        "{ systemd.services.app.serviceConfig.ExecStart = \"+/mnt/data/bin/app\"; }",
        "{ systemd.services.app.serviceConfig.ReadWritePaths = [ \"-/mnt/data\" ]; }",
    ] {
        let scan = scan_configuration(content);
        assert_eq!(
            only_reference(&scan),
            (1, "/mnt/data", ReferenceKind::MountPoint),
            "{content}"
        );
    }
    let scan = scan_configuration(
        "{ systemd.services.app.serviceConfig.EnvironmentFile = \"-/srv/-/mnt/data/app.env\"; }",
    );
    assert!(scan.is_clean(), "{scan:#?}");
}

/// A mount table that writes the device with a doubled slash still names
/// it: the marker counts a run of slashes once, as the text does.
#[test]
fn a_device_the_mount_table_writes_with_a_doubled_slash_is_refused() {
    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ swapDevices = [ { device = \"/dev/mapper/data\"; } ]; }",
        )],
        "36 35 254:0 / /mnt/data rw - ext4 /dev//mapper/data rw\n",
    );
    let scan = scan_at(&fs, ROOT);
    assert_eq!(
        only_reference(&scan),
        (1, "/dev/mapper/data", ReferenceKind::Device)
    );
}

/// `nixos-generate-config` run while the hidden volume was mounted names its
/// mount point, its device and its mapping: three lines, the first reported
/// first.
#[test]
fn a_hardware_configuration_generated_with_the_volume_mounted_is_refused() {
    let leaky = STOCK_HARDWARE_CONFIGURATION.replace(
        "  swapDevices = [ ];",
        "  fileSystems.\"/mnt/data\" =\n    { device = \"/dev/mapper/data\";\n      fsType = \"ext4\";\n    };\n\n  \
         boot.initrd.luks.devices.\"data\".device = \"/dev/disk/by-uuid/7d2c9e14\";\n\n  swapDevices = [ ];",
    );
    let fs = host(
        &[("/etc/nixos/hardware-configuration.nix", leaky.as_str())],
        DATA_MOUNTINFO,
    );
    let scan = scan_at(&fs, ROOT);
    let found: Vec<_> = scan
        .references
        .iter()
        .map(|r| (r.line, r.text.as_str(), r.kind))
        .collect();
    assert_eq!(
        found,
        [
            (27, "/mnt/data", ReferenceKind::MountPoint),
            (28, "/dev/mapper/data", ReferenceKind::Device),
            (32, "data", ReferenceKind::MapperName),
        ]
    );
    assert!(
        scan.references
            .iter()
            .all(|r| r.file == Path::new("/etc/nixos/hardware-configuration.nix"))
    );
}

/// The bare word `hidden` no longer counts: GRUB's `timeoutStyle` takes it
/// as a value, and prose uses it.
#[test]
fn the_word_hidden_alone_passes() {
    for content in [
        "{ boot.loader.grub.timeoutStyle = \"hidden\"; }",
        "{ boot.kernelParams = [ \"hidden\" ]; }",
        "{ }\n# the hidden menu shows on Shift\n",
    ] {
        let scan = scan_configuration(content);
        assert!(scan.is_clean(), "{content}: {scan:#?}");
    }
}

/// A path with `hidden` in it is no trace of this hidden volume: only its
/// own mount point counts.
#[test]
fn paths_named_hidden_pass() {
    for content in [
        "{ fileSystems.\"/mnt/hidden\" = { }; }",
        "{ imports = [ /srv/hidden/extra.nix ]; }",
        "{ inputs.hidden.url = \"path:hidden/nixos\"; }",
        "{ services.nginx.virtualHosts.x.locations.\"/hidden/\".return = \"404\"; }",
    ] {
        let scan = scan_configuration(content);
        assert!(scan.is_clean(), "{content}: {scan:#?}");
    }
}

#[test]
fn nails_is_refused() {
    for (content, expected) in [
        (
            "{ ... }: { imports = [ ./nails/configuration.nix ]; }",
            (1, "./nails/configuration.nix", ReferenceKind::StagedText),
        ),
        (
            "{ config.nails.enable = true; }",
            (1, "nails", ReferenceKind::ToolName),
        ),
        ("{ }\n# NAILS\n", (2, "NAILS", ReferenceKind::ToolName)),
    ] {
        let scan = scan_configuration(content);
        assert_eq!(only_reference(&scan), expected, "{content}");
    }

    let scan = scan_configuration("{ networking.hostName = \"snails-box\"; }");
    assert!(scan.is_clean(), "{scan:#?}");
}

/// The matched text keeps the file's spelling, and every reference names its
/// file and line, in file order.
#[test]
fn references_keep_the_spelling_file_and_line() {
    let fs = host(
        &[
            (
                "/etc/nixos/modules/extra.nix",
                "{ }\n# Mounted at /MNT/DATA by hand\n",
            ),
            (
                "/etc/nixos/configuration.nix",
                "{\n  imports = [ ./modules/extra.nix ];\n  fileSystems.\"/mnt/data/nixos\".device = \"/dev/sdb1\";\n}\n",
            ),
        ],
        DATA_MOUNTINFO,
    );
    let scan = scan_at(&fs, "/mnt/data/");
    let found: Vec<_> = scan
        .references
        .iter()
        .map(|r| (r.file.to_str().unwrap(), r.line, r.text.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("/etc/nixos/configuration.nix", 3, "/mnt/data"),
            ("/etc/nixos/modules/extra.nix", 2, "/MNT/DATA"),
        ]
    );
    assert_eq!(scan.files_read, 2);
}

#[test]
fn nothing_is_inspected_without_a_nix_file() {
    let scan = scan_at(&MockFilesystem::new(), ROOT);
    assert_eq!(scan, BaseConfigScan::default());
    assert!(scan.is_clean());
}

/// A short root such as `/data` is matched as a whole path, not as the end
/// of another one.
#[test]
fn a_short_root_matches_only_its_own_path() {
    let mountinfo = "36 35 254:0 / /data rw - ext4 /dev/mapper/vault rw\n";
    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ services.postgresql.dataDir = \"/var/lib/postgresql/data\"; }",
        )],
        mountinfo,
    );
    assert!(scan_at(&fs, "/data").is_clean());

    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ fileSystems.\"/data\".device = \"/dev/sdb1\"; }",
        )],
        mountinfo,
    );
    let scan = scan_at(&fs, "/data");
    assert_eq!(
        only_reference(&scan),
        (1, "/data", ReferenceKind::MountPoint)
    );
    assert!(!scan.is_clean());
}

/// A pseudo source such as `tmpfs` names no device.
#[test]
fn a_root_without_a_device_has_no_device_marker() {
    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ fileSystems.\"/tmp\".fsType = \"tmpfs\"; }",
        )],
        "36 35 0:42 / /mnt/data rw - tmpfs tmpfs rw\n",
    );
    assert!(scan_at(&fs, ROOT).is_clean());
}

/// A source of `/dev/mapper/` alone names no mapping, and a root of `/` no
/// mount point: an empty name would match the decoy's own `luks.devices`
/// entries, and `/` its own root.
#[test]
fn a_mapping_without_a_name_and_a_root_of_slash_name_nothing() {
    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ boot.initrd.luks.devices.${name}.device = \"/dev/sda2\"; }",
        )],
        "36 35 254:0 / /mnt/data rw - ext4 /dev/mapper/ rw\n",
    );
    assert!(scan_at(&fs, ROOT).is_clean());
    let fs = host(
        &[(
            "/etc/nixos/configuration.nix",
            "{ fileSystems.\"/\".device = \"/dev/sda1\"; }",
        )],
        "",
    );
    assert!(scan_at(&fs, "/").is_clean());
}

#[test]
fn a_custom_mount_point_is_refused_wherever_it_is() {
    let fs = host(
        &[(
            "/etc/nixos/hardware-configuration.nix",
            "{ fileSystems.\"/mnt/vault\" = { device = \"/dev/disk/by-uuid/abcd\"; }; }",
        )],
        "",
    );
    let scan = scan_at(&fs, "/mnt/vault");
    assert_eq!(
        only_reference(&scan),
        (1, "/mnt/vault", ReferenceKind::MountPoint)
    );
}

#[test]
fn the_device_of_the_hidden_root_is_refused_at_any_mount_point() {
    // The captured hidden-root scene (fixture README): the kernel's own line
    // for a filesystem from /dev/mapper/vault at "/fixture/mnt/hidden root",
    // printed with the space octal-escaped. The decoy names the device for
    // its swap, not for that mount point.
    let fs = host(
        &[(
            "/etc/nixos/hardware-configuration.nix",
            "{ swapDevices = [ { device = \"/dev/mapper/vault\"; } ]; }",
        )],
        &crate::kernel_fixtures::userns("mountinfo-hidden-root.txt"),
    );
    let scan = scan_at(&fs, "/fixture/mnt/hidden root");
    assert_eq!(
        only_reference(&scan),
        (1, "/dev/mapper/vault", ReferenceKind::Device)
    );

    // In the same scene /fixture/home is an overlay: the device backs
    // another mount, so it is no trace of that root.
    assert!(scan_at(&fs, "/fixture/home").is_clean());
}

#[test]
fn a_malformed_mountinfo_line_is_skipped() {
    let fs = host(
        &[(
            "/etc/nixos/hardware-configuration.nix",
            "{ swapDevices = [ { device = \"/dev/mapper/vault\"; } ]; }",
        )],
        "garbage line without separator\n36 35 254:0 / /mnt/vault rw - ext4 /dev/mapper/vault rw\n",
    );
    let scan = scan_at(&fs, "/mnt/vault");
    assert_eq!(
        only_reference(&scan),
        (1, "/dev/mapper/vault", ReferenceKind::Device)
    );
}

#[test]
fn an_unrelated_filesystem_entry_passes() {
    let fs = host(
        &[(
            "/etc/nixos/hardware-configuration.nix",
            "{ fileSystems.\"/\" = { device = \"/dev/sda1\"; fsType = \"ext4\"; }; }",
        )],
        "",
    );
    assert!(scan_at(&fs, "/mnt/vault").is_clean());
}

#[test]
fn every_kind_says_what_it_is_and_what_to_do() {
    for kind in [
        ReferenceKind::StagedText,
        ReferenceKind::Device,
        ReferenceKind::DeviceUnit,
        ReferenceKind::Storage,
        ReferenceKind::MountPoint,
        ReferenceKind::MountUnit,
        ReferenceKind::MapperName,
        ReferenceKind::ToolName,
    ] {
        assert!(!kind.reason().is_empty());
        assert!(
            kind.remedy().starts_with("Remove it from that file"),
            "{kind:?}"
        );
    }
    assert!(ReferenceKind::MapperName.remedy().contains("under a name"));
    assert!(ReferenceKind::MountPoint.remedy().contains("at a path"));
    assert!(ReferenceKind::MountUnit.remedy().contains("at a path"));
    assert!(ReferenceKind::Storage.reason().contains("kernel name"));
    assert!(ReferenceKind::Storage.remedy().contains("by its uuid"));
}

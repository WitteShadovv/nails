# The window's trace test on a decoy of the current stable NixOS release
# (window_trace.py runs and judges it): the desktop logged in by autologin on Wayland, a volatile journal, no
# syslog or audit daemon, no swap, and the hidden volume at /mnt/data with the
# engine and the window on it. Last, the decoy disk image, read on the host
# after a shutdown, must hold none of the window's or the launcher's text.
{
  # The stable release's nixpkgs, not the one the engine is built from.
  pkgs,
  parts,
  # A cell's desktop and whether the gate admits it (default.nix).
  cellOf,
  # The Restart cells' disk with the hidden system (default.nix).
  volume,
}:
let
  inherit (pkgs) lib;

  desktops = {
    nixos-26-11-gnome = {
      # A pgrep -f pattern of the process that shows the desktop runs.
      shell = "[g]nome-shell";
      focus = "gnome";
      background = [
        "[e]volution-source-registry"
        "[l]ocalsearch"
      ];
      module = {
        # The first-login tour covers the screen, so the window's page would
        # not show.
        environment.gnome.excludePackages = [ pkgs.gnome-tour ];
        # The test gives a window the focus as a click does, through GNOME
        # Shell's Eval, which only --unsafe-mode answers.
        systemd.user.services."org.gnome.Shell@".serviceConfig.ExecStart = [
          ""
          "${pkgs.gnome-shell}/bin/gnome-shell --unsafe-mode"
        ];
        services = {
          displayManager.gdm.enable = true;
          desktopManager.gnome.enable = true;
          gnome.gnome-initial-setup.enable = false;
          # No dimming, blanking or lock while the phases run: each would
          # land in one phase and not the others, and a blank screen shows
          # no window.
          desktopManager.gnome.extraGSettingsOverrides = ''
            [org.gnome.desktop.session]
            idle-delay=uint32 0
            [org.gnome.desktop.screensaver]
            lock-enabled=false
            idle-activation-enabled=false
            [org.gnome.settings-daemon.plugins.power]
            idle-dim=false
            sleep-inactive-ac-type='nothing'
          '';
        };
      };
    };
    nixos-26-11-plasma = {
      shell = "[p]lasmashell";
      focus = "kde";
      background = [ "[b]aloo_file" ];
      module = {
        services = {
          displayManager.sddm = {
            enable = true;
            wayland.enable = true;
          };
          displayManager.defaultSession = "plasma";
          desktopManager.plasma6.enable = true;
        };
        # As on GNOME above.
        environment.etc = {
          "xdg/kscreenlockerrc".text = ''
            [Daemon]
            Autolock=false
            LockOnResume=false
          '';
          "xdg/powerdevilrc".text = ''
            [AC][Display]
            DimDisplayWhenIdle=false
            TurnOffDisplayWhenIdle=false
            [AC][SuspendAndShutdown]
            AutoSuspendAction=0
          '';
        };
      };
    };
  };

  # What every cell's decoy has beside its desktop.
  decoy = {
    virtualisation = {
      memorySize = 4096;
      cores = 2;
      diskSize = 20480;
    };
    swapDevices = lib.mkForce [ ];
    users.users.testuser = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      initialPassword = "test";
    };
    security.sudo.wheelNeedsPassword = false;
    services = {
      displayManager.autoLogin = {
        enable = true;
        user = "testuser";
      };
      journald.settings.Journal.Storage = "volatile";
    };
    # The desktop's own network setup, NetworkManager.
    networking.useDHCP = lib.mkForce false;
    fonts.packages = [ pkgs.dejavu_fonts ];
    environment.systemPackages = [ pkgs.cryptsetup ];
    system.stateVersion = "25.11";
  };

  # `testScript`'s Trace, which knows the desktop and its operator.
  trace = name: desktop: engine: ''
    trace = window_trace.Trace(
        machine=machine,
        desktop="${(cellOf name).xdg}",
        distribution="${(cellOf name).distribution}",
        release="${(cellOf name).release}",
        shell="${desktop.shell}",
        admitted=${(cellOf name).admitted},
        quiet_bin="${parts.noatimeRun}/bin/noatime-run",
        walk="${parts.walk}",
        load="${parts.load}/bin/load",
        engine="${engine}",
        config="/mnt/data/config/nails.toml",
        neutral="${parts.neutral}",
        focus="${desktop.focus}",
        background=${builtins.toJSON desktop.background},
        shot="window-on-${name}",
    )
  '';

  # The desktop's part of the hidden system: the same desktop, logged in as
  # the hidden system's one user, who may use sudo.
  hiddenDesktop = desktop: {
    imports = [ desktop.module ];
    services.displayManager.autoLogin = {
      enable = true;
      user = "kexec";
    };
    users.users.kexec.extraGroups = [ "wheel" ];
    security.sudo.wheelNeedsPassword = false;
    fonts.packages = [ pkgs.dejavu_fonts ];
  };

  # Enter by Restart from the window (window_restart.py): the same desktop,
  # booted by UEFI firmware on a computer with an IOMMU, as `activate` needs,
  # with the entry harness's hidden system on a second disk.
  restart =
    # `end`: how the window ends the session of a hidden system with a
    # desktop ("end" or "emergency"), or null for one without.
    name: desktop: end:
    pkgs.testers.runNixOSTest {
      name = "window-restart-${name}";
      globalTimeout = 3300;
      enableOCR = true;
      nodes.machine = {
        imports = [
          desktop.module
          decoy
        ];
        virtualisation = {
          useBootLoader = true;
          useEFIBoot = true;
          # Not by its label, which the volume's file system has too
          # (nix/kexec-tests/hidden-system.nix): `check` would take the volume
          # for this system's root. The id is make-disk-image.nix's.
          rootDevice = "/dev/disk/by-partuuid/f222513b-ded1-49fa-b591-20ce86a2fe7f";
          qemu = {
            options = [
              "-machine q35"
              "-device intel-iommu,intremap=off"
            ]
            # The power-off that ends the session stays readable.
            ++ lib.optional (end != null) "-action shutdown=pause";
            drives = [
              {
                name = "volume";
                file = "${volume (if end == null then null else hiddenDesktop desktop)}/disk.qcow2";
                driveExtraOpts = {
                  format = "qcow2";
                  snapshot = "on";
                };
                deviceExtraOpts.serial = "volume";
              }
            ];
          };
        };
        # The disk holds the system alone, not the host's store.
        system.extraDependencies = [
          parts.noatimeRun
          parts.bundle
          parts.hold
        ];
        boot = {
          loader = {
            systemd-boot.enable = true;
            timeout = 0;
          };
          kernelParams = [
            "intel_iommu=on"
            "systemd.gpt_auto=0"
          ];
        };
      };
      testScript = ''
        import os
        import sys

        os.environ["PATH"] = "${
          lib.makeBinPath [
            pkgs.imagemagick
            pkgs.tesseract4
          ]
        }:" + os.environ["PATH"]
        sys.path.insert(0, "${parts.module}")
        import window_restart  # ty: ignore[import-not-found]
        import window_trace  # ty: ignore[import-not-found]

        ${trace name desktop "/mnt/volume/usr/local/sbin/nails"}
        machine.start()

        with subtest("the desktop runs, logged in by autologin on Wayland"):
            trace.login()

        with subtest("Enter by Restart, refused late once, then through"):
            window_restart.Restart(
                trace,
                bundle="${parts.bundle}/gui",
                hold="${parts.hold}/bin/hold",
                volume="/dev/disk/by-id/virtio-volume",
                shot="restart-on-${name}",
            ).run(
                hidden=window_trace.Trace(
                    machine=machine,
                    desktop="${(cellOf name).xdg}",
                    distribution="nixos",
                    release="${(cellOf name).release}",
                    shell="${desktop.shell}",
                    focus="${desktop.focus}",
                    admitted=True,
                    quiet_bin="env",
                    walk="",
                    load="",
                    engine="/usr/local/sbin/nails",
                    config="",
                    user="kexec",
                    shot="session-on-${name}",
                    kept="window-session.json",
                ),
                end=${if end == null then "None" else ''"${end}"''},
            )
      '';
    };

  test =
    name: desktop:
    pkgs.testers.runNixOSTest {
      name = "window-trace-${name}";
      # A desktop's start, four phases of two and a half minutes, a shutdown
      # and the scan of the decoy image.
      globalTimeout = 3300;
      enableOCR = true;

      nodes.machine = {
        imports = [
          desktop.module
          decoy
        ];
        virtualisation = {
          # The hidden volume's disk, /dev/disk/by-id/virtio-data.
          emptyDiskImages = [
            {
              size = 2048;
              driveConfig.deviceExtraOpts.serial = "data";
            }
          ];
        };
        # What the graphical installer's configuration turns on beside the
        # desktop's own module, whose defaults all stay.
        programs.firefox.enable = true;
        security.rtkit.enable = true;
        services = {
          printing.enable = true;
          pipewire = {
            enable = true;
            alsa.enable = true;
            pulse.enable = true;
          };
        };
        environment.systemPackages = [
          pkgs.dbus
          pkgs.fatrace
        ];
        system.extraDependencies = [
          parts.engine
          parts.bundle
          parts.noatimeRun
          parts.attach
          parts.exitRace
          parts.load
          pkgs.python3
          pkgs.weston
        ];
      };

      testScript = ''
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        sys.path.insert(0, "${parts.module}")
        import window_trace  # ty: ignore[import-not-found]

        ENGINE = "/mnt/data/nails"
        # Text only the launcher, the engine's path and the window's program
        # carry: none of it may reach the decoy disk.
        TOKENS = [
            ENGINE,
            "gui/bin/session",
            "NAILS_TEST_ADMIT_WINDOW",
            window_trace.CLIP_CANARY,
        ]
        CONTROL_TOKEN = "WINDOW_TRACE_SCAN_CONTROL_5c1e"

        ${trace name desktop "/mnt/data/nails"}
        machine.start()

        with subtest("the desktop runs, logged in by autologin on Wayland"):
            trace.login()

        with subtest("the hidden volume with the engine and the window on it"):
            machine.succeed(
                "echo -n test | cryptsetup luksFormat -q --iter-time=1 /dev/disk/by-id/virtio-data - && "
                "echo -n test | cryptsetup luksOpen --key-file - /dev/disk/by-id/virtio-data data && "
                "mkfs.ext4 -q /dev/mapper/data && mkdir -p /mnt/data && "
                "mount /dev/mapper/data /mnt/data"
            )
            trace.install("${parts.engine}/bin/nails", "${parts.bundle}/gui")

        with subtest("the gate, with no hook, where the desktop is not admitted"):
            trace.gate()

        with subtest("the phases"):
            trace.run_phases()

        with subtest("what only the window phase has"):
            trace.analyse()

        with subtest("on Plasma: the window without a Konsole, against one"):
            trace.against_konsole()

        with subtest("no program of the operator attaches to the window as it starts"):
            trace.attach("${parts.attach}/bin/attach")

        with subtest("no program of the operator takes the window's input as it ends"):
            trace.exit_race("${parts.exitRace}/bin/exit-race")

        with subtest("a crash of the window or its helper"):
            crashed = trace.crash()

        with subtest("a logout with the window open"):
            kept = trace.kept_at_logout()

        with subtest("the decoy disk image holds none of the window's or the launcher's text"):
            machine.succeed(f"echo {CONTROL_TOKEN} > /root/scan-control && sync")
            machine.shutdown()
            raw = Path(tempfile.mkdtemp(prefix="window-trace-")) / "decoy.raw"
            subprocess.run(
                [
                    "${pkgs.qemu-utils}/bin/qemu-img",
                    "convert",
                    "-O",
                    "raw",
                    str(Path(machine.state_dir) / "machine.qcow2"),
                    str(raw),
                ],
                check=True,
            )
            hits = window_trace.scan(raw, [*TOKENS, CONTROL_TOKEN])
            raw.unlink()
            assert CONTROL_TOKEN in hits, "the scan did not find the control it was given"

        with subtest("the verdict: no unexplained trace"):
            trace.verdict(
                {
                    "what a crash left": crashed,
                    "what the logout kept of the window": kept,
                    "decoy image text": sorted(hits - {CONTROL_TOKEN}),
                }
            )
      '';
    };

  hostDriver =
    vm:
    pkgs.writeShellScriptBin "test-driver" ''
      exec ${vm.driver}/bin/nixos-test-driver "$@"
    '';
in
lib.mapAttrs (name: desktop: hostDriver (test name desktop)) desktops
// {
  nixos-26-11-gnome-restart = hostDriver (
    restart "nixos-26-11-gnome" desktops.nixos-26-11-gnome null
  );
  nixos-26-11-gnome-session = hostDriver (
    restart "nixos-26-11-gnome" desktops.nixos-26-11-gnome "end"
  );
}

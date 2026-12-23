# The README's demo: screenshots of one session on a graphical decoy.
#
# A media test (tests/media/, tag `media`): it runs on demand only, through the
# E2E workflow's `media` input, which uploads its screenshots.
#
# docs/media/ holds an animation cut from the screenshots of one run of this
# test (docs/media/README.md says how). Nothing in a frame is staged: the
# commands are typed into the operator's terminal on the decoy's desktop
# (`check`, `activate`, `status` and `deactivate`, with `-y` and
# `--overlay-only`), the binary on the hidden volume runs them through sudo,
# and the screenshots are QEMU's own screen dumps. The window is started by
# the test, not typed.
#
#   01  the decoy's desktop (lightdm logs testuser in, icewm, a terminal);
#   02  `nails check` in that terminal, on the decoy;
#   03  `nails activate` typed, before Enter;
#   04  the hidden session's desktop after the soft-reboot, the same desktop
#       started again inside the overlay, with `nails status` in its terminal;
#   05  the window (`nails gui`, built with the `gui` cargo feature, which no
#       release enables yet) in the hidden session;
#   06  `nails deactivate` typed, before Enter: the machine powers off;
#   07  the decoy's desktop after the next power-on.
#
# The hidden session looks like the decoy because it is the decoy's own system
# started again on the overlay: the soft-reboot entry gives it no marker of its
# own. The test asserts each step (the hidden root after 03, `place` hidden in
# 04, the power-off after 06, the plain decoy root after 07), so a frame cannot
# show a step that did not happen.
#
# The hidden volume is set up off screen, as in the other tests (LUKS2 on the
# second disk, opened as `data`, mounted at /mnt/data). The decoy is the
# graphical test VM with the settings session-readme-captures gives a clean
# decoy, and the entry is `--overlay-only`: the hidden NixOS build is left out
# to keep the run short.
{ self, pkgs, ... }:
let
  inherit (pkgs) lib;
  hiddenVolume = import ./../../lib/hidden-volume.nix;
  packages = self.packages.x86_64-linux;
  # The release binary with the window's helper and launcher: the `gui`
  # cargo feature, as in session-window-launcher.
  windowEngine = packages.nails.overrideAttrs (old: {
    pname = "nails-window";
    cargoBuildFlags = old.cargoBuildFlags ++ [
      "--features"
      "gui"
    ];
  });
  # The window's program with the libraries its toolkit opens at run time on
  # its RPATH, as in session-window-launcher.
  windowProgram = pkgs.runCommand "session-window" { nativeBuildInputs = [ pkgs.patchelf ]; } ''
    install -D -m 0755 ${packages.nails-gui}/bin/session $out/bin/session
    patchelf --add-rpath ${
      lib.makeLibraryPath [
        pkgs.fontconfig.lib
        pkgs.libxkbcommon
        pkgs.libx11
        pkgs.libxcb
        pkgs.libxcursor
        pkgs.libxext
        pkgs.libxi
        pkgs.libxrandr
        pkgs.libxrender
      ]
    } $out/bin/session
  '';
in
{
  name = "media-readme-demo";
  meta.tags = [ "media" ];

  # Two graphical boots, a soft-reboot and a power-off.
  globalTimeout = 1800;

  nodes.machine =
    { ... }:
    {
      imports = [ ./../../lib/graphical-vm-config.nix ];

      virtualisation.resolution = {
        x = 1280;
        y = 800;
      };
      # As session-readme-captures: an IOMMU that remaps DMA and a kernel
      # that zeroes freed memory, so `check` has nothing to warn of there.
      virtualisation.qemu.options = [ "-device intel-iommu" ];
      boot.kernelParams = [
        "intel_iommu=on"
        "init_on_free=1"
      ];
      services.logind.settings.Login = {
        HandleLidSwitch = "lock";
        HandleLidSwitchExternalPower = "lock";
        HandleLidSwitchDocked = "ignore";
        IdleAction = "ignore";
      };
      systemd.coredump.settings.Coredump = {
        Storage = "none";
        ProcessSizeMax = 0;
      };

      # One terminal at the top left, large enough to read in a frame.
      services.xserver.displayManager.sessionCommands = lib.mkForce ''
        ${pkgs.xterm}/bin/xterm -fa 'DejaVu Sans Mono' -fs 11 -geometry 92x34+8+8 &
      '';
      fonts.packages = [ pkgs.dejavu_fonts ];
      environment.systemPackages = [ pkgs.xdotool ];
      system.extraDependencies = [
        windowEngine
        windowProgram
      ];
    };

  testScript = _: ''
    import json

    from nails_e2e import session

    NAILS = "/mnt/data/nails"
    X = "su - testuser -c 'DISPLAY=:0 {}'"


    def desktop_up():
        """The operator's desktop shows its terminal, and the terminal has the focus."""
        machine.wait_until_succeeds(
            X.format("xdotool search --onlyvisible --class xterm"), timeout=600
        )
        machine.succeed(
            X.format("xdotool search --onlyvisible --class xterm windowactivate --sync")
        )
        # sync-lint: allow sleep -- let the desktop paint before the screenshot
        machine.sleep(3)


    def typed(line):
        """`line` typed into the terminal, without Enter."""
        machine.send_chars(line)
        # sync-lint: allow sleep -- let the terminal echo the line before the screenshot
        machine.sleep(1)


    def ran(line, verb):
        """`line` typed and run in the terminal; returns when `nails <verb>` has
        ended. The bracket keeps pgrep's own shell out of the match."""
        machine.send_chars("clear\n")
        typed(line)
        machine.send_chars("\n")
        # sync-lint: allow sleep -- the typed command starts before the wait looks for its end
        machine.sleep(2)
        machine.wait_until_fails(f"pgrep -f '[n]ails {verb}'", timeout=600)
        # sync-lint: allow sleep -- let the terminal paint the output before the screenshot
        machine.sleep(2)


    machine.start()
    machine.wait_for_unit("multi-user.target")
    desktop_up()
    machine.screenshot("01-decoy-desktop")

    with subtest("the binary on the hidden volume, laid out off screen"):
        machine.succeed("""${hiddenVolume.setupHiddenVolume}""")
        machine.succeed(f"install -m 0755 ${windowEngine}/bin/nails {NAILS}")
        machine.succeed(
            "install -D -m 0755 ${windowProgram}/bin/session /mnt/data/gui/bin/session"
        )
        machine.succeed(f"su - testuser -c 'sudo {NAILS} init /mnt/data'")

    with subtest("check, typed in the decoy's terminal"):
        machine.succeed(
            X.format("xdotool search --onlyvisible --class xterm windowactivate --sync")
        )
        ran(f"sudo {NAILS} check --overlay-only", "check")
        machine.screenshot("02-decoy-check")

    with subtest("activate, typed in the decoy's terminal, enters the hidden session"):
        machine.send_chars("clear\n")
        typed(f"sudo {NAILS} activate -y --overlay-only")
        machine.screenshot("03-decoy-activate")
        try:
            session.follow_soft_reboot(
                machine,
                "activate typed in the terminal",
                "activate",
                start=lambda: machine.send_chars("\n"),
            )
        except AssertionError:
            # The terminal shows why the entry did not happen.
            machine.screenshot("failed-activate")
            raise
        session.assert_hidden_root(machine)

    with subtest("the hidden session's desktop, and status in its terminal"):
        desktop_up()
        status = json.loads(machine.succeed(f"su - testuser -c 'sudo {NAILS} --json status'"))
        assert status["data"]["place"] == "hidden", status
        ran(f"sudo {NAILS} status", "status")
        machine.screenshot("04-hidden-status")

    with subtest("the window in the hidden session"):
        machine.succeed("test -f /home/testuser/.Xauthority")
        machine.succeed(
            "su - testuser -c 'DISPLAY=:0 XAUTHORITY=/home/testuser/.Xauthority "
            f"sudo --preserve-env=DISPLAY,XAUTHORITY {NAILS} gui'"
        )
        machine.wait_until_succeeds(
            X.format("xdotool search --onlyvisible --name ^Session$"), timeout=120
        )
        machine.succeed(
            X.format("xdotool search --onlyvisible --name ^Session$ windowmove 780 60")
        )
        # sync-lint: allow sleep -- the window asks its helper for the status before it paints
        machine.sleep(8)
        machine.screenshot("05-hidden-window")

    with subtest("deactivate, typed in the hidden session's terminal, powers off"):
        machine.succeed(
            X.format("xdotool search --onlyvisible --class xterm windowactivate --sync")
        )
        machine.send_chars("clear\n")
        typed(f"sudo {NAILS} deactivate -y")
        machine.screenshot("06-hidden-deactivate")
        since = len(machine.full_console_log)
        machine.send_chars("\n")
        session.follow_power_off(machine, None, "deactivate", console_index=since)

    with subtest("the next power-on starts the decoy"):
        session.boot_decoy(machine)
        desktop_up()
        machine.screenshot("07-decoy-again")
  '';
}

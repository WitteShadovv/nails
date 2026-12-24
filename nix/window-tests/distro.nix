# The window's trace test on a distribution's desktop (window_trace.py runs
# and judges it): a desktop test image, where /usr and every library, font and
# configuration file a program reads lie on the decoy disk. It boots the image
# with its display manager's automatic login on Wayland, makes the decoy
# amnesic as the operator guide says (a volatile journal, no log or audit
# daemon), masks every timer, stops dimming and the screen lock, and boots once
# more; then it puts a hidden root at /mnt/data with the engine and the window
# on it, and runs the phases.
{
  pkgs,
  nix-vm-test,
  parts,
  # A cell's desktop and whether the gate admits it (default.nix).
  cellOf,
}:
let
  inherit (pkgs) lib;

  desktopVm = import ./desktop-vm.nix { inherit pkgs nix-vm-test; };
  hiddenRoot = import ./hidden-root.nix;
  defaults = import ./defaults.nix { inherit pkgs; };
  images = lib.importJSON ../distro-tests/images.json;

  # The desktop images (nix/distro-tests/desktop): the family that says how
  # nix-vm-test prepares each, a pgrep -f pattern of its shell, its
  # compositor (window_trace.py, focus) and what a default installation runs
  # in the background there (window_trace.py, background).
  desktops = {
    debian-13-gnome = {
      family = "debian";
      shell = "[g]nome-shell";
      focus = "gnome";
      openKernel = "False";
      writers = "${pkgs.fatrace}/bin/fatrace -t -t -f '+WD<>' -o";
      background = [
        "[g]nome-software"
        "[e]volution-source-registry"
        "[l]ocalsearch|[t]racker-miner-fs"
      ];
    };
    fedora-44-kde = {
      family = "fedora";
      shell = "[p]lasmashell";
      focus = "kde";
      # The image's 6.19.10 has no fix of CVE-2026-46333, so the race must be
      # won there where the window runs in the operator's own group.
      openKernel = "True";
      # Its disk is btrfs.
      writers = "${parts.writes}/bin/writes";
      background = [
        "[a]brtd"
        "[b]aloo_file"
        "[D]iscoverNotifier"
        "[k]deconnectd"
      ];
    };
  };

  # The text recognition of the driver's get_screen_text needs tesseract on its
  # PATH, and the screen the standard VGA card.
  withScreen =
    test:
    pkgs.writeShellScriptBin "test-driver" ''
      export PATH="${lib.makeBinPath [ pkgs.tesseract4 ]}:$PATH"
      export QEMU_OPTS="''${QEMU_OPTS:+$QEMU_OPTS }-vga std"
      exec ${test}/bin/test-driver "$@"
    '';

  # `testScript`, once what it imports is there (script_imports.py): nothing
  # else checks a distribution's script before the runner starts it.
  checked =
    name: testScript:
    let
      script = pkgs.writeText "window-trace-${name}.py" testScript;
      imports = pkgs.runCommand "window-trace-${name}-imports" { } ''
        ${pkgs.python3}/bin/python3 -B ${./script_imports.py} ${script}
        touch $out
      '';
    in
    "# Imports checked: ${imports}\n" + testScript;

  driverFor =
    name: desktop:
    withScreen (desktopVm {
      inherit name;
      inherit (desktop) family;
      inherit (images.${name}) source;
      testScript = checked name ''
        import sys
        import time

        sys.path.insert(0, "${parts.module}")
        import window_trace  # noqa: E402

        ENGINE = "/mnt/data/nails"
        USER = "testuser"
        # The screen stays on and unlocked (GNOME).
        GSETTINGS = (
            "[org.gnome.desktop.session]\nidle-delay=uint32 0\n"
            "[org.gnome.desktop.screensaver]\nlock-enabled=false\nidle-activation-enabled=false\n"
            "[org.gnome.settings-daemon.plugins.power]\nidle-dim=false\n"
            "sleep-inactive-ac-type='nothing'\n"
        )

        vm.start(allow_reboot=True)
        vm.wait_for_unit("multi-user.target")
        print(vm.succeed("cat /etc/os-release; uname -r; findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS"))

        with subtest("what a default installation has and the image lacks"):
            vm.succeed("""${defaults.${name}}""", timeout=900)

        with subtest("prepare the decoy, then boot it once more"):
            vm.succeed("""${hiddenRoot.makeDecoyAmnesic}""")
            vm.succeed(
                "for timer in $(systemctl list-units --type=timer --all --plain --no-legend "
                + "| awk '{print $1}'); do systemctl mask \"$timer\"; done; "
                + "if [ -d /etc/cloud ]; then touch /etc/cloud/cloud-init.disabled; fi"
            )
            # cron and anacron run the same daily and hourly jobs as the timers,
            # with the same effect.
            vm.succeed(
                "for unit in cron.service crond.service anacron.service; do "
                + "if systemctl cat $unit >/dev/null 2>&1; then systemctl mask $unit; fi; done"
            )
            # The operator's sudo needs no password here: no one can type it.
            vm.succeed(
                f"echo '{USER} ALL=(ALL:ALL) NOPASSWD:SETENV: ALL' > /etc/sudoers.d/zz-operator "
                + "&& chmod 0440 /etc/sudoers.d/zz-operator"
            )
            # No dimming, blanking or lock while the phases run: each would
            # land in one phase and not the others.
            vm.succeed(
                "mkdir -p /etc/xdg && "
                + "printf '[Daemon]\\nAutolock=false\\nLockOnResume=false\\n' > /etc/xdg/kscreenlockerrc && "
                + "printf '[AC][Display]\\nDimDisplayWhenIdle=false\\nTurnOffDisplayWhenIdle=false\\n"
                + "[AC][SuspendAndShutdown]\\nAutoSuspendAction=0\\n' > /etc/xdg/powerdevilrc"
            )
            # The test gives a window the focus as a click does, through
            # GNOME Shell's Eval, which only --unsafe-mode answers.
            vm.succeed(
                "if command -v gnome-shell >/dev/null; then "
                + "d=/etc/systemd/user/org.gnome.Shell@wayland.service.d && mkdir -p $d && "
                + "printf '[Service]\\nExecStart=\\nExecStart=%s --unsafe-mode\\n' "
                + "\"$(command -v gnome-shell)\" > $d/unsafe.conf; fi"
            )
            vm.succeed(
                "if [ -d /usr/share/glib-2.0/schemas ]; then "
                + f"cat > /usr/share/glib-2.0/schemas/zz-operator.gschema.override <<'EOF'\n{GSETTINGS}EOF\n"
                + "glib-compile-schemas /usr/share/glib-2.0/schemas; fi"
            )
            # The reboot, followed to the new backdoor on the console.
            since = len(vm.full_console_log)
            vm.execute("(sleep 1; systemctl reboot) >/dev/null 2>&1 &", check_return=False, check_output=False)
            vm.connected = False
            deadline = time.monotonic() + 600
            while not window_trace.backdoor_announced(vm.full_console_log[since:]):
                assert time.monotonic() < deadline, "no backdoor after the reboot"
                time.sleep(1)
            vm.connect()
            vm.wait_for_unit("multi-user.target")

        trace = window_trace.Trace(
            machine=vm,
            desktop="${(cellOf name).xdg}",
            distribution="${(cellOf name).distribution}",
            release="${(cellOf name).release}",
            shell="${desktop.shell}",
            admitted=${(cellOf name).admitted},
            quiet_bin="${parts.noatimeRun}/bin/noatime-run",
            walk="${parts.walk}",
            load="${parts.load}/bin/load",
            engine=ENGINE,
            config="/mnt/data/config/nails.toml",
            neutral="${parts.neutral}",
            focus="${desktop.focus}",
            background=${builtins.toJSON desktop.background},
            shot="window-on-${name}",
            dbus_monitor="${pkgs.dbus}/bin/dbus-monitor",
            fatrace="${desktop.writers}",
        )

        with subtest("the desktop runs, logged in by its display manager on Wayland"):
            trace.login()

        with subtest("the hidden root with the engine and the window on it"):
            vm.succeed("""${hiddenRoot.setupHiddenRoot}""")
            trace.install("${parts.engine}/bin/nails", "${parts.bundle}/gui")

        with subtest("the gate, with no hook, where the desktop is not admitted"):
            trace.gate()

        with subtest("the software centre's metadata is fresh"):
            trace.refresh_packages()

        with subtest("the phases"):
            trace.run_phases()

        with subtest("what only the window phase has"):
            trace.analyse()

        with subtest("on Plasma: the window without a Konsole, against one"):
            trace.against_konsole()

        with subtest("no program of the operator attaches to the window as it starts"):
            trace.attach("${parts.attach}/bin/attach")

        with subtest("no program of the operator takes the window's input as it ends"):
            trace.exit_race("${parts.exitRace}/bin/exit-race", open_kernel=${desktop.openKernel})

        with subtest("a crash of the window or its helper"):
            crashed = trace.crash()

        with subtest("a logout with the window open"):
            kept = trace.kept_at_logout()

        with subtest("the verdict: no unexplained trace"):
            trace.verdict(
                {
                    "what a crash left": crashed,
                    "what the logout kept of the window": kept,
                    "files that hold the copied value": trace.files_holding_the_clip_canary(),
                }
            )
      '';
    });
in
lib.mapAttrs driverFor desktops

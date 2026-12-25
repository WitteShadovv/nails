# The window's trace test on a distribution's desktop (window_trace.py runs
# and judges it): a desktop test image, where /usr and every library, font and
# configuration file a program reads lie on the decoy disk. It boots the image
# with its display manager's automatic login on Wayland, makes the decoy
# amnesic as the operator guide says (a volatile journal, no log or audit
# daemon), masks every timer, stops dimming and the screen lock, and boots once
# more; then it puts a hidden root at /run/data with the engine and the window
# on it, and runs the phases.
{
  pkgs,
  nix-vm-test,
  parts,
  # A cell's desktop and whether the gate admits it, and every desktop's
  # cells by their drivers' names (default.nix).
  cellOf,
  dealt,
}:
let
  inherit (pkgs) lib;

  desktopVm = import ./desktop-vm.nix { inherit pkgs nix-vm-test; };
  hiddenRoot = import ./hidden-root.nix;
  defaults = import ./defaults.nix { inherit pkgs; };
  images = lib.importJSON ../distro-tests/images.json;

  # What Fedora 44's two images share.
  fedora44 = {
    family = "fedora";
    # The images' 6.19.10 has no fix of CVE-2026-46333, so the race must be
    # won there where the window runs in the operator's own group.
    openKernel = "True";
    # Their disk is btrfs.
    writers = "${parts.writes}/bin/writes";
  };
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
    fedora-44-gnome = fedora44 // {
      shell = "[g]nome-shell";
      focus = "gnome";
      background = [
        "[a]brtd"
        "[g]nome-software"
        "[e]volution-source-registry"
        "[l]ocalsearch"
      ];
    };
    fedora-44-kde = fedora44 // {
      shell = "[p]lasmashell";
      focus = "kde";
      background = [
        "[a]brtd"
        "[b]aloo_file"
        "[D]iscoverNotifier"
        "[k]deconnectd"
      ];
    };
    ubuntu-26-04-gnome = {
      # A cell's name has no dot, as it is an attribute of the flake.
      image = "ubuntu-26.04-gnome";
      family = "ubuntu";
      shell = "[g]nome-shell";
      focus = "gnome";
      openKernel = "False";
      # Its software centre is a snap and nothing asks PackageKit.
      packages = false;
      # snapd reads its state every five minutes, counted from its start.
      beforePhase = "systemctl restart snapd.service";
      # docs/kexec-install.md has a user turn apport off, which the phases go
      # by. The window's crashes meet it as Ubuntu ships it.
      turnOff.trace = ''
        systemctl disable --now apport.service
        systemctl mask apport-coredump-hook@.service
      '';
      crashHandler = "apport";
      writers = "${pkgs.fatrace}/bin/fatrace -t -t -f '+WD<>' -o";
      background = [
        "[d]ing.js"
        "[e]volution-source-registry"
        "[l]ib/snapd/snapd"
        "[l]ocalsearch"
        "[s]napd-desktop-integration"
        "[u]pdate-notifier"
      ];
    };
  };

  # The text recognition needs its programs, and the screen the standard VGA
  # card.
  withScreen =
    test:
    pkgs.writeShellScriptBin "test-driver" ''
      export PATH="${parts.screen}:$PATH"
      export QEMU_OPTS="''${QEMU_OPTS:+$QEMU_OPTS }-vga std"
      # As long as the NixOS cells get (nixos.nix).
      exec ${pkgs.coreutils}/bin/timeout 2400 ${test}/bin/test-driver "$@"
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
    # `part`: a cell of steps.nix.
    name: desktop: part:
    let
      steps = import ./steps.nix {
        inherit parts;
        inherit (desktop) openKernel;
        packages = desktop.packages or true;
      };
    in
    withScreen (desktopVm {
      name = "${name}-${part}";
      inherit (desktop) family;
      inherit (images.${desktop.image or name}) source;
      testScript = checked "${name}-${part}" ''
        import sys
        import time

        sys.path.insert(0, "${parts.module}")
        import window_trace  # noqa: E402

        ENGINE = "/run/data/nails"
        USER = "testuser"
        # The screen stays on and unlocked (GNOME).
        GSETTINGS = (
            "[org.gnome.desktop.session]\nidle-delay=uint32 0\n"
            "[org.gnome.desktop.screensaver]\nlock-enabled=false\nidle-activation-enabled=false\n"
            "[org.gnome.settings-daemon.plugins.power]\nidle-dim=false\n"
            "sleep-inactive-ac-type='nothing'\n"
        )


        def boot_once_more():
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


        def put_volume():
            vm.succeed("""${hiddenRoot.setupHiddenRoot}""")
            trace.install("${parts.engine}/bin/nails", "${parts.bundle}/gui")


        def start_again():
            boot_once_more()
            put_volume()


        vm.start(allow_reboot=True)
        vm.wait_for_unit("multi-user.target")
        print(vm.succeed("cat /etc/os-release; uname -r; findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS"))

        with subtest("what a default installation has and the image lacks"):
            vm.succeed("""${defaults.${name}}${desktop.turnOff.${part} or ""}""", timeout=900)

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
            # GNOME Shell's Eval, which only --unsafe-mode answers. Its unit
            # names the session's type, and from GNOME 50 on the unit is one for
            # every mode. The command stays the distribution's own.
            vm.succeed(
                "if command -v gnome-shell >/dev/null; then found=; "
                + "for unit in org.gnome.Shell@wayland.service org.gnome.Shell@.service; do "
                + "at=/usr/lib/systemd/user/$unit; [ -e $at ] || continue; "
                + "d=/etc/systemd/user/$unit.d; mkdir -p $d; "
                + "{ printf '[Service]\\nExecStart=\\n'; "
                + "sed -n 's/^ExecStart=.*/& --unsafe-mode/p' $at; } > $d/unsafe.conf; "
                + "grep -q unsafe-mode $d/unsafe.conf || exit 1; found=1; done; "
                + "[ -n \"$found\" ]; fi"
            )
            vm.succeed(
                "if [ -d /usr/share/glib-2.0/schemas ]; then "
                + f"cat > /usr/share/glib-2.0/schemas/zz-operator.gschema.override <<'EOF'\n{GSETTINGS}EOF\n"
                + "glib-compile-schemas /usr/share/glib-2.0/schemas; fi"
            )
            boot_once_more()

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
            config="/run/data/config/nails.toml",
            neutral="${parts.neutral}",
            focus="${desktop.focus}",
            background=${builtins.toJSON desktop.background},
            before_phase="${desktop.beforePhase or ""}",
            crash_handler="${desktop.crashHandler or ""}",
            shot="window-on-${name}",
            dbus_monitor="${pkgs.dbus}/bin/dbus-monitor",
            fatrace="${desktop.writers}",
            opens="${parts.writes}/bin/writes opens",
            start_again=start_again,
        )

        with subtest("the desktop runs, logged in by its display manager on Wayland"):
            trace.login()

        with subtest("the hidden root with the engine and the window on it"):
            put_volume()

        ${steps.${part}.run}
        with subtest("the verdict: no unexplained trace"):
            problems["files that hold the copied value"] = trace.files_holding_the_clip_canary()
            ${steps.${part}.judge}(problems)
      '';
    });
in
dealt desktops driverFor

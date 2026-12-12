# An activation interrupted after it built the next root, and the guards that
# keep the decoy safe from what it leaves behind.
#
# Replaces the live-overlay crash-mid-activation, signal-during-activation,
# emergency-from-activating, guard-rollback, kill-deactivating-recover and
# stale-active tests. The hidden "NixOS configuration" here is a flake whose
# toplevel is a build that sleeps, so the activation can be stopped at a known
# point: /run/nextroot is populated, the plan written but not armed, and the
# transition's unit installed.
#
#   1. SIGKILL during the build. `status` reports the interrupted entry and
#      `check` refuses. A plain `systemctl reboot` becomes a soft-reboot
#      (systemd >= 255 does that for a populated /run/nextroot); the transition
#      step refuses the unarmed tree and detaches it, so the machine stays on
#      the plain decoy root.
#   2. SIGKILL again, then `nails recover` removes the next root, the plan and
#      the transition's unit, and `check` passes its session-state check again.
#   3. Ctrl+C (SIGINT to the process group) during the build rolls the entry
#      back by itself, and its notice says the build's work stays on the
#      hidden volume while nothing was written to the decoy disk.
#   4. `nails emergency` during the build detaches the next root, removes
#      the runtime files and reloads PID 1, which forgets the drop-in.
#
# From the drop-in's reload on, PID 1 also has the session's timeout guard: a
# switch that hangs until soft-reboot.target's job timeout powers off instead
# of being forced through (session-switch-timeout). A killed activation leaves
# it with the other leftovers, where a forced switch would enter the unarmed
# next root; every path above removes it, and PID 1 forgets it.
{ self, pkgs, ... }:
let
  hiddenVolume = import ./../../lib/hidden-volume.nix;
in
{
  name = "session-interrupted-entry";
  meta.tags = [
    "state"
    "faults"
    "session"
  ];
  globalTimeout = 1500;

  nodes.machine =
    { lib, ... }:
    {
      imports = [ ./../../lib/vm-config.nix ];
      environment.systemPackages = [ self.packages.${pkgs.stdenv.hostPlatform.system}.nails ];
      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        substituters = lib.mkForce [ ];
      };
      # The slow build's builder and its sleep must be in the guest store and
      # registered.
      system.extraDependencies = [
        pkgs.bash
        pkgs.coreutils
      ];
    };

  testScript = _: ''
    import shlex

    from nails_e2e import session

    CONFIG = "/mnt/data/config/nails.toml"
    BASH = "${pkgs.bash}"
    COREUTILS = "${pkgs.coreutils}"
    FLAKE = "/root/slow-hidden"


    def start_activation(label):
        """Start an activation that stops in its hidden build, as its own
        process group, and wait until the build runs."""
        # TODO(KVM): confirm this VM's decoy passes full pre-flight now that
        # --no-preflight is gone, so the activation still reaches its hidden
        # build and the interruption point exists.
        machine.succeed(
            "setsid sh -c "
            + shlex.quote(
                f"nails --config {CONFIG} activate -y "
                f"--nixos-flake {FLAKE}#slow > /mnt/data/{label}.log 2>&1"
            )
            + " </dev/null >/dev/null 2>&1 &"
        )
        log = f"/mnt/data/{label}.log"

        def building(_last_try: bool) -> bool:
            # `[6]` keeps the pattern from matching the shell that runs pgrep.
            if machine.execute("pgrep -f 'sleep [6]000' && mountpoint -q /run/nextroot")[0] == 0:
                return True
            if machine.execute(f"! pgrep -x nails && test -s {log}")[0] == 0:
                raise Exception(
                    f"{label}: the activation ended before its build:\n"
                    + machine.execute(f"cat {log}")[1]
                )
            return False

        retry(building, timeout_seconds=180)
        machine.succeed("test -s /run/overlay-runtime/plan.json")
        machine.succeed(
            "test -s /run/systemd/system.control/systemd-soft-reboot.service"
        )
        assert timeout_action() == "poweroff-force", f"{label}: {timeout_action()}"


    def timeout_action():
        """What PID 1 does when soft-reboot.target's job times out."""
        return machine.succeed(
            "systemctl show -P JobTimeoutAction soft-reboot.target"
        ).strip()


    def kill_activation():
        machine.succeed("pkill -9 -x nails")
        machine.execute("pkill -9 -f 'sleep [6]000'; pkill -9 -x nix")
        machine.wait_until_fails("pgrep -x nails", timeout=30)


    def leftovers():
        return {
            "nextroot": machine.execute("mountpoint -q /run/nextroot")[0] == 0,
            "plan": machine.execute("test -e /run/overlay-runtime")[0] == 0,
            "dropin": machine.execute(
                "test -e /run/systemd/system.control/systemd-soft-reboot.service"
            )[0]
            == 0,
            "guard": machine.execute(
                "test -e /run/systemd/system/soft-reboot.target.d"
            )[0]
            == 0,
        }


    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("""${hiddenVolume.setupHiddenVolume}""")
    machine.succeed("nails init /mnt/data")
    machine.succeed(
        f"cat > {CONFIG} <<'EOF'\n"
        "hidden_volume_root = \"/mnt/data\"\n"
        "minimum_space_mb = 100\n"
        "rebuild_space_mb = 64\n"
        "EOF"
    )
    machine.succeed(f"mkdir -p {FLAKE}")
    machine.succeed(
        f"cat > {FLAKE}/flake.nix <<'EOF'\n"
        "{\n"
        "  outputs = { self }: {\n"
        "    nixosConfigurations.slow.config.system.build.toplevel = derivation {\n"
        "      name = \"slow-hidden-system\";\n"
        "      system = \"x86_64-linux\";\n"
        f"      builder = builtins.storePath \"{BASH}\" + \"/bin/bash\";\n"
        # The build sandbox has no PATH: name sleep by its store path, which
        # also makes coreutils an input of the build.
        f"      args = [ \"-c\" (\"exec \" + builtins.storePath \"{COREUTILS}\" + \"/bin/sleep 6000\") ];\n"
        "    };\n"
        "  };\n"
        "}\n"
        "EOF"
    )
    # nails builds with --no-update-lock-file: the flake carries its lock.
    machine.succeed(
        f"cat > {FLAKE}/flake.lock <<'EOF'\n"
        '{ "nodes": { "root": {} }, "root": "root", "version": 7 }\n'
        "EOF"
    )

    with subtest("a killed activation leaves an interrupted entry that status reports"):
        start_activation("killed-1")
        kill_activation()
        assert leftovers() == {
            "nextroot": True,
            "plan": True,
            "dropin": True,
            "guard": True,
        }, leftovers()
        # Until the leftovers go, a hang of a switch still powers off: forced
        # through, it would enter the unarmed next root.
        assert timeout_action() == "poweroff-force", timeout_action()
        rc, out = machine.execute(f"nails --config {CONFIG} status --json")
        machine.log(out)
        assert rc == 7, f"status exit {rc} for an interrupted entry"
        assert "nails recover" in out, out
        rc, out = machine.execute(f"nails --config {CONFIG} check --overlay-only")
        assert rc == 4, f"check must refuse an interrupted entry (rc={rc})"

    with subtest("a plain reboot never enters the leftover next root"):
        timings = session.follow_soft_reboot(machine, "systemctl reboot", "stray-reboot")
        machine.log(f"stray reboot timings: {timings}")
        session.assert_decoy_root(machine)
        assert leftovers() == {
            "nextroot": False,
            "plan": False,
            "dropin": False,
            "guard": False,
        }, leftovers()
        assert timeout_action() == "soft-reboot-force", timeout_action()
        # The guard closes the hidden backend too, as a real reboot would.
        machine.wait_until_succeeds("test ! -e /dev/mapper/data", timeout=60)

    with subtest("recover removes an interrupted entry"):
        machine.succeed("""${hiddenVolume.reopenHiddenVolume}""")
        start_activation("killed-2")
        kill_activation()
        out = machine.succeed(f"nails --config {CONFIG} recover")
        assert "Removed" in out, out
        # The volume holding the configuration is mounted: recover leaves the
        # backend open and says so.
        assert "still open and in use" in out, out
        assert leftovers() == {
            "nextroot": False,
            "plan": False,
            "dropin": False,
            "guard": False,
        }, leftovers()
        assert timeout_action() == "soft-reboot-force", timeout_action()
        session.assert_decoy_root(machine)
        machine.succeed(f"nails --config {CONFIG} status")

    with subtest("Ctrl+C during the build rolls the entry back"):
        start_activation("interrupted")
        pgid = machine.succeed("ps -o pgid= -p $(pgrep -x nails)").strip()
        machine.succeed(f"kill -INT -- -{pgid}")
        machine.wait_until_fails("pgrep -x nails", timeout=60)
        machine.execute("pkill -9 -f 'sleep [6]000'")
        assert leftovers() == {
            "nextroot": False,
            "plan": False,
            "dropin": False,
            "guard": False,
        }, leftovers()
        assert timeout_action() == "soft-reboot-force", timeout_action()
        session.assert_decoy_root(machine)
        # The notice says what the cancel left: nothing on the decoy disk, and
        # what the hidden system's build had finished on the hidden volume.
        # Not `log`: at the top level of the script that is the driver's logger.
        cancel_log = machine.succeed("cat /mnt/data/interrupted.log")
        machine.log(cancel_log)
        assert (
            "Activation cancelled. It wrote nothing to this computer's disk." in cancel_log
        ), cancel_log
        assert (
            "Anything already built stays on the hidden volume for the next activation."
            in cancel_log
        ), cancel_log
        assert "nothing was changed" not in cancel_log, cancel_log

    with subtest("emergency during an entry detaches it"):
        start_activation("emergency-during")
        out = machine.succeed(f"nails --config {CONFIG} emergency")
        machine.log(out)
        assert "interrupted activation" in out, out
        machine.fail("mountpoint -q /run/nextroot")
        machine.fail("test -e /run/overlay-runtime")
        kill_activation()
        # The emergency reloads PID 1, which would otherwise keep the removed
        # transition's unit loaded until its next reload.
        for unit in ("systemd-soft-reboot.service", "soft-reboot.target"):
            need = machine.succeed(f"systemctl show -P NeedDaemonReload {unit}").strip()
            dropins = machine.succeed(f"systemctl show -P DropInPaths {unit}").strip()
            fragment = machine.succeed(f"systemctl show -P FragmentPath {unit}").strip()
            assert need == "no", f"{unit}: {need}"
            assert "/run/systemd/system/" not in dropins, f"{unit}: {dropins}"
            assert not fragment.startswith("/run/systemd/system.control/"), f"{unit}: {fragment}"
        machine.fail("test -e /run/systemd/system/soft-reboot.target.d")
        assert timeout_action() == "soft-reboot-force", timeout_action()
        session.assert_decoy_root(machine)
  '';
}

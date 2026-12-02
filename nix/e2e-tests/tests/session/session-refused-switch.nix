# A switch the transition refuses powers the machine off, and `status` gives
# the reason once the hidden volume is open again.
#
# Right before PID 1 switches, the transition checks the next root the way PID
# 1 will. The step fails closed: an entry that fails any check powers the
# machine off (the decoy's shutdown already ran, as for a power-off, and a
# return into the decoy would write records an ordinary boot never writes).
# It runs after `umount.target`: the decoy's shutdown has unmounted the hidden
# volume at /mnt/data by then, and the reason can reach the volume only
# through its bind in the next root. Here a unit's stop, which runs in the
# decoy's shutdown after the activation enqueued the soft-reboot, covers the
# next root's /etc with an empty tmpfs, so the next root is no OS tree any
# more:
#
#   1. the machine powers off for real (the kernel's "reboot: Power down" and
#      no userspace before it), and the next cold boot is the plain decoy with
#      the hidden mapping closed, the decoy's own soft-reboot unit and the
#      reason nowhere on the decoy's root filesystem;
#   2. the hidden volume, opened again, holds the reason: `status` names the
#      refused switch with its time and reason, and its JSON reports
#      `switch_refused` with the refusal's own reason;
#   3. `recover` resets the record the activation left at active, and the
#      reason stays;
#   4. a drop-in of the decoy's that would run the step in a mount namespace
#      of its own (`TemporaryFileSystem=/run/systemd`, where the step would
#      see no plan and let the switch go on without its masks) refuses the
#      activation before anything is staged, read from PID 1 over D-Bus;
#   5. the next activation clears the reason and enters the hidden root.
_:
let
  hiddenVolume = import ./../../lib/hidden-volume.nix;
  testHelpers = import ./../../lib/test-helpers.nix;
in
{
  name = "session-refused-switch";
  meta.tags = [
    "session"
    "state"
  ];

  testScript = _: ''
    import json

    from nails_e2e import session

    ${testHelpers.writeHeadlessConfigFn}
    ${testHelpers.readStatusJsonFn}
    ${testHelpers.canonicalActivateFn}

    CONFIG = "/mnt/data/config/nails.toml"
    REASON = "the next root has neither /etc/os-release nor /usr/lib/os-release"
    MOUNT = "/run/current-system/sw/bin/mount"
    # The next root's /etc behind an empty tmpfs, and /usr/lib too where the
    # next root has one: then it has no os-release.
    HIDE = (
        f"{MOUNT} -t tmpfs none /run/nextroot/etc; "
        "if [ -d /run/nextroot/usr/lib ]; then "
        f"{MOUNT} -t tmpfs none /run/nextroot/usr/lib; fi"
    )

    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("""${hiddenVolume.setupHiddenVolume}""")
    write_headless_config(CONFIG)

    with subtest("a switch the transition refuses powers the machine off"):
        # It stops with the rest of the decoy, after the activation enqueued the
        # soft-reboot and before the transition checks the next root.
        machine.succeed(
            "systemd-run --unit break-next-root -p Type=oneshot -p RemainAfterExit=yes "
            f"-p ExecStop='/bin/sh -c \"{HIDE}\"' "
            "/run/current-system/sw/bin/true"
        )
        machine.succeed("systemctl is-active break-next-root.service")
        # The step's power-off: QEMU exits after the kernel said it powered
        # off, and no userspace (the hidden one or the decoy's) came up first.
        session.follow_power_off(
            machine,
            f"set -o pipefail; nails --config {CONFIG} activate -y --overlay-only 2>&1 "
            f"| tee /mnt/data/refused.log > {session.SERIAL_CONSOLE}",
            "refused",
        )

    with subtest("the next cold boot is the plain decoy, without the reason"):
        session.boot_decoy(machine)
        machine.fail("test -e /run/systemd/system.control/systemd-soft-reboot.service")
        machine.fail("test -e /run/systemd/system/soft-reboot.target.d")
        action = machine.succeed(
            "systemctl show -P JobTimeoutAction soft-reboot.target"
        ).strip()
        assert action == "soft-reboot-force", action
        # The reason went to the hidden volume, never to the decoy's disk (the
        # volume itself holds it: see below).
        found = machine.succeed("find / -xdev -name last-switch.json -print 2>/dev/null || true")
        assert found == "", found

    with subtest("status names the refused switch, its time and its reason"):
        machine.succeed("""${hiddenVolume.reopenHiddenVolume}""")
        print(machine.succeed("cat /mnt/data/refused.log || true"))
        machine.succeed("test -s /mnt/data/last-switch.json")
        data = read_status_json(CONFIG)
        machine.log(json.dumps(data, indent=1))
        assert data["place"] == "decoy", data
        assert data["attention"] == "switch_refused", data
        assert data["reason"] == REASON, data
        assert data["switch_refusal"]["reason"] == REASON, data
        assert "recover" in data["remediation"], data
        out = machine.succeed(f"nails --config {CONFIG} status")
        machine.log(out)
        assert "Last switch:        refused at " in out, out
        assert REASON in out, out
        assert "the switch into it was refused" in out, out

    with subtest("recover resets the record, and the reason stays"):
        machine.succeed(f"nails --config {CONFIG} recover")
        data = read_status_json(CONFIG)
        assert data["attention"] == "switch_refused", data
        assert data["reason"] == REASON, data
        assert "remediation" not in data, data
        out = machine.succeed(f"nails --config {CONFIG} status")
        assert REASON in out, out
        assert "none is running" not in out, out

    with subtest("a drop-in that would run the step in a namespace of its own refuses"):
        dropin = "/run/systemd/system/systemd-soft-reboot.service.d/zz-namespace.conf"
        machine.succeed(
            f"mkdir -p $(dirname {dropin}) && "
            f"printf '[Service]\\nTemporaryFileSystem=/run/systemd\\n' > {dropin}"
        )
        status, out = machine.execute(
            f"nails --config {CONFIG} activate -y --overlay-only 2>&1"
        )
        machine.log(out)
        assert status != 0, out
        assert "zz-namespace.conf" in out, out
        machine.fail("mountpoint -q /run/nextroot")
        machine.fail("test -e /run/systemd/system.control/systemd-soft-reboot.service")
        machine.succeed(f"rm -r $(dirname {dropin}) && systemctl daemon-reload")

    with subtest("the next activation clears the reason and enters"):
        machine.fail("systemctl is-active break-next-root.service")
        canonical_activate(CONFIG, "--overlay-only", "activate")
        machine.fail("test -e /mnt/data/last-switch.json")
        data = read_status_json(CONFIG)
        assert data["place"] == "hidden", data
        assert data["attention"] is None, data
        assert "switch_refusal" not in data, data
  '';
}

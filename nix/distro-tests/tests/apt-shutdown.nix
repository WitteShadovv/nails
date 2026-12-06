# The unattended-upgrades scenario: what unattended-upgrades' shutdown helper
# does at a switch, and the refusals that keep it off the decoy disk.
#
# unattended-upgrades' shutdown helper waits for logind's shutdown signal,
# which a switch through logind sends as `systemctl soft-reboot` does. When
# the signal comes while a run of unattended-upgrade holds its lock, the
# helper sends the run SIGTERM and writes `Unattended-upgrade in progress
# during shutdown` to its log on the decoy disk, whatever
# `Unattended-Upgrade::InstallOnShutdown` says. With that setting on, it runs
# an install of the pending updates on the signal instead.
#
# The scenario, on each image with unattended-upgrades:
#
#   - checks the stock decoy: both rows pass, but where the image has no
#     python3-gi (Debian 13), decoy-persistence warns of the helper's lines,
#     `apt-config` reads the setting off, as NAILS does, and `status` says
#     the decoy does not install at shutdown;
#   - starts a daily run the way apt-daily-upgrade.timer does
#     (`apt-daily-upgrade.service`) and holds it at its first step, the power
#     check, with a stand-in for powermgmt-base's `on_ac_power` that waits
#     until the test lets it go: the run holds its lock and runs no dpkg.
#     `check` and `activate` refuse while it runs, and the helper's log and
#     the run's gain no line. As the positive control, a plain `systemctl
#     soft-reboot` during the same run, the call a switch makes, makes the
#     helper write its line on the decoy disk. Once the run has ended, the
#     row passes again;
#   - starts apt-daily.service the way apt-daily.timer does and holds it
#     before its download run, `unattended-upgrade --download-only`, takes the
#     same lock: the unit is active and no process holds the lock. `check`
#     and `activate` refuse, and the helper's log gains no line. As the
#     positive control, it pauses the decoy's helper (SIGSTOP) and makes a
#     plain soft-reboot; once logind sends its signal, a unit lets the
#     download run start, waits until it holds the lock and lets the helper go
#     on (SIGCONT). That is the order of the race the refusal closes: the lock
#     taken after the switch's last look and before the helper's first, which
#     without python3-gi the helper takes up to 3 seconds after the signal.
#     The helper then writes its line on the decoy disk;
#   - turns the setting on in a file of `/etc/apt/apt.conf.d`, which
#     `apt-config` reads as on: `check` and `activate` refuse, naming the file
#     and its line, and `status` says the decoy installs at shutdown. With
#     `--allow-persistent-decoy` the activation goes through, and the decoy's
#     helper logs its shutdown-mode run on the decoy disk at the switch, the
#     positive control; without python3-gi, the helper the decoy's next cold
#     boot starts writes its two lines;
#   - stops the decoy's helper and leaves it enabled, the setting still on:
#     `check` only warns, the activation goes through, and after the
#     session's end (`deactivate`) the decoy's log has gained no
#     shutdown-mode line;
#   - deletes the setting's line once the decoy's helper has started with it
#     on: `apt-config` reads it off, but `check` refuses, as no file sets the
#     setting and apt.conf.d changed after the helper started. With
#     `--allow-persistent-decoy` the decoy's helper logs its shutdown-mode run
#     at the switch all the same, the positive control;
#   - turns the setting on again and restarts the decoy's helper, which then
#     holds it on, and writes a file apt refuses: `check` refuses, names the
#     file and its line and says that the helper installs nothing but writes
#     two ERROR lines, and `status` reports it. With `--allow-persistent-decoy`
#     the decoy's helper, started before the file was written, logs those two
#     lines on the decoy disk at the switch and no shutdown-mode run although
#     the setting is on, the positive control. Restarted with the file
#     refused, the helper logs its start error, and without python3-gi its two
#     polling lines, to the journal of its own invocation, and its file on the
#     decoy disk gains none of them.
#
# Every session ends with the machine powered off (a hidden session never goes
# back to the decoy), by the emergency or by deactivate. A power-off would end
# QEMU, and nix-vm-test's -snapshot disk with it, so QEMU pauses at each one
# instead and is reset into a cold boot of the same disk (py/power_off.py):
# what the decoy's helper wrote at the switch stays on the disk the next
# session's checks read. A cold boot loses the hidden root (it is in RAM), the
# share's mount and the configuration in /run, which prepare_boot() makes
# again.
{
  self,
  pkgs,
  nix-vm-test,
}:
let
  distroVm = import ../lib/distro-vm.nix { inherit pkgs nix-vm-test; };
  hiddenRoot = import ../lib/hidden-root.nix;

  # The canonical static musl binary, the exact artifact a user installs.
  inherit (self.packages.x86_64-linux) nails;

  # The binary is shared read-only over 9p onto the /run tmpfs, never on the
  # decoy disk. The tag and the path are neutral: both show in the mount
  # table.
  binShare = {
    tag = "tools";
    target = "/run/tools";
  };
in
# `name` and `entry` are one name and value of images.nix.
_name: entry:
distroVm.buildVmTest {
  inherit entry;

  sharedDirs.${binShare.tag} = {
    source = "${nails}/bin";
    inherit (binShare) target;
  };

  memorySize = entry.memory;

  testScript = ''
    import json
    import os
    import shlex
    import sys

    # The NixOS suite's in-VM helper package, for following a soft-reboot.
    sys.path.insert(0, "${../../e2e-tests/py}")
    from nails_e2e import session  # noqa: E402

    # The block-write oracle: QEMU counts the writes to the decoy disk from
    # the trigger of a switch into the hidden root until the session's
    # power-off (nails_e2e.blockwrites); the end of the script reports them
    # with its verdicts (report mode: it fails no test). QEMU stays paused at
    # that power-off once the oracle has read its window, which the script
    # reads as soon as power_off saw the pause, before it touches the disk,
    # for power_off to boot the same disk again.
    from nails_e2e import blockwrites  # noqa: E402

    blockwrites.install(
        vm,
        {
            "qemu_img": "${pkgs.qemu_test}/bin/qemu-img",
            "debugfs": "${pkgs.e2fsprogs}/bin/debugfs",
            "sfdisk": "${pkgs.util-linux}/bin/sfdisk",
            "mark_setup": """${hiddenRoot.installMark}""",
        },
        watch=False,
        keep_paused=True,
    )

    # The power-off of a session's end, with the disk kept, and the cold boot
    # of the same disk.
    sys.path.insert(0, "${../py}")
    import power_off  # noqa: E402

    nails = "${binShare.target}/nails"
    # On the /run tmpfs: never on the decoy disk; carried across soft-reboots.
    config = "/run/nails-apt-shutdown.toml"
    nails_cmd = f"{nails} --config {shlex.quote(config)}"
    # The RAM copy of the binary the session keeps in /run.
    ram_nails_cmd = f"/run/overlay-runtime/control --config {shlex.quote(config)}"

    # unattended-upgrades' logs: its shutdown helper's, and the one its runs
    # write.
    helper_log = "/var/log/unattended-upgrades/unattended-upgrades-shutdown.log"
    run_log = "/var/log/unattended-upgrades/unattended-upgrades.log"
    IN_PROGRESS = "Unattended-upgrade in progress during shutdown"
    RUN_STOPS = "SIGTERM received, will stop"
    SHUTDOWN_MODE = "Running unattended-upgrades in shutdown mode"
    # What the helper writes each time it starts without python3-gi, and at
    # the signal while apt refuses a file of its configuration.
    POLLING = "Unable to monitor PrepareForShutdown() signal, polling instead."
    POLLING_HINT = (
        "To enable monitoring the PrepareForShutdown() signal instead of polling "
        + "please install the python3-gi package"
    )
    APT_ERROR = "Apt returned an error thus shutdown mode is disabled"
    APT_ERROR_MESSAGE = "error message: 'E:Syntax error"
    # What it writes when it starts while apt refuses a file.
    START_ERROR = "Apt returned an error when loading configuration"
    gi_module = "/usr/lib/python3/dist-packages/gi/__init__.py"
    # The lock a run holds from its start to its end, as unattended-upgrade
    # names it (/var/run is a link to /run).
    uu_lock = "/var/run/unattended-upgrades.lock"

    # The stand-in for on_ac_power: on its own tmpfs, as /run is mounted
    # noexec, and first in the run's PATH through a runtime drop-in, so
    # nothing of it lands on the decoy disk.
    hook_dir = "/run/uu-hook"
    hold = "/run/uu-hold"
    held = "/run/uu-held"
    on_ac_power = "\n".join(
        (
            "#!/bin/sh",
            f"touch {held}",
            f"while [ -e {hold} ]; do sleep 0.2; done",
            "exit 0",
            "",
        )
    )
    hold_dropin_dir = "/run/systemd/system/apt-daily-upgrade.service.d"
    hold_dropin = "\n".join(
        (
            "[Service]",
            f"Environment=PATH={hook_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "",
        )
    )

    # apt-daily.service's run, held twice, with stand-ins on a tmpfs of their
    # own that a runtime drop-in puts first in the unit's PATH: a wrapper of
    # unattended-upgrade holds its download run before it starts the real
    # one, which then takes the lock, and an on_ac_power, which the real run
    # calls once it holds the lock, holds it there.
    daily_hook_dir = "/run/uu-hook-daily"
    download_hold = "/run/uu-download-hold"
    download_held = "/run/uu-download-held"
    locked_hold = "/run/uu-locked-hold"
    locked_held = "/run/uu-locked-held"
    daily_dropin_dir = "/run/systemd/system/apt-daily.service.d"
    daily_dropin = "\n".join(
        (
            "[Service]",
            f"Environment=PATH={daily_hook_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "",
        )
    )
    locked_on_ac_power = "\n".join(
        (
            "#!/bin/sh",
            f"touch {locked_held}",
            f"while [ -e {locked_hold} ]; do sleep 0.2; done",
            "exit 0",
            "",
        )
    )


    def download_wrapper(real):
        # Holds only the download run; `--help`, which apt.systemd.daily
        # reads first, goes straight to the real program.
        return "\n".join(
            (
                "#!/bin/sh",
                'case " $* " in',
                '*" --download-only "*)',
                f"  touch {download_held}",
                f"  while [ -e {download_hold} ]; do sleep 0.2; done",
                "  ;;",
                "esac",
                f'exec {real} "$@"',
                "",
            )
        )

    # The setting turned on, in a file of its own.
    setting_file = "/etc/apt/apt.conf.d/99local-install-on-shutdown"
    setting_on = 'Unattended-Upgrade::InstallOnShutdown "true";\n'
    # A file apt refuses: no `;`, which apt reports at its end, line 2.
    refused_file = "/etc/apt/apt.conf.d/99local-refused"
    refused_text = 'Nails::Fact "NAILS_FACT_SYNTAX"\n'

    # What the package's debconf answer writes when unattended upgrades are
    # turned on (data/20auto-upgrades).
    auto_upgrades = "\n".join(
        (
            'APT::Periodic::Update-Package-Lists "1";',
            'APT::Periodic::Unattended-Upgrade "1";',
            "",
        )
    )


    def write_config():
        vm.succeed(
            "printf '%s\\n' 'hidden_volume_root = \"/mnt/data\"' "
            + "'minimum_space_mb = 100' > "
            + shlex.quote(config)
        )


    def prepare_boot():
        # Everything a fresh boot loses: the 9p share (nix-vm-test mounts it
        # only once, before this script) and the /run config. The apt timers
        # are stopped, so that no daily run starts but the scenario's own.
        vm.wait_for_unit("multi-user.target")
        vm.succeed(
            "mkdir -p ${binShare.target} && "
            + "{ mountpoint -q ${binShare.target} || "
            + "mount -t 9p -o defaults,trans=virtio,version=9p2000.L,cache=loose,msize=268435456 "
            + "${binShare.tag} ${binShare.target}; }"
        )
        vm.succeed(f"test -x {nails}")
        write_config()
        vm.succeed("""${hiddenRoot.stopAptTimers}""")
        vm.wait_until_succeeds("""${hiddenRoot.aptRunsEnded}""", timeout=900)


    def follow(trigger, label):
        timings = session.follow_soft_reboot(vm, trigger, label)
        print(f"{label}: {timings}")
        prepare_boot()


    def end(trigger, label):
        # The session's end powers the machine off; the decoy then boots cold
        # from the same disk.
        power_off.follow_power_off(vm, trigger, label)
        blockwrites.finish_power_off(vm)
        power_off.boot_again(vm, label)
        prepare_boot()


    def count(path, text):
        _, out = vm.execute(f"grep -c -F {shlex.quote(text)} {path} 2>/dev/null || true")
        return int(out.strip() or "0")


    def tail(path, lines=20):
        _, out = vm.execute(f"tail -n {lines} {path} 2>&1 || true")
        return out.rstrip()


    def row(name):
        # A row of `check`, read off the command's output, never written to
        # the decoy disk.
        _, out = vm.execute(f"{nails_cmd} check --overlay-only --json 2>/dev/null")
        found = next(r for r in json.loads(out)["data"]["checks"] if r["name"] == name)
        print(f"{name}: {json.dumps(found, indent=2)}")
        return found


    def status_flag():
        # What `status --json` says of the install at shutdown; the command
        # may refuse for want of an initialised volume, the report stays.
        _, out = vm.execute(f"{nails_cmd} status --json 2>/dev/null")
        flag = json.loads(out)["data"]["decoy_installs_at_shutdown"]
        print(f"status: decoy_installs_at_shutdown is {flag}")
        return flag


    def apt_reads_setting():
        # The setting as apt itself reads it: `apt-config shell` prints
        # nothing for a setting no file sets, which apt reads as off.
        out = vm.succeed(
            "apt-config shell V Unattended-Upgrade::InstallOnShutdown/b"
        ).strip()
        print(f"apt-config: {out!r}")
        assert out in ("", "V='false'", "V='true'"), out
        return out == "V='true'"


    def assert_on_the_decoy():
        vm.fail("mountpoint -q /run/nextroot")
        vm.fail("test -e /run/overlay-runtime")
        session.assert_decoy_root(vm)


    def lock_holders():
        # The processes /proc/locks lists as holding a lock on the run's lock
        # file, found by the file's device and inode. The kernel prints the
        # list a page at a time, and a lock released between two pages makes
        # it skip another, which is why NAILS asks about the file itself
        # (F_GETLK). A list shorter than a page comes in one read, which
        # skips none, and the guest's has to be one.
        rc, out = vm.execute(f"stat -L -c '%d %i' {uu_lock}")
        if rc != 0:
            return []
        dev, ino = (int(field) for field in out.split())
        locks = vm.succeed("cat /proc/locks")
        assert len(locks.encode()) < 4096, f"/proc/locks holds more than a page:\n{locks}"
        holders: list[int] = []
        for line in locks.splitlines():
            fields = line.split()
            if len(fields) < 6 or fields[1] not in ("POSIX", "OFDLCK"):
                continue
            for i, field in enumerate(fields):
                parts = field.split(":")
                if len(parts) != 3 or i == 0:
                    continue
                try:
                    major, minor, inode = int(parts[0], 16), int(parts[1], 16), int(parts[2])
                except ValueError:
                    continue
                if (major, minor, inode) == (os.major(dev), os.minor(dev), ino):
                    holders.append(int(fields[i - 1]))
        return holders


    def start_daily_run():
        # A daily run as apt-daily-upgrade.timer starts one, held at its
        # power check with its lock taken.
        vm.succeed(
            f"mkdir -p {hook_dir} && {{ mountpoint -q {hook_dir} || "
            + f"mount -t tmpfs -o size=1m,mode=0755 hook {hook_dir}; }}"
        )
        vm.succeed(
            f"printf %s {shlex.quote(on_ac_power)} > {hook_dir}/on_ac_power && "
            + f"chmod 0755 {hook_dir}/on_ac_power"
        )
        vm.succeed(
            f"mkdir -p {hold_dropin_dir} && printf %s {shlex.quote(hold_dropin)} "
            + f"> {hold_dropin_dir}/hold.conf && systemctl daemon-reload"
        )
        vm.succeed(f"touch {hold} && rm -f {held} /var/lib/apt/periodic/upgrade-stamp")
        vm.succeed("systemctl start --no-block apt-daily-upgrade.service")
        vm.wait_until_succeeds(f"test -e {held}", timeout=600)
        holders = lock_holders()
        state = vm.succeed("systemctl show -P ActiveState apt-daily-upgrade.service").strip()
        print(f"the run's lock is held by {holders}; apt-daily-upgrade.service is {state}")
        assert holders, "the held run holds no lock on its lock file"
        assert state == "activating", f"apt-daily-upgrade.service is {state}"
        # No dpkg runs: nothing blocks shutdown.
        inhibitors = vm.succeed("systemd-inhibit --list --no-pager --no-legend || true")
        assert not any(" block" in line for line in inhibitors.splitlines()), inhibitors


    def release_when_seen():
        # A switch kills the driver's shell and waits for logind, so a unit
        # lets the run go once the helper has logged that it found it: the
        # run then stops, and the helper with it.
        release = (
            f"until grep -q -F {shlex.quote(IN_PROGRESS)} {helper_log} 2>/dev/null; "
            + f"do sleep 0.2; done; rm -f {hold}"
        )
        vm.succeed(f"systemd-run --unit=uu-release --collect sh -c {shlex.quote(release)}")


    def start_daily_download():
        # apt-daily.service as apt-daily.timer starts it, held before its
        # download run starts: active, with no process holding the lock.
        # A fresh stamp of the package lists skips `apt-get update`, and no
        # stamp of the download makes it run.
        real = vm.succeed("command -v unattended-upgrade").strip()
        vm.succeed(
            f"mkdir -p {daily_hook_dir} && {{ mountpoint -q {daily_hook_dir} || "
            + f"mount -t tmpfs -o size=1m,mode=0755 hook-daily {daily_hook_dir}; }}"
        )
        vm.succeed(
            f"printf %s {shlex.quote(download_wrapper(real))} > {daily_hook_dir}/unattended-upgrade && "
            + f"printf %s {shlex.quote(locked_on_ac_power)} > {daily_hook_dir}/on_ac_power && "
            + f"chmod 0755 {daily_hook_dir}/unattended-upgrade {daily_hook_dir}/on_ac_power"
        )
        vm.succeed(
            f"mkdir -p {daily_dropin_dir} && printf %s {shlex.quote(daily_dropin)} "
            + f"> {daily_dropin_dir}/hold.conf && systemctl daemon-reload"
        )
        vm.succeed(
            f"touch {download_hold} {locked_hold} && rm -f {download_held} {locked_held} "
            + "/var/lib/apt/periodic/download-upgradeable-stamp && "
            + "touch /var/lib/apt/periodic/update-stamp"
        )
        vm.succeed("systemctl start --no-block apt-daily.service")
        vm.wait_until_succeeds(f"test -e {download_held}", timeout=600)
        holders = lock_holders()
        state = vm.succeed("systemctl show -P ActiveState apt-daily.service").strip()
        print(f"apt-daily.service is {state}; the lock is held by {holders}")
        assert state == "activating", f"apt-daily.service is {state}"
        assert not holders, f"the lock is held before the download run starts: {holders}"


    def race_at_the_signal(lines_before):
        # The order of the race: the download run takes the lock after the
        # switch's last look and before the helper's first. The decoy's
        # helper is paused before the switch; once logind sends its signal, a
        # unit lets the download run start, waits until the run holds the
        # lock at its power check and lets the helper go on, which then finds
        # the lock held. Once the helper has logged that, the run is let go:
        # it stops, and the helper with it. Each wait gives up after a minute,
        # within logind's delay of 30 seconds and its own time to start.
        pid = vm.succeed("systemctl show -P MainPID unattended-upgrades.service").strip()
        assert pid not in ("", "0"), f"unattended-upgrades.service has no main process: {pid!r}"
        lines = f"$(grep -c -F {shlex.quote(IN_PROGRESS)} {helper_log} 2>/dev/null || true)"
        race = "; ".join(
            (
                "n=0",
                "until busctl get-property org.freedesktop.login1 /org/freedesktop/login1 "
                + "org.freedesktop.login1.Manager PreparingForShutdown | grep -q true; "
                + "do sleep 0.1; done",
                f"rm -f {download_hold}",
                f"until [ -e {locked_held} ] || [ $n -ge 600 ]; do sleep 0.1; n=$((n+1)); done",
                f"kill -CONT {pid}",
                "n=0",
                f'until [ "{lines}" -gt {lines_before} ] || [ $n -ge 300 ]; '
                + "do sleep 0.2; n=$((n+1)); done",
                f"rm -f {locked_hold}",
            )
        )
        vm.succeed(f"kill -STOP {pid}")
        vm.succeed(f"systemd-run --unit=uu-race --collect sh -c {shlex.quote(race)}")


    def wait_for_helper_lock():
        # The helper reads apt's configuration and sets up its log when it
        # starts, and takes its delay lock from logind right after: once the
        # running process holds it, it has read the files as they were, and a
        # switch through logind waits for it.
        vm.wait_until_succeeds("systemctl is-active unattended-upgrades.service", timeout=120)
        pid = vm.succeed("systemctl show -P MainPID unattended-upgrades.service").strip()
        assert pid not in ("", "0"), f"unattended-upgrades.service has no main process: {pid!r}"
        vm.wait_until_succeeds(
            "systemd-inhibit --list --no-pager --no-legend "
            + f"| grep -F 'Unattended Upgrades Shutdown' | grep -qw {pid}",
            timeout=60,
        )


    def restart_helper():
        vm.succeed("systemctl restart unattended-upgrades.service")
        wait_for_helper_lock()


    def end_daily_download():
        # The run ended with the old userspace: wait for its unit, take the
        # drop-in away and close the mapping a switch can leave open, so a
        # fresh hidden root can take the name.
        vm.wait_until_succeeds(
            "systemctl show -P ActiveState apt-daily.service | grep -qx -e inactive -e failed",
            timeout=300,
        )
        vm.succeed(f"rm -rf {daily_dropin_dir} && systemctl daemon-reload")
        vm.succeed(
            "if ! mountpoint -q /mnt/data && [ -e /dev/mapper/data ]; then cryptsetup close data; fi"
        )
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")


    vm.wait_for_unit("multi-user.target")
    prepare_boot()

    with subtest("the stock decoy passes both rows, or warns of python3-gi"):
        print(vm.succeed("dpkg-query -W unattended-upgrades apt systemd"))
        vm.succeed("systemctl is-active unattended-upgrades.service")
        print(vm.succeed("ls -la /etc/apt/apt.conf.d"))
        interval = vm.succeed(
            "apt-config shell V APT::Periodic::Unattended-Upgrade; true"
        ).strip()
        if interval in ("", "V='0'"):
            vm.succeed(
                f"printf %s {shlex.quote(auto_upgrades)} > /etc/apt/apt.conf.d/20auto-upgrades"
            )
            # The helper keeps what it read when it started: a change of
            # apt's configuration after that leaves NAILS unable to tell,
            # until the helper reads it afresh.
            vm.succeed("systemctl restart unattended-upgrades.service")
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        vm.succeed("""${hiddenRoot.makeDecoyAmnesic}""")
        assert row("unattended-upgrade-run")["status"] == "pass"
        assert not apt_reads_setting(), "the stock decoy installs at shutdown"
        persistence = row("decoy-persistence")
        if vm.execute(f"test -e {gi_module}")[0] == 0:
            assert persistence["status"] == "pass", persistence
        else:
            # Debian 13's cloud image has no python3-gi, without which the
            # helper writes two WARNING lines at every start.
            assert persistence["status"] == "warn", persistence
            assert "python3-gi is not installed" in persistence["message"], persistence
            assert "(apt install python3-gi)" in persistence["message"], persistence
        assert not status_flag(), "status says the stock decoy installs at shutdown"
        vm.succeed(f"{nails_cmd} check --overlay-only")

    with subtest("a daily unattended-upgrade run refuses check and activation"):
        lines_before = count(helper_log, IN_PROGRESS)
        stops_before = count(run_log, RUN_STOPS)
        start_daily_run()
        refusal = row("unattended-upgrade-run")
        assert refusal["status"] == "fail", refusal
        assert "apt-daily-upgrade.service is active" in refusal["message"], refusal
        assert "holds /run/unattended-upgrades.lock" in refusal["message"], refusal
        rc, out = vm.execute(f"{nails_cmd} activate -y 2>&1")
        print(out)
        assert rc != 0, out
        assert "a daily unattended-upgrade run is in progress" in out, out
        assert "Try again in a few minutes" in out, out
        assert_on_the_decoy()
        # The refused activation sent no shutdown signal: the helper and the
        # run logged nothing on the decoy disk.
        assert count(helper_log, IN_PROGRESS) == lines_before, tail(helper_log)
        assert count(run_log, RUN_STOPS) == stops_before, tail(run_log)

    with subtest("positive control: a soft-reboot during the run writes the helper's line"):
        # The call a switch makes, without NAILS, into the same root.
        release_when_seen()
        follow("systemctl --no-wall soft-reboot", "soft-reboot")
        assert_on_the_decoy()
        print(f"the helper's log on the decoy disk:\n{tail(helper_log)}")
        print(f"the runs' log on the decoy disk:\n{tail(run_log)}")
        assert count(helper_log, IN_PROGRESS) > lines_before, tail(helper_log)
        # The run ended with the old userspace: once its unit is no longer
        # active, the row passes again. The unit keeps the ID of its last
        # run, so its state is what tells.
        vm.wait_until_succeeds(
            "systemctl show -P ActiveState apt-daily-upgrade.service | grep -qx -e inactive -e failed",
            timeout=300,
        )
        # The soft-reboot unmounted the hidden root. The stop of
        # blk-availability.service closed its mapping in one run and left it
        # open in another: close what is left before a fresh hidden root
        # takes the name.
        vm.succeed(
            "if ! mountpoint -q /mnt/data && [ -e /dev/mapper/data ]; then cryptsetup close data; fi"
        )
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        assert row("unattended-upgrade-run")["status"] == "pass"

    with subtest("apt-daily.service refuses check and activation before its download takes the lock"):
        lines_before = count(helper_log, IN_PROGRESS)
        start_daily_download()
        refusal = row("unattended-upgrade-run")
        assert refusal["status"] == "fail", refusal
        assert (
            "apt-daily.service is active, whose download run takes the lock" in refusal["message"]
        ), refusal
        rc, out = vm.execute(f"{nails_cmd} activate -y 2>&1")
        print(out)
        assert rc != 0, out
        assert "apt-daily.service is active" in out, out
        assert "Try again in a few minutes" in out, out
        assert_on_the_decoy()
        assert count(helper_log, IN_PROGRESS) == lines_before, tail(helper_log)

    with subtest("positive control: a soft-reboot while apt-daily.service runs meets its download run's lock"):
        # The race the refusal closes: the download run takes the lock after
        # the switch's last look and before the helper's first.
        race_at_the_signal(lines_before)
        follow("systemctl --no-wall soft-reboot", "soft-reboot-daily")
        assert_on_the_decoy()
        print(f"the helper's log on the decoy disk:\n{tail(helper_log)}")
        print(f"the runs' log on the decoy disk:\n{tail(run_log)}")
        assert count(helper_log, IN_PROGRESS) > lines_before, tail(helper_log)
        end_daily_download()
        assert row("unattended-upgrade-run")["status"] == "pass"

    with subtest("InstallOnShutdown on refuses check and activation"):
        vm.succeed(f"printf %s {shlex.quote(setting_on)} > {setting_file}")
        assert apt_reads_setting(), "apt reads the setting off"
        refusal = row("decoy-persistence")
        assert refusal["status"] == "fail", refusal
        assert f"is on in {setting_file}:1" in refusal["message"], refusal
        assert status_flag(), "status does not say the decoy installs at shutdown"
        mode_before = count(helper_log, SHUTDOWN_MODE)
        rc, out = vm.execute(f"{nails_cmd} activate -y 2>&1")
        print(out)
        assert rc != 0, out
        assert f"Unattended-Upgrade::InstallOnShutdown is on in {setting_file}:1" in out, out
        assert "--allow-persistent-decoy" in out, out
        assert_on_the_decoy()
        assert count(helper_log, SHUTDOWN_MODE) == mode_before, tail(helper_log)

    with subtest("positive control: with the override the helper runs its install at the switch"):
        polling_before = count(helper_log, POLLING)
        follow(
            f"{nails_cmd} activate -y --allow-persistent-decoy > /mnt/data/activate.log 2>&1",
            "activate",
        )
        print(vm.succeed("cat /mnt/data/activate.log || true"))
        session.assert_hidden_root(vm)
        end(f"{ram_nails_cmd} emergency --json > /dev/null", "emergency")
        assert_on_the_decoy()
        print(f"the helper's log on the decoy disk:\n{tail(helper_log)}")
        print(f"the runs' log on the decoy disk:\n{tail(run_log)}")
        assert count(helper_log, SHUTDOWN_MODE) > mode_before, tail(helper_log)
        # Without python3-gi, the helper the decoy's cold boot started writes
        # its two lines once its Python runs, which can come after the boot
        # reached multi-user.target: wait for them.
        if vm.execute(f"test -e {gi_module}")[0] != 0:
            vm.wait_until_succeeds(
                f"test $(grep -c -F {shlex.quote(POLLING)} {helper_log}) -gt {polling_before}",
                timeout=120,
            )
            assert count(helper_log, POLLING) > polling_before, tail(helper_log)

    with subtest("a helper stopped but enabled only warns, and the session's end adds no shutdown-mode line"):
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        vm.succeed("systemctl stop unattended-upgrades.service")
        vm.succeed("systemctl is-enabled unattended-upgrades.service")
        warning = row("decoy-persistence")
        assert warning["status"] == "warn", warning
        assert "stopped on the decoy but enabled" in warning["message"], warning
        decoy_mode = count(helper_log, SHUTDOWN_MODE)
        follow(f"{nails_cmd} activate -y > /mnt/data/activate-2.log 2>&1", "activate-2")
        session.assert_hidden_root(vm)
        vm.succeed("systemctl is-active unattended-upgrades.service")
        end(f"{nails_cmd} deactivate -y", "deactivate")
        assert_on_the_decoy()
        # Whatever the session's copy of the helper did at the power-off, it
        # did in the hidden root: the decoy's log gained no line.
        assert count(helper_log, SHUTDOWN_MODE) == decoy_mode, tail(helper_log)

    with subtest("a deleted line counts for the helper that read it, so check cannot tell"):
        # The decoy's helper started at the cold boot with the setting on:
        # once it holds its delay lock it has read it, and the switch waits
        # for it.
        wait_for_helper_lock()
        vm.succeed(f"rm -f {setting_file}")
        assert not apt_reads_setting(), "apt reads the deleted setting on"
        refusal = row("decoy-persistence")
        assert refusal["status"] == "fail", refusal
        assert (
            "no file of apt's configuration sets it now, but /etc/apt/apt.conf.d changed after "
            + "the helper started"
        ) in refusal["message"], refusal
        mode_before = count(helper_log, SHUTDOWN_MODE)

    with subtest("positive control: the helper runs in shutdown mode at the switch with the line deleted"):
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        follow(
            f"{nails_cmd} activate -y --allow-persistent-decoy > /mnt/data/activate-3.log 2>&1",
            "activate-3",
        )
        session.assert_hidden_root(vm)
        end(f"{ram_nails_cmd} emergency --json > /dev/null", "emergency-3")
        assert_on_the_decoy()
        print(f"the helper's log on the decoy disk:\n{tail(helper_log)}")
        assert count(helper_log, SHUTDOWN_MODE) > mode_before, tail(helper_log)
        # The helper started afresh at the cold boot reads no setting.
        assert row("decoy-persistence")["status"] != "fail"

    with subtest("a file apt refuses refuses check, which says what the helper writes"):
        vm.succeed(
            "if ! mountpoint -q /mnt/data && [ -e /dev/mapper/data ]; then cryptsetup close data; fi"
        )
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        # The setting on again, read by a helper started afresh: but for the
        # file below, it would run its install at the switch.
        vm.succeed(f"printf %s {shlex.quote(setting_on)} > {setting_file}")
        restart_helper()
        assert apt_reads_setting(), "apt reads the setting off"
        on = row("decoy-persistence")
        assert on["status"] == "fail", on
        assert f"is on in {setting_file}:1" in on["message"], on
        vm.succeed(f"printf %s {shlex.quote(refused_text)} > {refused_file}")
        refusal = row("decoy-persistence")
        assert refusal["status"] == "fail", refusal
        assert (
            f"apt refuses {refused_file}:2 (Extra junk at end of file)" in refusal["message"]
        ), refusal
        assert "installs nothing" in refusal["message"], refusal
        assert "cannot tell" not in refusal["message"], refusal
        assert f"what apt refuses at {refused_file}:2" in refusal["remediation"], refusal
        assert status_flag(), "status does not report the file apt refuses"
        errors_before = count(helper_log, APT_ERROR)
        messages_before = count(helper_log, APT_ERROR_MESSAGE)
        mode_before = count(helper_log, SHUTDOWN_MODE)

    with subtest("positive control: with the override the helper writes two ERROR lines and installs nothing"):
        # The helper started before the file was written, so it logs to its
        # file on the decoy disk, and it holds the setting on: only the file
        # apt refuses keeps it from its install.
        follow(
            f"{nails_cmd} activate -y --allow-persistent-decoy > /mnt/data/activate-4.log 2>&1",
            "activate-4",
        )
        session.assert_hidden_root(vm)
        end(f"{ram_nails_cmd} emergency --json > /dev/null", "emergency-4")
        assert_on_the_decoy()
        print(f"the helper's log on the decoy disk:\n{tail(helper_log)}")
        assert count(helper_log, APT_ERROR) > errors_before, tail(helper_log)
        assert count(helper_log, APT_ERROR_MESSAGE) > messages_before, tail(helper_log)
        assert count(helper_log, SHUTDOWN_MODE) == mode_before, tail(helper_log)

    with subtest("a helper that starts with the file refused logs to the journal, not its file"):
        # The helper started again at the cold boot with the file refused: it
        # logs to its standard error, which systemd gives the journal, for
        # its whole run, its ERROR lines at a switch among them. A restart
        # shows it, in the journal of the restarted helper's own invocation,
        # not of the one the cold boot started: its start error, and without
        # python3-gi the two polling lines it logs after it, are there, and
        # its file on the decoy disk gains none of them.
        lines_before = len(vm.succeed(f"cat {helper_log}").splitlines())
        vm.succeed("systemctl restart unattended-upgrades.service")
        invocation = vm.succeed(
            "systemctl show -P InvocationID unattended-upgrades.service"
        ).strip()
        assert invocation, "unattended-upgrades.service has no invocation"
        journal = f"journalctl -b _SYSTEMD_INVOCATION_ID={invocation} --no-pager -o cat"
        vm.wait_until_succeeds(f"{journal} | grep -q -F {shlex.quote(START_ERROR)}", timeout=60)
        if vm.execute(f"test -e {gi_module}")[0] != 0:
            for line in (POLLING, POLLING_HINT):
                vm.wait_until_succeeds(f"{journal} | grep -q -F {shlex.quote(line)}", timeout=60)
        print(f"the restarted helper's journal:\n{vm.succeed(journal)}")
        written = vm.succeed(f"cat {helper_log}").splitlines()[lines_before:]
        print("the helper's lines on the decoy disk since the restart:")
        print("\n".join(written))
        assert not any("Apt returned an error" in line for line in written), written
        assert not any(POLLING in line or POLLING_HINT in line for line in written), written
        vm.succeed(f"rm -f {refused_file} {setting_file}")

    blockwrites.finish([vm])
  '';
}

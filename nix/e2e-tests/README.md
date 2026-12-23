# NAILS E2E Harness

## Layout

- `lib/`: shared Nix/Python helper snippets and VM profiles
- `py/`: the `nails_e2e` package every driver imports (command capture, the
  scenario batch runner, the store image cache, and `session.py`, which follows
  a whole-root session across its soft-reboots), with host-side unit tests
- `fixtures/`: reusable config files and captured forensic tool output
- `tests/**`: auto-discovered NixOS tests
- `scenarios/**`: bodies of former single-boot tests that now run as scenarios
  of one batched test (see [Batched scenarios](#batched-scenarios)); not
  discovered on their own

## Canonical skeleton

Most tests boot one machine that is nothing more than the standard decoy VM
plus the nails binary. Such a test declares no `nodes` at all: `default.nix`
injects the shared base node (`lib/base-node.nix`) as `machine`. A test that
needs `python3` in the guest sets a top-level `baseNode = { python3 = true; };`
instead of spelling out a full node. Only a test with bespoke hardware, a second
machine, extra packages or a non-default VM profile declares `nodes` itself.

```nix
_:
let
  hiddenVolume = import ./../../lib/hidden-volume.nix;
  testHelpers = import ./../../lib/test-helpers.nix;
in {
  name = "example";
  meta.tags = [ "smoke" "security" ];

  # No `nodes`: the shared base node (vm-config + nails) is injected as `machine`.
  # For a guest heredoc that needs Python, add instead:
  #   baseNode = { python3 = true; };

  testScript = _: ''
    from nails_e2e import session

    ${testHelpers.writeHeadlessConfigFn}
    ${testHelpers.readStatusJsonFn}
    ${testHelpers.canonicalActivateFn}
    ${testHelpers.canonicalDeactivateFn}

    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("""${hiddenVolume.setupHiddenVolume}""")
    write_headless_config("/mnt/data/config/nails.toml")

    with subtest("enter and leave the hidden session"):
        canonical_activate("/mnt/data/config/nails.toml", "--overlay-only")
        assert read_status_json("/mnt/data/config/nails.toml")["place"] == "hidden"
        # Powers the machine off, starts it again and waits for the decoy.
        canonical_deactivate("/mnt/data/config/nails.toml")
        session.assert_decoy_root(machine)
  '';
}
```

A test that imports `self` only for its node (the common case) takes no function
argument at all (`_:`); one that still needs `self` or `pkgs` in its `let` block
or `nodes` keeps `{ self, ... }:` or `{ self, pkgs, ... }:`.

## Shared helpers

### `lib/test-helpers.nix`

- `writeHeadlessConfigFn` → `write_headless_config(path)` (a minimal `nails.toml`: `hidden_volume_root` and a lowered `rebuild_space_mb`)
- `runDetachedCommandFn` → `run_detached_command(unit_name, command)`
- `readStatusJsonFn` → `read_status_json(config_path=None)` (requires exit 0) and `read_status_json_with_rc(config_path=None)` → `(rc, data)` for fail-closed postures (exit 6 unknown, 7 degraded/inconsistent)
- `runVerifyFn` → `run_verify(args="", config_path=None)`
- `canonicalActivateFn` → `canonical_activate(config_path, extra_args="", label="activate")`: soft-reboots into the hidden root, follows the switch and asserts the hidden root; activate's output is in `/mnt/data/<label>.log` and, line by line, on the serial console the driver records
- `canonicalDeactivateFn` → `canonical_deactivate(config_path, label="deactivate", sudo=False, boot=True)`: runs `deactivate -y`, follows the power-off until the kernel said it powered off, then (unless `boot=False`) starts the machine again and waits for the decoy's cold boot (`session.boot_decoy`); returns the host-side time to the power-off
- `canonicalEmergencyFn` → `canonical_emergency(config_path, label="emergency", extra_args="", sudo=False, boot=True)`: the same for `nails emergency` in the hidden session

A hidden session never goes back to the decoy: `deactivate`, `emergency`, the
watcher's automatic emergency and the window's Emergency power the machine
off, and so does the transition step when an entry fails. After the cold boot
the hidden volume is closed and `/run` is empty: a test that goes on opens the
volume again (`hiddenVolume.reopenHiddenVolume`) and keeps nothing it needs
later in `/run`.

The session helpers themselves (`follow_soft_reboot`, `follow_power_off`,
`boot_decoy`, `assert_hidden_root`, `assert_decoy_root`,
`wait_for_real_power_off`, ...) live in `py/nails_e2e/session.py`.

### `py/nails_e2e/session.py`

`nails activate` ends by enqueueing
`soft-reboot.target`: PID 1 stops every userspace process (the driver's backdoor
shell included), switches root and starts a fresh userspace, which starts the
backdoor again. `follow_soft_reboot(machine, trigger, label, deadline_s=600.0,
start=None)` runs `trigger` in the background and polls the driver's full
console log (not `wait_for_console_text`, which reads one queued line per
second while a soft-reboot prints hundreds). It fails at once if the new
userspace lands in emergency mode or PID 1 freezes, or if QEMU exits (a
power-off, a full reboot or a kernel panic instead of the switch). Otherwise it
reconnects to the new backdoor and returns PID 1's own timings of the switch,
logged as `TIMING:` lines. A trigger's output is lost with the old userspace
unless the trigger redirects it to the hidden volume or copies it to
`session.SERIAL_CONSOLE`.

When the trigger returns, a `nails-trigger-exit=` line on the serial console
reports its exit status and, if that is not 0, the system's state from
`systemctl is-system-running`. A non-zero status while the system is not
`stopping` means that no switch will come (an activation refused or rolled
back), and the wait fails at once. With the switch already enqueued it is no
failure: an activation with warnings exits 9. Only a whole report counts: the
kernel writes its own lines to the serial port between the pieces of a line
that a process sends there, so a report can arrive cut in two, and the wait
ignores a cut one. A command typed on a tty (`start=`) can report the same line
itself, as the emergency test's commands do. Write such lines to the serial
console, never to `/dev/console`: that is the last `console=` on the kernel
command line, `tty0` in the NixOS test VMs, and the driver records only the
serial port.

`follow_power_off(machine, trigger, label, deadline_s=600.0,
console_index=None)` runs a trigger the same way for an ending that powers the
machine off: `deactivate`, `emergency`, or a switch that is to power off. It
returns once QEMU has exited and the kernel said it powered off
(`wait_for_real_power_off`: the console's `reboot: Power down`, no restart and
no panic), with the host-side time from the trigger, and fails at once when a
new backdoor announces itself (the machine switched or rebooted instead), when
the new userspace is stuck or when the trigger failed. `trigger=None` waits for
an ending something else starts (the watcher), from `console_index` on.
`boot_decoy(machine)` then starts the machine again and asserts the plain
decoy root, the hidden mapping closed and no NAILS runtime directory.

### `lib/backend-fault.nix`

- `emergencyOutcomeFn` → `emergency_outcome(trigger, label, deadline_s=600, console_index=None)`: follows a teardown with a failed backend to a real power-off (`follow_power_off`) and returns `"off"`
- `assertFaultExitFn` → `assert_fault_exit(outcome)`: boots the decoy again and checks its cold boot (`boot_decoy`)

### VM profiles

- `vm-config.nix`: base forensic-safe profile. The pinned nixpkgs installs
  `soft-reboot.target` and `systemd-soft-reboot.service` itself, so the decoy and
  every hidden NixOS configuration can soft-reboot without the module that
  `nails check` prints for an older nixpkgs.
- `graphical-vm-config.nix`: LightDM + autologin + shell/notification tooling
- `notification-server.nix`: a user service of testuser that owns
  `org.freedesktop.Notifications` on testuser's session bus and records every
  call, with the uid and the program that made it, in testuser's runtime
  directory. NAILS shows its alerts as the operator, on the operator's bus;
  `py/nails_e2e/desktop.py` logs testuser in on the console (the owner of the
  active session on seat0, whom the session watcher alerts) and reads the
  records. No test stubs `notify-send`.
- `forensic-vm-config.nix` and `impermanent-decoy.nix`: an on-disk Nix store
  image (`useNixStoreImage`). The VM start script packs the whole closure into
  an erofs image on every start; `default.nix` gives every machine a copy of
  its start script that reuses the image of an earlier start of the same
  machine while it is unchanged (`py/nails_e2e/store_image.py`), so only the
  first start of a test pays for it. The driver log says `Reusing Nix store
  image.` on each later start.
- `blk-availability.nix`: the `blk-availability.service` that Debian's and
  Ubuntu's lvm2 package enables. Its stop, which every soft-reboot
  runs, unmounts the filesystems on device-mapper devices (`blkdeactivate
  -u`). A NixOS VM always carries its store mounts below the hidden volume, so
  the stop cannot unmount the volume itself there; a decoy filesystem on LVM
  shows the loss instead (`session-fstab-policy`). The distribution tier
  covers the volume itself.
- `external-disk.nix`: an xHCI controller for the node and `plug_usb_drive`
  and `unplug_usb_drive` for the test script, which attach a usb-storage
  drive with removable media through the QEMU monitor and detach it again.
  The drive's image is a sparse file in the machine's state directory that
  lasts from one plug to the next, so a drive prepared once can be attached
  again, as the daily routine attaches it (`routine-automount`).

## Tag taxonomy

Use only:

- `smoke`
- `config`
- `forensic`
- `lifecycle`
- `security`
- `performance`
- `heavy` (tests that record what software outside NAILS does, such as
  `routine-automount`: leaf tests in `all`, which the `affected` selection of a
  pull request leaves out; they run on pushes to `main` and `next`, nightly
  and with the `full-e2e` label)
- `preflight`
- `nixos`
- `session` (the whole-root session, `tests/session/`)
- `shell`
- `overlay`
- `faults`
- `state`
- `contract`
- `research` (design-decision spikes under `tests/research/`: in no other group and not in `all`; see [Research spikes](#research-spikes-testsresearch))
- `media` (the README's screenshots, under `tests/media/`: in no other group and not in `all`, on demand only; see [Media tests](#media-tests-testsmedia))
- `soak` (hours-long endurance tests under `tests/soak/`: in no other group and not in `all`; see [Soak tests](#soak-tests-testssoak))

## Running tests

- One test directly: `nix build .#e2e.session-lifecycle --no-link -L`
- A former test that now runs as a scenario, by its old name: `nix build .#e2e.verify --no-link -L` builds its batch (`smoke-verify-config`); the runner and `python3 -m ci.e2e resolve` accept old names too, and `python3 -m ci.e2e list` shows each alias with its batch
- One group directly: `nix build .#e2e.smoke --no-link -L`
- Runner, the `ci` group: `./scripts/run-e2e-tests.sh`
- Runner, one test or group: `./scripts/run-e2e-tests.sh session-lifecycle`, `./scripts/run-e2e-tests.sh smoke`
- Runner, all tests: `./scripts/run-e2e-tests.sh all`
- Resolve only: `python3 -m ci.e2e resolve ci`, or `python3 -m ci.e2e resolve --affected origin/main`
- Interactive driver: `nix run .#e2e.session-lifecycle.driverInteractive`, or `./scripts/run-e2e-tests.sh -i session-lifecycle`
- Local full or group run with bounded memory and parallel VMs: `just e2e-local [target] [jobs]`
- Where a run's time went: `scripts/e2e-log-profile.py LOG...` (`nix build -L` logs or `nix log` output)

The tests, one link farm per group, and the metadata live under `legacyPackages.x86_64-linux` (`e2e.<name>` and `e2e-metadata`), not under `checks`, so `nix flake check` stays a fast lint gate. The short `.#e2e.<name>` form resolves on x86_64-linux hosts; elsewhere use `.#legacyPackages.x86_64-linux.e2e.<name>` with an x86_64-linux builder.

`scripts/run-e2e-tests.sh` wraps `python3 -m ci.e2e` (see `--help`). It expands groups such as `ci`, `all`, or tag names into leaf tests using the `e2e-metadata` output, removes duplicates in first-seen order, and builds every resolved test in one `nix build --keep-going`, so independent VMs run in parallel and one failure does not stop the rest. Without a target it runs the `ci` group; `NAILS_E2E_DEFAULT_TARGET` names a different default. `--exclude TARGET` leaves out the tests of a test or group.

- `--shard i/N` runs one of N weighted shards (see [Timeouts and shard weights](#timeouts-and-shard-weights)); `python3 -m ci.e2e plan` prints the split.
- `--retries 1` runs failed tests once more and reports a pass on that retry as FLAKY. Known flakes it covers: QEMU that never gets past `starting vm` (on every branch, cause not known), and, in the batched tests, a baseline read while `systemd-machine-id-commit.service` still had its tmpfs on `/etc/machine-id` (the batch now waits for the boot's jobs to end first, `batch.SETTLE`).
- `--execute` runs each test's driver directly instead of building the test, so a cached result does not count.
- `--jobs N` bounds the VM tests built at once (nix `--max-jobs`); `--jobs auto` sizes it from the host's RAM and cores (3 on a 15 GiB, 12-core host).
- Every test is evaluated before anything is built, in batches: each batch in a `nix eval` process of its own, so evaluation memory stays bounded however many tests are selected, and several processes at once, since the evaluator works on one core. `--eval-jobs N` bounds the processes that run at once; the default, `auto`, sizes it from the host's cores and RAM. `--eval-batch N` puts N tests in each process; without it the tests are spread evenly over the processes, at most 8 in each (a process grows by about 250 MiB a test). The tests are then built by derivation path, and in `--execute` mode their drivers in one `nix build`.
- `--durations-out FILE` writes one JSON line per test (`test`, `result`, `seconds`); `--log-dir DIR` keeps the log of every failed test.
- `--job-timeout MINUTES` bounds the run as a CI shard does (see [Timeouts and shard weights](#timeouts-and-shard-weights)). Each test's start and end are printed as they happen in either mode.

Every VM gets 2 cores and 2 GB of memory, graphical nodes 4 GB (`lib/vm-config.nix`, `lib/graphical-vm-config.nix`). The size is fixed rather than derived from the host, so a test evaluates to the same derivation everywhere: the runner builds without `--impure`, the evaluation cache works, and a test that passed once can be fetched from a binary cache instead of being run again.

CI runs the suite through `.github/workflows/e2e.yml`, described in [docs/ci.md](../../docs/ci.md#e2eyml-behavior). The default runner target is the `ci` group (tier 3, the affected selection per pull request); the full suite runs nightly and on push to `main` (tier 4). See the [tier model](../../docs/ci.md#test-and-ci-tiers) for where each lane fits.

The interactive driver opens a Python prompt instead of running the test: `start_all()` boots the VMs, `test_script()` runs the whole test script and returns to the prompt, and `machine.shell_interact()` opens a shell in the guest. A `breakpoint()` in a `testScript` stops there when the script runs inside the interactive driver. `-i` takes exactly one leaf test; it refuses groups.

## Timeouts and shard weights

- Every test runs with a driver `globalTimeout` of 900 s (`defaultGlobalTimeout` in `default.nix`). A test that needs longer sets a top-level `globalTimeout` next to its `name`, with a comment giving its measured runtime (see `tests/performance/07-performance.nix`). `meta.timeout` is derived as `globalTimeout + 60` and must not be set by a test. The effective value of each test is published as `timeouts` in the E2E metadata.
- `session.follow_soft_reboot` (and so `canonical_activate`) waits at most `deadline_s` seconds (600 by default) for the new userspace's backdoor, and fails within seconds, printing the console's timeouts and failed dependencies, when the new userspace reaches emergency mode or PID 1 freezes, or when the trigger fails without enqueueing the switch, and at once when QEMU exits. A soft-reboot takes about 10 to 15 s in the VM, so a test with several round trips sets its own `globalTimeout` (see `tests/session/session-lifecycle.nix`). `session.follow_power_off` (and so `canonical_deactivate` and `canonical_emergency`) and `session.wait_for_power_off` bound a power-off the same way; every session ends in one, and the cold boot of the decoy after it takes about as long as a boot.
- `ci.e2e run --job-timeout MINUTES`, which every CI shard passes with its job's timeout, ends the run five minutes before that and lets one attempt of a test take an equal share of the rest per attempt (half with `--retries 1`, 12.5 minutes in a 30-minute shard). In a `nix build` nix's `--timeout` stops a longer build; with `--execute` the runner stops the driver and the VMs of its process group. At the deadline whatever still runs is stopped, and no retry, nor with `--execute` any test, starts with less than a minute left. A test stopped for its time, or by its own `globalTimeout`, fails as `timed out`, and one never started as `not run`; the log of a stopped test is kept up to the stop.
- `shard-durations.json` holds one weight in seconds per leaf test, and every weight must satisfy `5 <= weight <= timeout / 2`. A weight at or above the test's timeout is a recorded hang: the planner refuses to use it. The remaining rules are enforced by `nix eval --json .#legacyPackages.x86_64-linux.e2e-metadata | python3 -m ci.e2e check --metadata -` and by the unit tests in `ci/tests/` (`python3 -m unittest discover -s ci/tests -t .`), which CI runs on every PR.
- Each E2E shard uploads its per-test durations as the `e2e-durations-shard-N` artifact and adds a drift report to its step summary: tests more than 25% off their weight after allowing for the runner's overall speed. The report never fails the job. A test that boots in `--execute` mode is timed from its driver's start to its end; one built in a `nix build` from the start of its build to its end, as nix reports them while it runs, so tests built side by side on one runner take longer than alone. A test served from the Nix store or a binary cache did not boot and records 0 s.

The nightly E2E run regenerates the weights from its own durations and uploads the result as the `shard-durations` artifact. To regenerate them by hand, download the `e2e-durations-*` artifacts of one or more `execute` runs, the nightly or a dispatched one (for example with `gh run download RUN_ID -p 'e2e-durations-*'`), then run:

```sh
python3 -m ci.e2e regen-weights e2e-durations-*/*.jsonl
```

`regen` takes the median of each test's passing runs of at least 5 s (a shorter pass was served from the Nix store without booting a VM), clamps it to half the test's timeout and reports every clamp, keeps the weights of tests without samples, and drops tests that no longer exist. Raise a test's `globalTimeout` instead of accepting a clamp. Leave out the durations of other runs: they build their tests side by side, so a test's time there can be longer than its own, and `regen` cannot tell the two kinds apart.

### Per-test fixed cost

Every test that boots pays a fixed cost before its first `with subtest(...)` can
run: building and starting its driver, the VM boot and
`wait_for_unit("multi-user.target")`. That cost sets the floor on the whole
suite, which is why single-boot tests with the same node run as scenarios of
one batched test (see [Batched scenarios](#batched-scenarios)) and why the
per-test node stays minimal.

On the local KVM workstation a boot to `multi-user.target` took a median of
21.8 s (p90 27.7 s) before dhcpcd stopped gating the boot, about 6 s less
after, and booting was 38% of all test-script time in a full run of the earlier
live-overlay suite (190 boots for 106 tests).

**GitHub-hosted runners: not measured yet.** No number is recorded here
because none has been measured, and the CI lanes cannot provide one as they
stand: `ci.e2e run` reads `nix build` output as `internal-json` and keeps the
driver log only of a failed test, so a green job log holds no driver lines. A
measurement needs one dispatched run that keeps the driver output, for
example a temporary job on `ubuntu-26.04` (after the usual checkout and Nix
setup steps of `e2e.yml`) that builds a handful of tests with one VM at a
time and uploads the log:

```yaml
      - run: |
          nix build --no-link -L --max-jobs 1 \
            .#legacyPackages.x86_64-linux.e2e.{preflight-checks,init-config,smoke-verify-config,state-corruption,session-lifecycle} \
            2>&1 | tee e2e-hosted.log
      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
        with: { name: e2e-hosted-log, path: e2e-hosted.log }
```

Then, locally:

```sh
scripts/e2e-log-profile.py --json e2e-hosted.log > hosted.jsonl
python3 - <<'PY'
import json, statistics
rows = [json.loads(line) for line in open("hosted.jsonl")]
per_boot = [row["boot"] / row["boots"] for row in rows if row["boots"]]
print(f"{len(per_boot)} tests, median boot {statistics.median(per_boot):.1f} s")
PY
```

`boot` is the driver's own `(finished: waiting for unit multi-user.target, in
N seconds)` time, so it needs no wall-clock timestamps. The rest of the fixed
cost (evaluation, driver build, VM start) is the gap between a test's
`seconds` in the uploaded `e2e-durations-shard-*` artifact and its script
`total` in the profile. Record both medians here with the run's URL.

## Synchronisation rules

`ci/e2e_sync_lint.py` (run by CI's `lint-misc` job and `just e2e-sync-lint`)
enforces what the suite's past races taught:

- wait on the real completion signal (a result file, the unit's state, a
  mountpoint, `nails status`), never a fixed sleep;
- never wait on a console regex with `wait_for_console_text`: it reads one
  queued console line per second, and a soft-reboot prints hundreds. Follow a
  soft-reboot with `session.follow_soft_reboot`, which polls the full console
  log;
- capture command output under `/run`, never `/tmp` (`/tmp` is part of the root
  overlay in a session, and the forensic tests image the disk under it). The
  output of a command that triggers a soft-reboot goes to the hidden volume: the
  shell that ran it dies at the switch, and a session's end powers the machine
  off, which empties `/run`;
- every wait has a bounded timeout and a power-off wait goes through the QEMU
  process with a deadline (`session.wait_for_power_off`), not a bare
  `wait_for_shutdown()`.

A justified exception carries `sync-lint: allow <rule> -- <reason>` on the line
or the line above.

## Forensic invariants

Do not violate:

- `swapDevices = lib.mkForce [ ]`
- static musl `self.packages.x86_64-linux.nails` in test VMs
- hidden root at `/mnt/data`
- hidden backing disk at `/dev/vdb`
- non-root `testuser`
- no softened assertions (see [Assertions must be able to fail](#assertions-must-be-able-to-fail))

### The disk-image oracle

The forensic image tests read the powered-off decoy root from the host with
`lib/disk_forensics.py`. Names and tokens (`fls`, the byte scan, the journal
and store carves) miss a decoy file modified in place, so forensic/05, 06, 08
and the tcrypt backend test also diff MAC times and content hashes:
`image_state` takes a sleuthkit bodyfile (kept under `forensics/` in the test
output, ready for `mactime -b`) and a SHA-256 of every file, and
`assert_mac_unchanged` fails on any change to an existing inode that a
control run (the same number of plain reboots, no session) and the volatile
allowlist do not explain. atime drift is reported, not asserted.
forensic-clean (04) is the oracle's own null and positive control.

A Plaso (log2timeline) super-timeline lane was considered; Plaso is not
packaged in nixpkgs, so there is none. The bodyfiles feed `mactime` directly.

### The block-write oracle

`py/nails_e2e/blockwrites.py` counts the writes to the decoy disk during each
session from the host, without knowing which program might write, and reports
them. QEMU keeps a dirty bitmap (512-byte granularity) of every drive on the
host, where the guest cannot reach it; it records every write and write-zeroes,
and every discard a drive with `discard=unmap` passes on (the NixOS root disk and
extra disks have it; the distribution image's IDE drive, which nix-vm-test
defines without an id, does not, so its discards are not counted).

- **Decoy drives**: every writable drive but the ones that hold the hidden
  volume and nothing else. The oracle reads those from the session plan's
  hidden root at the hidden root's start (`hidden_volume`): the drives below
  its filesystem, through device mapper and LVM, and through a loop device to
  the drive its backing file lies on; a hidden volume in RAM (tmpfs, or a loop
  device whose file is there) lies on none. Every other drive is a decoy drive:
  the root disk, a disk with a decoy filesystem (`/srv/data` of
  `session-decoy-mount-table`, the disks of `session-fstab-policy`), the UEFI
  variable store, and a disk the session mounts itself. A drive that holds the
  hidden volume beside other data stays a decoy drive, and the oracle says so
  with an error, as the hidden volume's own writes there are findings: a
  hidden volume that is a file of a decoy filesystem (`preflight-decoy-filesystem`
  keeps its LUKS container in a file on the `/srv` disk, beside the decoy's
  files), a partition or logical volume beside decoy ones, a subvolume or a
  folder. Until a session has started, the extra disks of `emptyDiskImages`
  (`empty<N>.qcow2`) count as the hidden volume's; where the oracle cannot tell
  the hidden volume's drives (a disk with no serial, a loop device without its
  file), that stays so and is an oracle error. The hidden volume's own drives
  are reported, never judged. No allowed extent is set, so the writes of a
  hidden volume beside decoy data are findings.
- **The window** opens in `session.follow_soft_reboot`, just before the
  trigger, after a guest `sync`: it covers the activation, the decoy's own
  shutdown and the switch. A switch that does not land in the hidden root (no
  overlay at `/`) drops it. The decoy's `blkstat-mark` unit (`lib/vm-config.nix`;
  `setupHiddenRootMarked` installs it on a distribution VM in the tests that
  run the oracle; plain `setupHiddenRoot` leaves the decoy as it was, as the
  real-image oracle images it) prints `blkstat-mark hold` on the serial console
  at every start of the service manager the host armed it for, before journald
  and the units that write early in a start, again each second (a kernel line
  can cut one in two), and waits, at most 15 s, for the line `blkstat-go`; it
  first drops any line already waiting on the console, a late answer to an
  earlier start that would end the wait before the host's own. The
  host arms it with `/run/blkstat-arm`, made just before the trigger of a
  watched switch and removed once the window ends: a soft-reboot keeps `/run`
  (the entry binds it into the hidden root), and a cold boot starts without
  it, so no boot is held. The report's `boot:` line names how long the unit
  ran at the boot the test started with, and when journald started. The
  test backdoor does not wait for the unit, so its `connecting to host` can
  come first (a forced soft-reboot's does):
  while a window is open and uncut, a switch's wait reads on for the hold
  line up to 20 s past the backdoor's line. An oracle error about a cut comes
  with the console lines of its switch that name the mark unit, the
  soft-reboot and journald, in the report. The
  host cuts the bitmaps at the first hold line it reads and then types
  `blkstat-go` on the serial console (`send_console`): the driver's console
  reader can fall seconds behind the guest in the burst of lines a switch
  prints, so a wait of fixed length would not do. At the hidden root's start
  the cut splits the window into the phases `switch` and `session`. Every
  session ends in a power-off, and the window with it: while a window is open
  QEMU pauses at a guest power-off (`set-action shutdown=pause`) until the
  host has read the bitmaps, then quits, or, in the distribution tests, which
  boot the same disk again (`py/power_off.py`), stays paused for the test
  (`install(..., watch=False, keep_paused=True)`), which reads the window with
  `finish_power_off` as soon as its own wait saw the pause, before it copies
  the disk. A plain soft-reboot, the control, ends
  its window at the decoy's hold line, and the decoy's own start after the cut
  does not count. `machine.crash()` and the end of the script read an open
  window live.
- **The findings** are printed per window, drive and phase: the sector ranges
  written and, on ext4, what each holds (the superblock, a group descriptor, a
  bitmap, the inode-table slots with the paths of the inodes in use, the
  journal, or a file's data block), from a raw copy of the drive and host
  `sfdisk` and `debugfs`. btrfs and other filesystems get the sector ranges
  only. Every test's report is kept as `<test>.block-writes.txt` in the
  `e2e-logs-shard-N` artifact, a passing test's too.
- **The verdicts** come at the end of the test script (the closing step of
  every NixOS test, `blockwrites.finish([vm])` in the distribution tests). The
  switch phase holds when every file and every kind of ext4 metadata it wrote
  is one a plain soft-reboot of the decoy wrote in the same test, with no path
  allowlist: a soft-reboot followed by `follow_soft_reboot` whose trigger
  soft-reboots and runs no `nails` command is measured as the control, and
  where the test ran none the oracle runs one when the script ends (starting
  the machine first when the test left it off, and installing the mark unit on
  a distribution VM that came up from its pristine image), unless the test asks
  for none (`skip_control`: `session-fstab-policy`, whose decoy's
  blk-availability.service unmounts its LVM filesystem at a plain soft-reboot
  and leaves the next start in emergency mode). At a control's hold line the
  host first types `blkstat-sync`, and the unit flushes the page cache and says
  `blkstat-mark synced` before the cut, so the control holds what the decoy's
  stop jobs wrote even where it reaches the disk late. The session phase holds
  when nothing was written at all. `SWITCH_VERDICT` and `SESSION_VERDICT` in
  `blockwrites.py` are `report`: the findings, the verdicts and the oracle's
  errors are printed, and no test fails. `strict` fails the test, an oracle
  error included. The decoy disk is read-only for the session now (the write
  fence); the session phase is to turn strict once the limits below are fixed.

**What a session still writes** (named in the CHANGELOG's known issues). In
the switch phase: the decoy's own stop jobs (`random-seed`, `wtmp`, the
directories of the private `/tmp` of the units that stop); the write fence's
read-only reconfigure, which writes each decoy ext4's superblock once, at the
switch (`superblock`), where a plain soft-reboot leaves it; what dhcpcd writes
whenever it binds a lease (`eth0.lease`, `/etc/resolv.conf`), which is no stop
job and falls in a window or a control by chance; and, for an activation with
a hidden NixOS configuration (`--nixos-flake`), the activation's own writes to
the decoy's `/nix/var/nix` (its store database's `db.sqlite-shm`,
`temproots`); and, in the unattended-upgrades scenario on Debian 13 and Ubuntu,
which holds an apt run across the switch, apt's stamps in
`/var/lib/apt/periodic`. In the session phase, with the write fence up,
nothing reaches a disk the decoy mounted at entry, in any NixOS test or
distribution scenario. What is left is what the tests that mount a disk in the
session (`session-disk-mounts`, `session-emergency`, `session-alert-delivery`)
write there, and the hidden volume's own writes on a drive that also holds
decoy data (`session-decoy-write-fence`, and `bind-mounted-root`, whose hidden
root is a folder of the filesystem on its drive), which the oracle cannot tell
from the decoy's and reports with an oracle error.

**Limits, to fix before a verdict turns strict.**

- Items, not blocks: the switch verdict compares files and kinds of ext4
  metadata. A write to an inode-table block, a bitmap or the journal that the
  control also wrote passes, whatever inode or block it changed; a file the
  control wrote passes however many times or wherever the switch wrote it.
- Attribution at the cuts: a unit with `DefaultDependencies=no` that is not
  ordered after the mark unit can write before the cut and count in the phase
  before. The late-cut check compares indices of the driver's console log, not
  times: it sees a release line that came in before the cut, not a write that
  the guest made after its hold and before the host's cut. A hidden start
  without a hold line (a hidden NixOS system built without the mark unit) is an
  oracle error: its switch and session phases are one.
- The end-of-test control ended in 3 of the last 10 CI runs with "a
  control's flush did not end in time" and "the mark unit stopped waiting
  before the host cut the window" (`uefi-esp-nvram-invariant` twice,
  `faults-backend-watch-planless` once): the host read the hold line only
  after the unit's 15 s wait, which then released without the flush. Known,
  not fixed; the report now carries that switch's console lines.
- A switch that is refused and restarts the decoy drops its window, the
  activation's writes included. A test that ends inside the hidden root has no
  control. A disk the session mounts and writes itself counts as a decoy
  disk.

Not covered: a session entered without `follow_soft_reboot` or the fault
tests' `emergency_outcome`; the distribution access-time scenarios, the Fedora
gate and the distribution oracle images (`nix/distro-tests/oracle-images.nix`),
which install no oracle. The NixOS `oracle-images` test runs it like any other.

## Assertions must be able to fail

A test earns its keep only when a regression turns it red, so an assertion that
cannot fail is worse than none: it hides the regression behind a green run. Two
checks guard against that, and both run inside `nix flake check` without
building a VM:

- `nix/e2e-tests/lint.nix` (the `e2e-soft-assertions` flake check) fails on the
  soft `print("Note: ...")` / `print(f"Note: ...")` branch, the idiom of
  reporting a problem and then letting the test pass. Replace each with a hard
  `assert ...` or `machine.fail(...)`.
- `default.nix` wraps every test's `testScript` so that a run which never boots
  a VM fails with `testScript never started a VM`. This catches a mis-indented
  Nix `''` block that folds the Python body into a helper string (so
  `machine.start()` never runs) and any test that asserts nothing against a
  booted guest.

A grep lint cannot judge the `|| echo 'CLEAN'` keyword filter, because a keyword
search still passes on drift that happens to carry no keyword. Prove cleanliness
with a full before/after diff of the file lists and checksums against an explicit
allowlist of volatile paths instead (see `tests/forensic/06-snapshot-diff.nix`).

## Batched scenarios

A test that boots once and spends most of its time booting can run as a
scenario of a batched test instead, together with other tests that use an
identical node. Each batch lives in `tests/<group>/NN-<name>.nix` and is built
by `lib/batch.nix` (`mkBatch`); its scenarios live in
`scenarios/<group>/NN-<old-name>.nix`. The harness behind it is
`py/nails_e2e/batch.py`:

- the batch boots once and records what the fresh guest looks like;
- every scenario starts with a `<name>: starts from a clean guest` subtest
  that compares the guest with that baseline: no mount, device-mapper node,
  loop device or swap area that was not there at boot, no NAILS runtime entry
  (`/run/overlay-runtime`, `/run/<16 hex digits>`, `/run/nails*`) or harness
  capture in `/run`, no
  NAILS state file, no new entry in `/tmp`, `/var/tmp`, `/mnt`, `/root` or
  `/home/testuser`, an unchanged `/etc/nixos`, a blank hidden-volume disk and
  no `nails` process or unit;
- between scenarios (`<name>: reset the guest`) the guest is brought back to
  that baseline. A scenario that left a NAILS session behind (an overlay, the
  runtime directory, a live `nails` process) is
  reset by power-cycling the VM, so the
  harness never runs the teardown code under test; everything else is
  unmounted, closed, wiped and deleted in place. A guest that cannot be reset
  stops the batch and names the scenarios that did not run;
- a failing scenario is reported, the guest is reset and the batch goes on;
  the test fails at the end naming every failed scenario. The log has one
  `batch: <name> passed in N s` line per scenario, which
  `scripts/e2e-log-profile.py --json` reports under `scenarios`.

A scenario file evaluates to `{ name; tags; helpers; script; }`: `name` and
`tags` are the old test's, `helpers` the helper snippets its script used, and
`script` the old `testScript` as the body of
`def scenario_<name>() -> None:`, one level deeper, without `machine.start()`.
`mkBatch` deduplicates the helpers, asserts that the batch's tags cover every
scenario's tags (so no group loses a test) and lists the scenario names in
`replaces`, which keeps each old name an alias of the batch: `e2e.<old>`
builds the batch, the runner resolves it, and the `ci` group follows it.

Rules for adding a scenario to a batch:

1. Its node must be identical to the batch's. Compare the node derivations in
   one evaluation, for example
   `nix eval --json .#legacyPackages.x86_64-linux.e2e --apply 'e: map (t: e.${t}.config.nodes.machine.system.build.vm.drvPath) [ "<batch>" "<test>" ]'`.
   A test that adds packages, a profile or a second machine stays on its own.
2. Move the file with `git mv` to `scenarios/`, keep its subtests and
   assertions verbatim, and add it to the batch's `scenarios` list. Put a
   scenario that activates (and so may need a power cycle to reset) or that
   reboots last.
3. A helper that two scenarios need in different versions (several helper
   files define `run_command_capture`) must be renamed in one of them; the
   driver's type check rejects a second definition.
4. Move the old test's shard weight to the batch (`shard-durations.json`).

| Batch | Former tests (aliases) | Node |
| --- | --- | --- |
| `preflight-checks` | preflight-nixos-config, preflight-nixos-build-target, preflight-upper-fs-capability, preflight-state-check; preflight-pending-offline-update was written as a scenario | base node |
| `preflight-vfat-targets` | preflight-symlink-support | vm-config, nails, dosfstools |
| `preflight-hidden-root` | preflight-hidden-volume, preflight-mount-namespace | vm-config, nails, e2fsprogs |
| `init-config` | init-bootstrap, init-idempotency, init-refuse-overwrite, config-unknown-key | base node |
| `contract-json-schema` | verify-json-schema, contract-active-session | vm-config, nails, Python with jsonschema |
| `smoke-verify-config` | verify, config-handling | base node |

Checks that need no VM move to the cargo tests instead of a batch:
`help-version-no-leak` is now four tests in `nails-cli/tests/cli_contract.rs`
(`root_help_lists_public_commands_and_no_internal_one`,
`version_prints_only_the_name_and_semver`,
`every_public_command_long_help_renders_examples`,
`hidden_commands_still_run_they_are_only_absent_from_help`), and the parsing
checks of config-unknown-key and config-handling run in
`nails-cli/tests/config_command.rs`.

## Adding a test

1. Place it under the correct `tests/<category>/` subfolder.
2. Preserve numeric filename form: `NN-name.nix`.
3. Set `name` (it must differ from every group and tag name) and `meta.tags`, and add an estimated weight to `shard-durations.json` (refresh it from the next full run).
4. Declare no `nodes` for the common single-machine case; the shared base node is injected. A short test on a node another batch already uses belongs in that batch as a scenario (see [Batched scenarios](#batched-scenarios)). Add `baseNode = { python3 = true; };` only for a guest that needs Python, and a full `nodes` block only for bespoke hardware, a second machine or a non-default profile.
5. Import shared helpers instead of duplicating Python.
6. Use `with subtest(...)` for each logical phase.
7. Assert against the booted guest with hard `assert ...` or `machine.fail(...)`; never a `print("Note: ...")` escape hatch (the `e2e-soft-assertions` lint rejects it).
8. Verify with a direct `nix build` target before sending for review.

## Soak tests (`tests/soak/`)

An endurance test that runs for hours lives under `tests/soak/` and carries the
`soak` tag; `default.nix` asserts that the two go together. Like a research
spike it builds like any test
(`nix build .#legacyPackages.x86_64-linux.e2e.<name> -L`, or the whole
`e2e.soak` link farm) but is not a leaf test: it is in no tag group, not in `ci`
or `all`, not in the shards or `--affected`, not a runner target, and needs no
entry in `shard-durations.json`. It runs in its own lane (`.github/workflows/soak.yml`),
weekly and on demand, never on the gate; a red run on `main` opens or comments
on the `CI red: Soak` issue.

- `soak-reentry`: takes one VM through 300 cycles of activation, `deactivate`'s
  power-off and a cold boot, beside neighbour VMs that soft-reboot their plain
  decoys into themselves (in a hidden session every soft-reboot powers off),
  and asserts every entry reaches the hidden root's backdoor
  within the deadline. Every 25 cycles, and after the last, it checks that each
  canary the hidden sessions wrote so far is in the upper and that none of them
  reached the decoy disk. Since every session ends in a power-off, each entry
  is the first soft-reboot of its boot: the re-entry hang within one boot,
  which only paired, repeated activations under parallel-VM host load ever
  exposed, can no longer happen through NAILS.

## Media tests (`tests/media/`)

A test whose deliverable is the README's screenshots lives under
`tests/media/` and carries the `media` tag; `default.nix` asserts that the two
go together. Like a soak test it builds like any test
(`nix build .#legacyPackages.x86_64-linux.e2e.<name> -L`, or the whole
`e2e.media` link farm) but is not a leaf test: it is in no tag group, not in
`ci` or `all`, not in the shards or `--affected`, not a runner target, and
needs no entry in `shard-durations.json`. It runs on demand only: a dispatch of
the E2E workflow with the `media` input runs it alone in the Media job and
uploads its screenshots. It still asserts every step it shows.

- `media-readme-demo`: one session on a graphical decoy, typed in its
  terminal (`check`, `activate`, `status`, `deactivate`), and the window
  started by the test in the hidden session, with a screenshot at each step;
  [docs/media/README.md](../../docs/media/README.md) turns them into the
  README's animation and window screenshot.

## Research spikes (`tests/research/`)

A spike that answers a design question rather than guarding behaviour lives
under `tests/research/` and carries the `research` tag; `default.nix` asserts
that the two go together. A spike builds like any test
(`nix build .#legacyPackages.x86_64-linux.e2e.<name> -L`, or the whole
`e2e.research` link farm), but it is not a leaf test: it is in no tag group, not
in `ci` or `all`, not in the shards or `--affected`, not a runner target, and
needs no entry in `shard-durations.json`. Its log is the deliverable: lines
starting with `FINDING:` are research output, not assertions.

- `research-emergency-cgroup-kill`: shows that systemd restarts a killed
  `Restart=always` unit onto the decoy unless a stop job is enqueued first; the
  emergency enqueues its ending (now `poweroff.target`) before its
  `cgroup.kill` for this reason.
- `research-dual-root-vt-emergency`: runs a hidden display and session on their
  own VT inside a whole-root overlay while the decoy desktop keeps running, and
  makes emergency a cgroup kill plus a VT switch. This dual-root design was
  evaluated as a way to keep the decoy desktop through an emergency and was not
  adopted.
- `research-dual-root-risks`: probes the dual-root design's risks (mount
  namespace copies, display and VT handling, shared-daemon writes).
- `research-blockdev-fixtures`: builds an LVM-on-LUKS stack on a loop device
  and captures what sysfs says about it for the block-device walk's tests
  (`scripts/capture-kernel-fixtures.sh blockdev`); copy the contents of its
  `result/kernel-fixtures/` into `nails-base/tests/fixtures/kernel/vm/`.

The spike that proved the whole-root soft-reboot, formerly
`research-soft-reboot-whole-root`, is now the regular test
`soft-reboot-mechanics` in `tests/session/`: it enters a whole-root overlay by
hand with `systemctl soft-reboot` and powers off from it, twice, checks the
vital paths, the ESP and NVRAM and the decoy journal after each cold boot, and
scans the raw decoy disk.

## Pre-flight tests (`tests/preflight/`)

The `preflight` tag groups the tests of the pre-flight checks that `check` and
activation run. Each file's header says what it covers; one of them shows a
promise of `check` as a whole:

- `check-no-automount`: `check` makes no lookup that would mount an automount
  point that nothing is mounted on yet. A NixOS decoy with the hidden volume
  mounted has `x-systemd.automount` tmpfs at `/usr/local` and at carol's home
  `/home/carol`, an autofs indirect map at `/auto` whose name `dave` is
  dave's home, and an `x-systemd.automount` tmpfs at `/srv/archive` that no
  check reads, the null control. The store is no overlay, so the overlay
  module is not loaded, and a trial of it would make the kernel's modprobe
  and udevd read below `/usr/local/lib`. The decoy's own daemons can mount
  `/usr/local` themselves, as systemd-udevd did in one run while `check` ran:
  what they mounted is unmounted before each run, with the journal lines that
  say who asked, and udevd's queue of events is held from the first run on.
  A probe that asks the kernel as the checks do at the root of a mount, with
  one `statx` and `fstatfs` of an `O_PATH` descriptor, finds each point the
  root of a mount with an autofs on top, which `statx` does not call an
  automount point, and mounts none of them.
  `check --overlay-only --json` as root, with `--allow-persistent-decoy`
  and as carol (`SUDO_USER`) leaves the mount table outside `/run` as it was
  and the mount units inactive, neither systemd nor the automounter logs a
  request, and the overlay module stays unloaded. decoy-persistence (a
  warning with the override), fstab-policy, upper-fs-capability and
  locate-database refuse, sleep-policy warns, and as carol
  inherited-autostart and incremental-history-flush warn, each naming the
  automount point and giving the line that says to mount it; locate-database
  names all three points, `inherited.not_read` lists carol's autostart
  directory with its point, and no row names `/srv/archive`. A listing of
  `/auto` mounts nothing. As the positive control, `ls` of each point the
  checks read (`/usr/local` and the two homes) mounts it, and the next check
  names none of them, reports the updatedb written to
  `/usr/local/bin` as one a person can start, lists carol's `sync.desktop`
  and loads the overlay module with its trial.

## Session tests (`tests/session/`)

The `session` tag groups the tests of the whole-root session. Each follows the
real soft-reboot into the hidden root and the real power-off that ends every
hidden session (a hidden session never goes back to the decoy) with
`py/nails_e2e/session.py`, and boots the VM again where it goes on:

- `session-lifecycle`: `init` and `check`, activation into the hidden root, a
  hidden write that lands only in the upper, `verify --deep` in the session,
  `deactivate` powering the machine off and the decoy's cold boot (no soft-reboot
  count, no hidden file, unit or journal line, and the volatile journal without
  the decoy's own line from before the session), the upper persisting into the
  next session, an emergency that kills a hidden service and the login session
  and powers off with its timed phases in the log on the hidden volume,
  `recover`/`emergency` on the plain decoy changing nothing, and eth1 keeping
  the static addresses NixOS gave it (`networking.interfaces`) in both hidden
  sessions and after each cold boot;
- `session-emergency`: the activation command typed on a decoy tty never reaches
  its history, emergency from a hidden login shell and from a desktop terminal
  killing everything and powering off, the units the hidden root does not need
  (the boot-loader and root-filesystem units) and systemd's GPT auto-generator
  masked in the hidden session only, `utab` naming live mounts, the cold-booted
  decoy running its own services (avahi-daemon, a service with a PID file in
  `/run`) without the session's masks, a root covered by a disk receiving
  nothing from the emergency, and `--poweroff` with the next cold boot on the
  plain decoy with the backend closed;
- `session-console-history`: activation or an emergency typed into a shell
  that a console login started never reaches the decoy's history files. The
  console logs in through util-linux's login, so the login shell leads its
  session and its death hangs up the console, and stand-ins for a compositor
  and a terminal give it a desktop: the activation is typed into a terminal
  window that the compositor started in a session of its own (as sway does)
  and into one that is its own child (as cage starts one), into a zsh that
  such a window's shell started with its errors sent to `/dev/null`, whose
  history settings `nails check` typed into it reads as the shell it was typed
  into, and into a root shell that `sudo -i` opened at the prompt, and
  `nails emergency --poweroff` into such a window on the plain decoy, each
  with 400 idle processes around it as on a desktop; each session ends with
  `deactivate`'s power-off;
- `session-interrupted-entry`: a killed activation that `status` reports as an
  interrupted entry, a plain reboot that never enters the leftover next root,
  `recover`, Ctrl+C during the build, and emergency during an entry; PID 1
  has the timeout guard (see `session-switch-timeout`) from the activation's
  reload on, the killed activation leaves it, and every one of the others
  removes it and leaves PID 1 without it;
- `session-crash-log-fence`: under OVMF, a panic on the plain decoy leaves a
  crash record (the control), and in the hidden session pstore's `kmsg_bytes`
  reads 0 and its EFI backend is unregistered, so the same panic leaves no EFI
  variable, nothing in `/sys/fs/pstore` and nothing below
  `/var/lib/systemd/pstore` after the next cold boot;
- `session-decoy-write-fence`: the write fence on SCSI disks, with the hidden
  volume on a partition of a disk that also holds a decoy ext4 and btrfs: a
  decoy on LVM RAID1 is refused at activation, naming its device-mapper `raid`
  target; in the session every decoy device and superblock is read-only,
  opening a decoy device (reading included), `dd`, `blockdev --setrw`,
  `mknod`, a read-write mount, a btrfs subvolume mount and SG_IO writes
  through the disk, its sg and bsg nodes fail, a read-only mount with its type
  given reuses the read-only superblock, the decoy disks' write counters do
  not move while the hidden partition's grows, a decoy XFS whose log items
  were due at the fence writes nothing for 90 seconds, and after the session's
  power-off the decoy has none of the session's files, the control block SG_IO
  wrote on the decoy is intact and the XFS mounts without log recovery;
- `session-refused-switch`: an entry the transition refuses (a unit's stop
  hides the next root's os-release during the decoy's shutdown) powering the
  machine off for real (the step fails closed), the cold boot coming up on the
  plain decoy with nothing of the entry left and no record on the decoy's
  disk, `status` and `status --json` naming the refused switch with its time
  and reason once the hidden volume is open again, `recover` keeping the
  reason, and the next activation clearing it;
- `session-dns-records`: a name server and a search domain that only the hidden
  session's NetworkManager uses never reach the decoy: after the power-off the
  cold boot has none of them in the openresolv records in `/run`, in the
  `/etc/resolv.conf` that the decoy's `resolvconf.service` writes, in
  NetworkManager's runtime state or in any boot of the journal, and the
  network state (rules, nft tables, sysctls, hostname) of its first boot;
- `session-mac-restore`: a random MAC address the hidden session set on a
  network card is gone after `deactivate`'s power-off and after a plain
  `emergency`'s: the card has its permanent address on each cold boot;
- `session-fresh-pids`: after a session that pushed the kernel's process
  numbers far on and its power-off, the getty the decoy starts at its cold boot
  and its records in `/var/log/wtmp` carry numbers in the range a fresh boot of
  the same image gives them, and a plain soft-reboot, as a positive control,
  does not;
- `session-wayback-poweroff`: `deactivate` and a plain `emergency` each end in
  a real power-off with nothing on the console that says why or names the
  decoy, PID 1's status lines and its lines about the carried filesystems'
  unmounts included, and the cold boot without the kernel-only change the
  session made (the IPIP fallback device `tunl0`, which the kernel keeps when
  asked to delete it and only the power-off ends);
- `session-switch-timeout`: the session's timeout guard stays loaded for the
  whole session, through a daemon-reload; a soft-reboot in the hidden session
  or an entry held up until `soft-reboot.target`'s job timeout powers the
  machine off instead of being forced through, with PID 1's own line for it on
  the console and no userspace coming up first, and each next cold boot is the
  plain decoy (with the record still active, which `recover` resets). The
  node's test-only unit holds up the switch for as long as its instance says
  (for good, or 90 seconds), and a test-only drop-in shortens the timeout to a
  minute. On the decoy, which has no guard, the same hold forces a plain
  soft-reboot through (the positive control). Activation refuses with a
  test-only drop-in that turns the timeout off, and goes on after a
  `systemctl service-watchdogs no`, which its own reload undoes; `deactivate`
  powers off without asking about any guard, in a session without one too.
  With a test-only drop-in that sets a plain `poweroff` for the timeout
  instead, PID 1 skips that action during the switch, and a switch held up
  for 90 seconds goes on only when the hold ends;
- `session-decoy-mount-table`: a NixOS decoy booted through a bootloader,
  with its store on the root disk under NixOS's read-only bind, a store path
  bound after it, an fstab filesystem and its ESP behind an automount, has the
  automount on `/boot` skipped in the hidden session, and after the power-off
  the cold-booted decoy has its mount table as at its first boot: a read-only
  store, the other filesystems, `utab` lines naming live mounts, the
  `x-initrd.mount` marks and its automount on `/boot`, and nothing of the
  session on its fstab filesystem;
- `session-fstab-policy`: the decision `check` reports for every decoy
  filesystem, the read-only ESP, a separate decoy filesystem overlaid with a
  hidden upper, masked swap, and no hidden write on any decoy disk afterwards,
  read after the power-off and the cold boot; with Debian's
  `blk-availability.service` running, a decoy filesystem on LVM that the
  switch keeps mounted (the unit's stop is cleared for the session), and the
  cold boot with the decoy's own stop and none of the session's masks;
- `session-fstab-options`: the lines of the hidden session's own fstab read
  by their options' names as systemd's fstab generator reads them: a disk
  whose line says `noauto,auto=1` with a quoted option, one with
  `noauto,x-systemd.automount=0` and an empty one with `x-systemd.makefs=1`
  are kept off, and none is mounted, formatted or changed, a `noauto` line
  with an option NAILS does not read is masked with a reason that names it, a
  `noauto` line with a tmpfs line below it and one that a tmpfs line names
  with `x-systemd.requires=` are skipped while the tmpfs lines are mounted,
  and `check` reads a decoy line with `noauto,auto=1` and a quoted option as
  one the boot mounts;
- `session-nixos-hidden-system`: a hidden NixOS toplevel entered in one
  soft-reboot, the cold boot after the power-off on the decoy toplevel with
  the decoy's MAC address and hostname, re-entry, a configuration that does
  not evaluate refusing the entry, and no bootloader or system profile change;
- `session-nixos-store-gc`: the hidden NixOS closure copied onto the hidden
  volume at entry, a decoy rebuild and garbage collection between two hidden
  sessions that deletes the hidden toplevel from the decoy store, the second
  session still starting it, and the decoy store (database, writable store
  layer, profiles and roots) unchanged by each session, apart from what the
  cold boot itself registers;
- `session-alert-delivery`: the notification of `sudo nails rehearse plant` and
  the watcher's alert for a disk mounted read-write reaching a notification
  server on the operator's own session bus, from the operator's uid, once on a
  decoy with `notify-send` and once on one without it, where `busctl` carries
  them;
- `session-disk-mounts`: a second disk mounted read-write in the hidden session
  raising the watcher's alert, and a third mounted below the hidden root
  raising it too, `deactivate` powering off with disks mounted and busy, a
  line for the third disk below the hidden root that the session wrote into
  its own `/etc/fstab` kept off with a warning by the next `--overlay-only`
  entry, and with `[session_mounts] read_only` the disk read-only once the
  session's watcher has started (its first sweep), a disk hot-plugged during
  the session made read-only by the udev rule alone, every write failing (its
  image, read on the host after the power-off, still blank), the third disk,
  mounted read-only below the hidden root and set writable by hand, swept
  read-only again, and every disk writable after the cold boot, the second
  unchanged;
- `session-readme-captures`: the source of the README's `check`, `activate`
  and `status --json` captures (`docs/assets/screenshots/`). The standard VM
  is set up as `docs/decoy-requirements.md` recommends for a clean decoy (a
  closed lid locks, systemd-coredump keeps no core), and the binary sits on the
  hidden volume and runs by its full path through sudo, as the README's quick
  start shows; `check` and `activate` print no warning there;
- `session-sleep-guard`: each `sleep_policy.mode` against a virtual lid switch
  that logind watches like a laptop's: with `warn` a closed lid suspends the
  session, with `block` the guard holds sleep, idle and lid-switch inhibitors,
  a closed lid does not, and `deactivate` still powers off, with `teardown` a
  closed lid powers the machine off before the suspend runs, and no cold boot
  runs a guard or holds its inhibitors;
- `session-window-emergency`: the window's Emergency through the helper, with
  the default request and with the power-off request, and the operator's own
  `systemctl poweroff`, each powering the machine off for real within the
  window's grace, and each cold boot the plain decoy;
- `session-window-launcher`: the launcher entry and polkit action live only in
  the hidden session, the helper plans a power-off for each ending, the
  window's deactivate powers off, and the cold-booted decoy and its disk image
  hold none of the launcher's text;
- `soft-reboot-mechanics`: the mechanism itself, described above.

## Adding a fixture

Add files under `fixtures/configs/` and reference them from tests via `${./../../fixtures/...}` (from nested tests) or copied paths inside the VM. The canonical `--json` schemas live at the repository root in `docs/schemas/`; contract tests reference them directly (`${./../../../../docs/schemas/...}`) so the published contract and the one the tests enforce cannot drift.

## Portable distribution tier (`nix/distro-tests/`)

The suite above runs on `pkgs.testers.runNixOSTest`, whose driver backdoor only
exists in NixOS guests, so it cannot catch a regression on another distribution.
The distribution tier under `nix/distro-tests/` boots real Debian 13, Ubuntu
24.04, Ubuntu 26.04, Fedora 44 and Fedora 45 cloud images, the Fedora ones
with SELinux enforcing, on the same NixOS test driver through
[`numtide/nix-vm-test`](https://github.com/numtide/nix-vm-test), so the
whole-root session, platform detection, the read-only ESP and the
decoy-persistence preflight are exercised on a non-NixOS host, and on Debian
13 a Nix installed in the hidden session. The arch-boxes image, staged for
Arch's admission, runs the smoke and records scenarios with a test-only build
that admits Arch, when a run asks for them. Debian 12 is not
in the table: its systemd is too old for a soft-reboot. A container tier cannot
do this: a privileged container cannot host an overlay upper on an overlay2
rootfs and cannot exercise journald or a soft-reboot.

Layout:

- `images.json`: the distribution table, one entry per image. Its `source`
  names a release in `nix-vm-test` (Debian, Ubuntu), which pins every cloud
  image as a fixed-output derivation of a dated upstream build, so the
  `flake.lock` pin of `nix-vm-test` fixes exactly what the suite boots, or a
  hash-pinned upstream image (Fedora, Arch). `enabled` puts the entry in the
  smoke matrix, and the optional `knownFailedUnits` lists what its image is
  known to fail ([below](#known-failures)). `images.nix` reads the table and
  fails evaluation, naming the entry, when one is malformed. **This is the one
  place to edit.**
- `lib/distro-vm.nix`: the single call into `nix-vm-test` (`buildVmTest`), so a
  change in its attribute layout is a one-line fix.
- `lib/hidden-root.nix`: the hidden root (ext4 on a loop device, or LUKS when
  `cryptsetup` ships) backed by an image file on a dedicated tmpfs, so it never
  touches the single decoy disk the forensic check images, with the layout of
  `e2e-tests/lib/hidden-volume.nix`. The tmpfs is below `/run`, which a
  soft-reboot does not carry, so after the switch the file is reachable only
  through its loop device. The session's power-off takes the file with it,
  and the next session's setup makes a fresh one. It also
  switches to a volatile journal (plus masking an active rsyslog or auditd,
  with `auditctl --signal stop` as a fallback for an auditd that still runs
  after the mask), which the decoy-persistence preflight needs, stops
  apport, which Ubuntu's images run and which the preflight warns of, and
  stops apt's daily timers, which every
  scenario that activates on an image with apt's timers does after each boot
  before it waits for a daily run already started to end, so that no daily
  run makes `unattended-upgrade-run` refuse an activation.
- `py/power_off.py`: how a scenario ends a hidden session. A hidden session
  never goes back to the decoy, so `deactivate` and `emergency` power the
  machine off. A QEMU that exits would take the `-snapshot` disk with it, so
  `follow_power_off` tells QEMU over QMP to pause at the guest's power-off
  instead, runs the trigger, and waits until QEMU is stopped. It needs the
  kernel's `reboot: Power down` on the console, and fails at once when a new
  userspace comes up, a userspace is stuck, the trigger fails, the kernel
  reboots or panics, or QEMU exits. `boot_again` resets the machine into a cold
  boot of the same disk and reconnects. `image_paused_disk` copies the paused
  disk into a sparse raw image for the forensic scans. Its unit tests run in
  the `distro-checks` check.
- `tests/smoke.nix`: the smoke scenario, generated once per image-table entry.
- `tests/nix-trace.nix`: the Nix scenario, run on Debian 13
  ([below](#the-nix-scenario)).
- `tests/apt-shutdown.nix`: the unattended-upgrades scenario, run on Debian
  13, Ubuntu 24.04 and Ubuntu 26.04
  ([below](#the-unattended-upgrades-scenario)).
- `lib/admitted.nix`: the test-only build of the release binary in which one
  family's base row of the family table is admitted, for the scenarios of a
  family not admitted yet (the staged scenarios, and the oracle images of an
  image the table does not enable yet); never released. `lib/admit-row.awk`
  makes the change, and the build fails unless it changes that row's
  `admitted` line alone: a row already admitted, a derivative's row and an id
  the table lacks each fail it (`ci/tests/test_admit_row.py` runs the script
  on the family table). The family's derivatives follow the admitted row, so
  that build runs one as an untested derivative, with a warning, as the
  release will once the family is admitted; no scenario boots one.
- `py/`: the scenarios' host-side helpers, unit-tested by the
  `distro-checks` flake check: `distro_checks.py`, and `btrfs_scan.py`, the
  smoke's reads of a btrfs decoy's image: its zstd frames, decompressed, and
  its older roots, with btrfs-progs.
- `fedora-gate.nix`: the drivers of Fedora's admission gate
  ([below](#the-admission-gate-of-fedora)).
- `arch-gate.nix`: the drivers of Arch's admission gate
  ([below](#the-admission-gate-of-arch)).
- `default.nix`: maps the scenarios over the table, builds the scenarios of
  the images staged for their family's admission (`stagedImages`), and
  exposes the metadata.

Each smoke scenario shares the static musl `nails` binary into the guest over
9p (on `/run`, off the decoy disk); asserts platform detection selects the
overlay-only backend, and that the `lsm-status` row of `check` passes and
names the security modules the kernel runs, for SELinux that enforces on the
Fedora images and for none running elsewhere; images the decoy as booted for a
baseline; runs the
decoy-persistence preflight (a stock persistent journal is refused, and passes
once the decoy is amnesic); runs `blk-availability.service` as lvm2 ships it
(the image's own unit on Ubuntu, Debian's copy where only `dmsetup` is
installed) and asserts that it stays loaded and active in the hidden session;
runs a decoy service that keeps a PID file in `/run`; cancels an activation
with SIGINT while it runs its checks (exit 130, nothing left behind);
activates, soft-rebooting into the whole-root overlay and writing canaries,
including under `/usr`, that must land in the upper; asserts the ESP is
read-only in the hidden root, the units the hidden root does not need (the
boot-loader and root-filesystem units) masked there where the decoy has them
and needed by no decoy unit, and systemd's GPT auto-generator masked in each
hidden session and unmasked after each cold boot; runs `emergency`, which
powers the machine off, and boots the same disk cold (`py/power_off.py`).
After that boot the decoy root is plain, the hidden mapping and NAILS's
runtime folder are gone, the canaries are not on the decoy, no unit is
failed, the PID-file service starts again, the masks, the GPT auto-generator
and the boot automounts are the decoy's own, PID 1 has no timeout guard, the
kernel log names no session drop-in and no failed unmount of the hidden
volume, and the decoy's unattended-upgrades log has gained no stop line. It
then runs a second session that ends with `deactivate`, which powers off as
well, entered with `/boot` and the ESP unmounted where
`blk-availability.service` runs, so that nothing carried below the hidden
volume keeps the unit's stop from unmounting it, and writing canaries of its
own. That session plants a rehearsal (`rehearse plant`, and a scan there,
which must be refused). The rehearsal's scan on the decoy is not run: it needs
the hidden root again, which lives in RAM here and is gone with the
power-off, so the disk-image check looks for the rehearsal's token and files
instead. After the second cold boot the scenario asserts the same as after
the first, and that `blk-availability.service` stops with its own command
again and the boot filesystems are mounted. It then runs the host-side decoy
disk-image check (`lib/disk_forensics.py`, shared with the NixOS suite) with
null and positive controls, the positive control's token in the file's
contents only. It turns the decoy's disk swap off before the first hidden
root exists, and the swap is off in both sessions, before each entry and
before the clean image (the baseline and positive-control images are taken in
boots of the pristine image, with no hidden root). With the swap line of the
fstab kept, the first session sees its unit skipped and `swap.target`
reached, and the cold boot after it turns the swap on again, which the
scenario asserts and turns off at once. The second session runs with the
line made `noauto`, which masks its unit in the session and keeps the swap
off through the cold boot after it. It asserts masked at runtime the units
NAILS masks in the hidden root that the decoy has loaded, the fstab swap units
in the second session and the ESP's automount, the residue report of each
activation free of warnings, but for the warning of the audit log an image's
auditd wrote at its boot before the scenario stopped it, as Fedora's does, and
an ESP that systemd mounts on demand bound read-only at its mount point in each
hidden session, with its automount masked there and back on the decoy after
each cold boot (the first entry finds the ESP mounted, the second idle, with
only its automount there). The disk-image check
looks for the canaries of both sessions, for the canary files' names and for
the token the rehearsal planted, which its files carry in their names. Before
each image it also reads the decoy root's files through the decoy's kernel,
from a read-only bind of each mount of the root's filesystem (`/`, and the
btrfs subvolumes Fedora mounts at `/home` and `/var`): none of these may be in
them, and the positive control's token must be. On a btrfs root the check also decompresses every
zstd frame on the root's partition (`py/btrfs_scan.py`): btrfs writes each
compressed extent as one, so with the raw scan this reads what each extent of
the partition holds, plain or compressed with zstd, of a file live or deleted,
whatever tree still points at it. The scenario fails on a root mounted to
compress with another algorithm, whose extents the carve does not read. No
frame may hold a canary or the token, nor a registry token the baseline's
frames and raw bytes did not hold.
It also reads the older roots of the image's tree that `btrfs-find-root`
lists, as btrfs-progs does, at the canary paths and the rehearsal's files:
none may keep a file at a canary's path or one of the rehearsal's files named
after its token, nor a canary or the token, and a restore that could not read
a file or a folder it was asked for fails the check. An older root whose own
tree the disk no longer holds, which `btrfs restore` reports as a tree root
read back at another level than its root item names, is passed over: a busy
decoy writes over the blocks of older roots, as the Fedora images do. Three
planted controls show what each read sees: a plain file the raw scan finds, a
compressed file the raw scan misses and the read through the kernel and the
carve find, and a compressed file written and deleted that the raw scan and
the read through the kernel miss and the carve and an older root find. The
image of these controls is copied with the guest paused right after the
deletion, so that nothing the decoy writes later takes the deleted file's
blocks. `btrfs restore` reads the
older roots only, since it cannot read about 11,000 inline zstd extents of the
arch-boxes image, which the kernel and the carve read. It lists the failed
units seven times: on the decoy before the first switch and after each of the
two cold boots, and in both hidden sessions right after the entry and again
just before the session's end. It compares each listing with the entry's
`knownFailedUnits`, and checks that the `platform` row of `check` warns about
every unit listed there ([Known failures](#known-failures)).

`nix-vm-test` boots the image from the Nix store under QEMU `-snapshot`, so
guest writes vanish when QEMU exits and there is no root qcow2 for the forensic
helpers. The scenario therefore runs its lifecycle in one QEMU process: a
soft-reboot keeps the kernel and QEMU, and a session's power-off pauses QEMU,
whose reset then boots the same disk cold. Before each image it mirrors the
live disk into `<state_dir>/vm.qcow2` over QMP, where
`disk_forensics.snapshot` picks it up. A soft-reboot carries `/run` but not
the mounts below it, and a cold boot keeps neither, so the scenario mounts the
9p share again and writes its config after every switch and boot.

### The Nix scenario

On every distribution but NixOS, Nix belongs inside the hidden session.
`tests/nix-trace.nix` (`debian-13-nix-trace`) installs it there the way a
person does, with Nix's multi-user installer from the contents of its release
tarball, which the scenario builds from this flake's Nix with the recipe of
Nix's own packaging and shares into the guest. It runs as root with `--daemon`,
offline: without a channel and with no substituter. The scenario then uses the
daemon the installer started: it adds a file holding a run-unique nonce to the
store, evaluates a `builtins.toFile` of it and builds a derivation that writes
it, as a build user in the build sandbox. It asserts that:

- the store paths the installer copies and the three the session writes, each
  path the check looks for that the install made, the shell startup files it
  adds its hook to, the 32 build users in `/etc/passwd` and `/etc/shadow`, the
  group in `/etc/group`, and the copies shadow-utils keeps of the account
  files, each naming them, lie in the root overlay's upper on the hidden
  volume, and `check` skips its `decoy-nix-trace` row in the session;
- `deactivate` powers the machine off, and the image of the disk as the
  power-off left it lists below `/nix` what the
  baseline image listed and, beyond what the baseline lists, none of the
  installer's files, deleted entries included, and its bytes hold neither the
  nonce nor the name of a store path the session wrote, nor, beyond what the
  baseline holds, the name of a store path the installer copies or one of
  three lines it writes: a build user's line in `/etc/passwd`, its
  `build-users-group` setting and its shell hook;
- after the cold boot of that disk, the decoy has none of the paths the check
  looks for but the test driver's `/nix`, no account file or copy of one names
  a build user or the group, no system shell startup file holds a hook, no
  daemon unit is known, and the row says what it said before the session;
- installed and used on the decoy itself in that boot, the positive control, Nix is named
  by the row, each path the check looks for that the install left included,
  and so are the group and the build users in the account files and in their
  copies; the decoy's image lists the store paths and holds the nonce, the
  installed Nix's name and those three lines.

It is one of Debian 13's smoke scenarios, so it runs with the smoke suite and
is informational like the others.

The test driver mounts the host's Nix store below `/nix` at every boot
(nix-vm-test's `mount-store.service`), so the decoy disk holds three empty
directories there, and the row names `/nix` on the stock decoy. Before each
install the scenario unmounts them and removes `/nix`, so the installer starts
on a system without one; the decoy's next boot mounts them again.

### The unattended-upgrades scenario

unattended-upgrades' shutdown helper waits for logind's shutdown signal, which
activation sends, as `systemctl soft-reboot` does. `tests/apt-shutdown.nix` (`<image>-apt-shutdown`) shows
what it does at a switch and that the refusals keep it off the decoy disk
([decoy requirements](../../docs/decoy-requirements.md#unattended-upgrades)).
It starts a daily run as `apt-daily-upgrade.timer` does and holds it at its
first step, the power check, with a stand-in for `on_ac_power` on a tmpfs of
its own, put first in the run's `PATH` by a runtime drop-in: the run holds its
lock and runs no dpkg. Each of the four sessions ends with a power-off, after
which the same disk boots cold (`py/power_off.py`), so what the decoy's
helper wrote at the switch is still there for the next checks. It starts
`apt-daily.service` as `apt-daily.timer` does
and holds it the same way twice, with a wrapper of `unattended-upgrade` that
holds its download run before it starts, and with an `on_ac_power` that holds
the started run once it holds the lock. It asserts that:

- on the stock decoy, both the `unattended-upgrade-run` and the
  `decoy-persistence` rows pass, but where the image has no python3-gi
  (Debian 13) `decoy-persistence` warns of the helper's two lines;
  `apt-config` reads `Unattended-Upgrade::InstallOnShutdown` as off, as NAILS
  does, and `status --json` says the decoy does not install at shutdown;
- while the held run holds its lock, which `/proc/locks` shows, and nothing
  blocks shutdown, both `check` and `activate` refuse, and neither the
  helper's log nor the run's gains a line; a plain `systemctl --no-wall
  soft-reboot` during the same run, the call a switch makes, writes
  `Unattended-upgrade in progress during shutdown` on the decoy disk, the
  positive control, and once the run has ended the row passes;
- while `apt-daily.service` is held before its download run, so that no
  process holds the lock, `check` and `activate` refuse and the helper's log
  gains no line; as the positive control, a plain soft-reboot, with the
  decoy's helper paused by SIGSTOP and let go by a unit once logind's signal
  came and the download run holds the lock, writes the helper's line on the
  decoy disk: the order of the race the refusal closes;
- with `Unattended-Upgrade::InstallOnShutdown` turned on in a file of its own,
  which `apt-config` reads as on, `check` and `activate` refuse and name the
  file and its line, `status --json` says the decoy installs at shutdown, and
  the helper logs no shutdown-mode run; with `--allow-persistent-decoy` the
  activation goes through and the decoy's helper logs its shutdown-mode run on
  the decoy disk at the switch, the positive control, and on an image without
  python3-gi the helper the next cold boot starts writes its two lines;
- with the decoy's helper stopped but enabled and the setting still on,
  `check` only warns, the activation goes through, and after the session's
  end (`deactivate`) the decoy's log has gained no shutdown-mode line;
- with the setting's line deleted after the decoy's helper started with it,
  `apt-config` reads the setting off, but `check` refuses, as no file sets it
  and `apt.conf.d` changed after the helper started; with
  `--allow-persistent-decoy` the helper logs its shutdown-mode run at the
  switch all the same, the positive control;
- with the setting on again, read by the decoy's helper restarted for it, and
  a file apt refuses, `check` refuses, names the file and its line and says
  that the helper installs nothing, and `status --json` reports it; with
  `--allow-persistent-decoy` the decoy's helper, started before the file was
  written, logs its two ERROR lines on the decoy disk and no shutdown-mode run
  although it holds the setting on, the positive control; restarted with the
  file refused, the helper logs its start error, and without python3-gi its
  two polling lines, to the journal of its own invocation, and its file on
  the decoy disk gains none of them.

It is one of the smoke scenarios of its images, so it runs with the smoke
suite and is informational like the others. The guest has no network in the
build sandbox, so the runs find nothing to install.

### Known failures

Some images fail a unit that NAILS cannot fix. On Ubuntu 26.04, after each
switch, AppArmor denies what chrony sends to the journal's syslog socket and to
systemd's notification socket, and chrony exits when its notification is
denied, so it fails to start. The denials in the kernel log name the sockets
without `/run` (`/systemd/journal/dev-log`, `/systemd/notify`). This is an
upstream issue that the `platform` row of `nails check` warns about. The line
chrony exits with still reaches the journal through its standard error, which
systemd connected to the journal before chrony started, and the scenario looks
for that line. An entry's `knownFailedUnits` states what the smoke scenario
must find:

```json
"knownFailedUnits": {
  "hiddenSession": {
    "chrony.service": "Could not send notification to $NOTIFY_SOCKET"
  },
  "afterReturn": {
    "chrony.service": "Could not send notification to $NOTIFY_SOCKET"
  },
  "notInImage": [
    "cups.service"
  ]
}
```

`hiddenSession` maps each unit that must be failed when the scenario lists the
failed units in both hidden sessions to a line its failed start logs.
`afterReturn` stays in the table because `ci/distro_images.py` checks for
exactly these three keys, but no listing reads it: no session goes back to
the decoy, and the decoy's start after a session is a cold boot, where no unit
may be failed, as on the first boot. `notInImage` lists the units
the release's warning names that the image does not install, so the scenario
cannot see them: the cloud image has no CUPS, and the printing half of the
Ubuntu 26.04 warning rests on a check by hand. Ubuntu 24.04 lists nothing, so
no unit may be failed there at any of the seven listings. Debian 13 has no list
yet: its failed units are printed, not checked.

A listing sees only the units failed at that moment. It misses a unit that
fails after the last listing of its phase, and one that fails but starts again
before the next listing, which includes a unit that fails while a switch stops
the old system and that the new system starts again. Each hidden session is
listed twice, right after its entry and just before its end, since a unit
that failed in the session is gone with the power-off.

The scenario fails when:

- a listing holds a unit that the list does not name: on the decoy, before
  the first switch or after a cold boot (where nothing may be failed), or in a
  hidden session;
- a listed unit failed, but what it logged since its latest start lacks its
  line, so it fails in another way;
- a `notInImage` unit is in the image, which asks for it to move to the phases
  with its line, or for the warning to be narrowed;
- the `platform` row does not warn, or does not name every listed unit. The
  rule goes one way: the row never has to pass, so the warning may cover more
  than the list does;
- a listed unit is not failed at a listing of its phase, probably fixed in a
  newer image. Each listing that misses it is printed at once, and the scenario
  fails at its end, naming them all. Remove the unit from those phases of the
  list. Then narrow the release's warning (its caveat in
  `nails-platform/src/platform/family.rs` and `docs/decoy-requirements.md`) to
  what still fails, after checking what it names beyond the list (the
  `notInImage` units) on an image that has them, or by hand. The warning goes
  only when all of it is shown fixed.

`images.nix` and `python3 -m ci.distro_images check` reject a malformed list.

### Adding a distribution

Once a distribution's backend and detection have landed, add one entry to
`nix/distro-tests/images.json` with `enabled` set to `true`; an upstream Fedora
or Arch image is pinned with `python3 -m ci.distro_images repin <name>`. An
image that no upstream publishes, such as the archinstall image, is a `mirror`
entry instead: `.github/workflows/test-images.yml` builds it every night and
publishes each build to the assets repository that
`nix/distro-tests/mirrors.nix` names, and the same `repin <name>` pins the
newest build. An image whose only boot loader is a UEFI one sets `firmware` to
`uefi`, and its VMs boot with OVMF. The
scenario, the flake's `e2e-distro` attribute and the CI matrix are all derived
by mapping over this table, so nothing else changes. Once its runs have printed
the failed units of every listing, give it a `knownFailedUnits`, with an empty
phase where none was failed.

### The login- and boot-record scenarios

`records.nix` runs `tests/session-records.nix` on Debian 13, Ubuntu 24.04,
Fedora 44 and Fedora 45, as one host driver per distribution
(`<distro>-records`). A whole-root session
never goes back to the decoy: it ends with a power-off, and the decoy's next
start is a cold boot. Its records must read as one plain power cycle. The
decoy's writers are, on Debian 13, wtmpdb's boot writer, which the cloud image
lacks and the scenario installs over the guest's network, and on Ubuntu 24.04
the classic wtmp boot record of systemd 255. On one disk (QEMU pauses at each
power-off and is reset into a cold boot of the same disk, `py/power_off.py`)
the scenario power-cycles the decoy for a reference (`systemctl poweroff` and
a cold boot), runs a session, deactivates, which powers off, boots the disk
cold, and asserts that the session added one boot, as a power cycle does:
named reboot, dated at the cold boot, no earlier than anything before it, and
no crash. The readers in `lib/records.py` keep the names they got for the way
back a session once took (`wtmpdb_way_back_problems`,
`classic_way_back_problems`); they judge any start of the decoy against one
power cycle's. A plain soft-reboot afterwards is the positive control and must
leave the trace a soft-reboot leaves, so a pass is not vacuous. NixOS is not in it: its records already read
as a power cycle. CI runs it in the records suite of `distro-e2e.yml`, and its
driver runs by hand as the refusal's below. The Fedora images, booted with
SELinux enforcing, keep classic wtmp on systemd 259 and newer, which resets
the start time across a soft-reboot, so a plain soft-reboot's boot record
reads as a power cycle's there and the control shows that instead; a login
and a failed login run in the session, as on arch-boxes below, and the
scenario reads the login's lastlog2 row on Fedora 45 alone, since Fedora 44's
pam_lastlog2 fails to load.

Every records scenario makes the swap lines of the decoy's fstab `noauto` and
turns the swap off before the power cycle. The staged suite runs the scenario
on arch-boxes (`arch-boxes-records` in the `distros` input of
`distro-e2e.yml`, the attribute `arch-boxes-staged-records`), in the Nix build
sandbox, with the build that admits Arch. Arch keeps classic wtmp on systemd
262, which resets the start time across a soft-reboot, so a plain
soft-reboot's boot record reads as a power cycle's, and the control shows that
instead. What could still give a session away there is a record of the session
itself: a console login through PAM's login stack runs in the hidden session
and must write its lastlog2 row and its wtmp records there, and a failed login,
a wrong password for root that an unprivileged user gives `su`, its btmp
record, none of which may be on the decoy after its cold boot (its lastlog2 and
btmp as they were, its wtmp without a record on the login's terminal), with
the same logins on the decoy as the positive control.
### The access-time scenarios

`access-times.nix` runs `tests/access-times.nix` on Debian 13 and on Fedora 44
and 45, booted with SELinux enforcing, with the release binary, as one host driver per
image (`<image>-access-times`). It finds the reads of the decoy disk that NAILS makes
and a plain soft-reboot or power cycle does not, on a root mounted `relatime`: before each
phase it sets the access time of every entry of the decoy disk's filesystems two
days back, so that each read in the phase updates one, and after it lists the
entries read and not changed since. It leaves two places unaged whose change
times NAILS judges, as the aging would have NAILS refuse the entry: apt's
configuration, which NAILS compares with the start of Debian's
unattended-upgrades helper (its entries still show a read, as their access times
are older than a day), and `/etc/selinux/config`, which `lsm-status` compares
with the boot (a read of it may not show). Before the first phase it masks the
decoy's timers and, where it exists (Fedora 44), NetworkManager-dispatcher.service:
the dispatcher runs its hooks at the decoy's stop and on each change of a
connection, which a plain soft-reboot control hits only sometimes, so a read of
its scripts and libraries in a session's window would read as unexplained. No
path is allowlisted for it, and the gate and the smoke keep the stock
dispatcher. Four controls, each with the
hidden root mounted as for a session, show what the decoy's own stop and start
read: a plain soft-reboot of the decoy into itself and a plain power cycle
(the decoy's own power-off and a cold boot of the same disk), each once
before and once after the sessions. Where the stop of the warm-up switch,
which nothing measures, failed to reset the decoy's zram device (it was still
busy) and so left it set up with a swap area no swap uses, the scenario
resets it and starts its swap again. Fedora 45's console on tty1, kmscon, is
masked before the first measured phase, as the decoy's timers are: at about one
stop in five it starts its login once more as PID 1 stops it, a race no
control can be made to hit. No path is let through for any of this: every
read after a session's end still needs a control of the same run that made
it. Every read in the window of `nails check`
is a finding. In two sessions, one ended by `deactivate` and one by the
emergency, each of which powers off and is followed by a cold boot of the
same disk (`py/power_off.py`), a read before the end was asked for must be
one a control's stop made, and a read after it one a control's stop or start
made. A cold boot loses `/run` and the share's mount, so the scenario reads
the boot's access times first and only then sets those up again. A link that NAILS' own lookups
follow or read, and udevd's listing of its rule and link directories, which it
makes whenever it handles a kernel event, are listed and do not fail the
scenario; every other finding does. Every command of the scenario that
reads the decoy runs through `lib/noatime-run.c`, a static helper that runs it
in a mount namespace whose every mount is noatime, so the scenario's own reads
never count. A listing does not reach the driver as one command's output. The
driver reads an output as base64 text from the guest's console, whose socket
holds 75264 bytes of output while the driver does not read. QEMU drops what
the guest writes beyond that, 1536 bytes of output at a time and with no
error, and a driver reads late now and then, a few milliseconds after a large
output began. A control's listing is larger, and one that lost such pieces
can still read as a listing, with entries missing. So the walker writes each
listing to a file in `/run` and prints a receipt of its size and SHA-256, and
the scenario reads the file 24 KiB at a time, a third of what the socket
holds, and takes the listing only where the pieces are the file of the
receipt (`py/access_times.py`).
The run prints its findings first and then its whole report, every phase's
reads with their times, between `=== ACCESS-TIME REPORT ===` lines, and for each session PID 1's
journal from the activation to the switch, which PID 1 writes at debug level
for that time, so a read can be lined up with what PID 1 did. An activation
that exits non-zero while the system is not stopping has not switched, and the
run fails at once with its output; a `deactivate` or emergency that fails
shows its output on the console, and the run fails at once too. A switch ends
when the new backdoor's announcement reaches the console, also where a kernel
line cut it in two (`session.backdoor_announced`). CI runs it in the
records suite of `distro-e2e.yml`.

### The refusal of Arch

Arch is in the image table, but the family table does not admit it yet, so
NAILS refuses it. `refusal.nix` proves the refusal on each Arch image of the
table, as one host driver per image (`<name>-refusal`). On
the stock image, with the binary shared in and a hidden root set up as in the
smoke scenario, it asserts that:

- `check` fails its `platform` row with the family table's reason (exit 4) and
  leaves the hidden root holding what it held;
- `check` names the security modules the kernel runs in its `lsm-status` row.
  On Arch, where SELinux does not run, the row passes. Where SELinux runs,
  which it does on no refused image now, NAILS gives its copies in `/run` the
  label of the system's programs, and the loaded policy, asked through
  selinuxfs, starts the units systemd starts from them in
  `unconfined_service_t`; the disk guard is off in this configuration. So the
  row warns that SELinux is permissive exactly where the kernel says so, and
  passes, naming that domain, where it enforces: none of the facts it reads
  there (the mode, `/etc/selinux/config`, the context of the `nails` process,
  the policy's answers) failed to read or failed its rule;
- `activate` exits 8 before it writes a byte or a timestamp to the hidden root.
  It starts no session (no next root mounted, no `/run/overlay-runtime`, no
  soft-reboot drop-in or job, the same boot), and the top two levels of `/run`
  keep the same entries, apart from `/run/nextroot`, `/run/udev` and
  `/run/credentials`, which the listing skips;
- nothing on the decoy's disk filesystems or in its persistent journal names
  the refused run; a planted trace is the positive control.

The decoy disk is judged inside the guest, because the Arch images keep their
root on btrfs compressed with zstd: debugfs and sleuthkit, which the disk-image
helpers use, read ext4, and a raw scan misses what a compressed extent holds.
The scenario compares the live entries of the mounted disk filesystems before
and after the refused commands and searches the journal entries written
meanwhile. It lists the filesystem types in `DISK_FILESYSTEMS` of
`distro_checks.py` (btrfs, ext2 to ext4, f2fs, vfat and xfs) and skips a mount
of any other type, so an image with another disk filesystem needs it added
there. It does not look at an ESP that systemd mounts on demand, as on
arch-boxes, at swap (arch-boxes swaps to a file on the decoy disk) or at deleted
data, such as old names that btrfs's copy-on-write metadata can keep. Admitting
a family makes its scenario fail, so the commit that admits a family takes it
out of the scenario. With no refused family left, the refusal suite of
`distro-e2e.yml` has nothing to run and fails its plan, so the commit that
takes the last family out takes the suite out of the run as well.

Like the probes (`probe.nix`), it needs KVM. CI runs it in the refusal suite of
`distro-e2e.yml`. By hand, the driver keeps the VM state in `TMPDIR`; point it
at a directory on disk:

```sh
nix build .#legacyPackages.x86_64-linux.e2e-distro.arch-boxes-refusal -o arch-boxes-refusal
mkdir -p /var/tmp/r
TMPDIR=/var/tmp/r XDG_RUNTIME_DIR=/var/tmp/r ./arch-boxes-refusal/bin/test-driver
```

### The admission gate of Fedora

Fedora was admitted in one commit with its CI matrix entry, once its admission
gate passed on Fedora 44 and 45. The drivers of that gate are in
`fedora-gate.nix`, one set per pinned Fedora image, and run in the staged
suite of `distro-e2e.yml`, which only a dispatch selects. Each is a
host driver that writes what it found into the directory `NAILS_GATE_OUT`
names (the working directory when it is unset).

`<image>-rpms` resolves the packages that one `dnf install` of tuned,
firewalld and ABRT needs on the stock image, which the gate scenarios install
on the decoy offline, since their VMs have no network. Only the image's own
package manager knows what it holds, so the driver boots the image with the
guest's network on and has its dnf download that install's transaction from
the release's own repository alone, which does not change once the release is
out, with weak dependencies left out and every package's signature checked
against the release key. It writes `<image>-rpms.json`: which of the three the
image holds already, and the name, NEVRA, SHA-256, size and repository path of
every package dnf chose (`py/fedora_rpms.py`). It fails when a package's
signature does not check out or its location is not in the release
repository.

`python3 -m ci.e2e.rpm_closure lock <image>-rpms.json`, on a networked host,
fetches every package again and writes `rpms/<image>.json`, the lock the gate
fetches the closure from, only when each file is the one the image's dnf saw;
`check` keeps every committed lock to the image file `images.json` pins.

`<image>-gate`, defined once the image has a lock, is the gate scenario
(`py/fedora_gate.py`, its reading of the kernel log and of auditd's log in
`py/selinux_gate.py`). It boots the image with SELinux enforcing, with the
release binary and the locked closure shared in, and runs every `nails`
command in a login session of the
operator's own, through the login PAM stack, whose pam_selinux gives the user
`unconfined_t` (checked with `id -Z`); the harness's own shell runs as a
service, in the domain the gate records (`unconfined_service_t`). In one QEMU
process it runs a power cycle, the reference of the login records; the
decoy's checks (the stock journal and the running auditd refused, then the
journal volatile and auditd off by `systemctl disable`, `systemctl mask` and
`auditctl --signal stop`; tuned, firewalld and ABRT installed from the closure
with every repository disabled and started, then the documented fixes; the
locate database; lsm-status, enforcing and after `setenforce 0`; check clean;
a failed console login, which btmp must record); a plain soft-reboot; a
second power cycle, so that the first entry starts from a cold boot as an
operator's does, whose changes on the decoy disk are a control too; a session
ended with `deactivate`; a package the decoy removes after that session; a
second session as a user through sudo with the fresh-home persona and the
sleep guard on (`block`), ended with the emergency; and a last plain
soft-reboot. Each session ends with a power-off: QEMU pauses, and its reset
boots the same disk cold (`py/power_off.py`). The hidden volume is a disk of
its own, backed by a file on the driver's host, so every boot finds it again.
Before each entry the operator logs in on the decoy's console (tty4), as an
operator does before activating.
In each session it asserts SELinux enforcing, the labels of `/`, `/home` and
`/var`, the type a copied-up and a new file take, NAILS's processes outside
`init_t` (the watcher's, and the sleep guard's in the second session), the
overlay feature options, the canaries in their uppers, the failed units (a
zram setup unit only as the decoy's own run, with the invocation it had before
the entry, which failed as the switch stopped it), no swap on a zram device
with zram-generator masked in the hidden root, a marker in a unit whose
memory the gate asks the kernel to reclaim found on no zram device (the
session has no swap to move the marker to, and in the gate's runs that request
failed, so the check that no swap is on a zram device is the one that
decides), a login and a failed login that the session's own wtmp and btmp
record, a `security.selinux` round trip on the hidden volume, and a disk attached in
the session read-only by the disk guard's udev rule, which records it: the
watcher's sweep, the rule's fallback, runs once an hour in the gate's
sessions, so it cannot set the disk read-only in the rule's place. The first
session also plants the rehearsal, whose scan it must refuse. The second
leaves zram0 set up with a swap area out of use and the marker on it, as a
stop whose reset failed leaves a device, which the power-off clears. After
each session's power-off and the cold boot it asserts SELinux enforcing; the
plain decoy root; the session's file in `/run` and NAILS's runtime folder
gone; the attached disk writable again; none of the session's files on the
decoy; the SELinux booleans as they were; the failed units: none of NAILS's,
none the hidden root masks, and no other but one the first plain soft-reboot
left failed, a zram setup unit never; the zram devices, their swap and
zram-generator's units as at the cold boot, with the session's marker on none
of them; and the login and boot records changed only by the boot a power
cycle adds, with no record of a login or a failed login made in the session:
wtmp keeps the operator's console login, dated before the entry, and
lastlog2, where the release keeps it (Fedora 45), the operator's last login
before the entry, since pam_lastlog2 keeps one row a user and writes one at
each of the operator's commands too, with no row dated inside the session.
In the boot after the first session the rehearsal's scan must find nothing
and name the btrfs root, which compresses, as not checked. Across each
session, its power-off and the cold boot, the decoy's disk mounts must change
only where a plain soft-reboot or a plain power cycle changes them, read at
every depth, a btrfs subvolume nested in a mount without a mount of its own
included, through a bind of the same filesystem and into no other filesystem
mounted below them: every file and folder whose contents or inode, its labels
among its extended attributes, changed since right before the entry, held
against those that changed across the plain soft-reboots and the cold power
cycle before the first entry, the login record files aside, with exactly the
`-journal`, `-wal` and `-shm` files SQLite makes beside the two that are its
databases (`lastlog2.db` and `wtmp.db`; `wtmp`, `btmp` and `lastlog` have
none) and the folders those come and go in (any other file there, another
sibling of a record file included, is compared), and a unit's private
temporary folder counted by its unit, since each start of the unit names a
new one; and every name on them right before the entry that is gone after the
cold boot, held against the names those controls took away, since a file
deleted shows only in its folder's times, which a plain soft-reboot or a
power cycle may change too. A control counts for a session only where it
started in the same update state as the session's entry, as systemd judges
`ConditionNeedsUpdate=` for `/etc` and `/var`: a start of PID 1 that brings
them up to date with `/usr`, the cold boot after a session among them,
changes the linker cache, the system users and the journal's catalog, which a
start from a state with no update pending does not. A path the decoy's own
stop or start changes therefore shows nothing of a session. A change a run of
one of the decoy's own timers made in the cold boot after a session counts as
the decoy's too, but only when that run, as the decoy's PID 1 reports it, was
started by its timer and has ended, the path's inode changed while it ran, its
contents last changed before the entry or while it ran, and either the unit
changes the same path again when the gate starts it once
more by hand, while nothing changes that path in the 30 seconds before that
start or in as long after it as the start took, 30 seconds at least, or the
path is the stamp of the run's persistent timer, dated at its trigger: a
daily timer of the image's that came due while the session ran catches up
right after the cold boot, as it would after any boot. A change of a timer's
run in only one of the controls does not widen what a session may change. A
timer the gate adds before the first entry, set to catch up at the next start
of PID 1, is the positive control: its write after the first session's cold
boot must count as its run's. Contents the session changed that a later run
only touched are not explained and still fail the check. The partitions of
the decoy's disk that no filesystem is mounted from, no swap is on and nothing
holds (a BIOS boot partition, an ESP left behind its automount point) must
hold the same bytes after each session's cold boot as right before its entry,
and at least one must be read so: every image of the gate has a BIOS boot
partition. Every file of a FAT filesystem mounted from the decoy's disk (an
ESP) must hold the same bytes, and no file or folder of it may come or go, as
FAT keeps a file's time to two seconds and no inode change time; one mounted
on one side of the session only fails too, and at least one must be compared.
And no login or boot record file may shrink or go, as such a file only grows,
SQLite's `-journal`, `-wal` and `-shm` files beside its two databases aside,
which come and go as it writes; the records checks judge what is in them. The
gate reads the names three times before it counts them as not read, which
fails the comparison. Of a hidden session the gate reads the kernel log up to
the session's leave marker, right before it asks for the power-off, and no
further: the power-off clears that log before the gate could read past the
marker, and its records never reach the decoy disk. So a denial or a lost
record logged from the leave marker on, the session's end and its power-off
included, is not judged, and the assertions on that marker's phase see only
what was logged up to it. In this driver, once auditd is off, the gate masks
`audit-rules.service`, which loads the image's rules at every start and with
them one that keeps every process from being audited, and has the kernel
record every program run from below `/run`, with the domain it runs in, and
apart from those every program run from a file labelled as runtime data
(`var_run_t`, `init_var_run_t`, `tmpfs_t`), the label a copy of NAILS in
`/run` has where nothing labels it as a program. Each step the
run has NAILS's copies run must be among them (the watcher, the sleep guard,
the last step of each entry and the disk guard, which no process listing
catches), none in `init_t` and none, run or refused, from a
copy labelled as runtime data, and a program the gate runs from such a file
in each root must be recorded as one. Every
AVC denial and SELinux error is counted from the boot before NAILS ran, from
the kernel log and, while auditd runs on the stock decoy, from auditd's log,
by the wall clock of the markers: a denial is new when a NAILS process or
path has it, or when the reference boot, the decoy prepared and its first
plain soft-reboot, did not log its signature (each run of check aside), a
race of the image's own aside. The start of a boot, before the gate's first
marker in it, is judged so too where the boot is the decoy's cold boot after a
session. In a boot before the first entry it is judged for NAILS's own denials
only. The audit serial numbers of the boot from the gate's first marker on,
once it lifted printk's rate limit, must leave no gap between the two logs,
and no phase from that marker on may hold the kernel's notice of a lost
record; what the boot's start lost before it is recorded. Each assertion is
recorded with its outcome and the run goes on where it can; the driver writes
`<image>-gate.json`, `<image>-gate.kmsg.txt` and a copy of auditd's log,
`<image>-gate.audit.log`, and fails at its end when one does not hold. Where
an assertion depends on code that is not in the build yet, its record names
what it needs.

`<image>-gate-noda` runs the same scenario with the policy's dontaudit rules
off (`semodule -DB` before the reference boot), so that the denials those
rules keep out of the log are counted too: a new denial of a NAILS process or
path fails it, as in the gate, while the quiet denials of other programs,
which show without those rules, are recorded. It keeps the image's audit
rules, as every denial would bring its system call's records with it. It writes
`<image>-gate-noda.json` and `<image>-gate-noda.kmsg.txt`. Every run of the
gate makes room for 8192 audit records in the kernel's queue
(`auditctl -b 8192`): with the kernel's 64, this variant lost records at the
switches. It also has the kernel print only its warnings and worse to the
console, from the start of the boot it counts from (`/etc/sysctl.d`): a
kernel line printed in the middle of the backdoor's announcement on the
serial console split it, and the driver, waiting for that line after a
soft-reboot, did not see it. The test driver carries what a guest command
prints over the guest's console, and once a read of the kernel log reached
the gate with bytes missing from its middle, which the driver's base64 decoded
without an error: the gate's copy lacked 17 records that the decoy's journal
held. So the gate reads the kernel log in parts of at most 200 records, each
ending with their number and their SHA-256, reads a part that does not reach
it whole again, up to five times, and fails the run when one never does; the
output of every other guest command it keeps ends with its SHA-256 too, and
one that does not reach it whole fails the run, but for the reads of the
decoy's journal and of auditd's log, the largest, which are read again first
as a part of the kernel log is. From the boot it counts from
on, the kernel's log buffer holds 16 MiB (`log_buf_len=16M`, which the gate
checks on the kernel command line of each power cycle it starts, though not
of the cold boot after a session) instead of the 256 KiB of
Fedora's kernel, so that a part read again is still there: one switch of this
variant logs about 100 KB of text.

`<image>-btrfs` plants the btrfs scan controls on the stock image, made
amnesic first as NAILS requires (journal volatile, auditd off, the run
stopped when auditd still runs)
(`py/btrfs_controls.py`, with the reads of `py/btrfs_scan.py`): a file kept
plain (its folder's compression property `none`), a compressed one (property
`zstd`, a poison of one short unit repeated) and a compressed one written,
kept through a few commits and deleted with discard off. The read of the live
tree through the decoy's own kernel, from a read-only bind, must find the
first two and not the third. The disk is then imaged whole with the guest
paused right after the deletion, and on that image the raw scan must find the
plain one and not the compressed one, which proves the file is stored
compressed; the read of the newest root with `btrfs restore` must find the
compressed one, which shows it decompresses what the decoy's kernel wrote,
and not the deleted one, which shows the deletion reached the disk; and a
read of the older roots of the tree (`btrfs-find-root`, then
`btrfs restore -t` of up to 64 of them, the newest left out) must find the
deleted one at its path, with its contents. A fourth file, deleted with the
image's own `discard=async`, is recorded only, and so is a second image, taken
at the guest's power-off as the oracle images driver takes its images: which
older roots keep each deleted file's path and contents, and the first bytes
each image holds at their extents. It writes `<image>-btrfs.json` and fails when
one of the assertions does not hold. No NAILS runs in it.

By hand on a KVM host, as the refusal's:

```sh
nix build .#legacyPackages.x86_64-linux.e2e-distro.fedora-44-rpms -o fedora-44-rpms
mkdir -p /var/tmp/g/out
TMPDIR=/var/tmp/g XDG_RUNTIME_DIR=/var/tmp/g NAILS_GATE_OUT=/var/tmp/g/out \
  ./fedora-44-rpms/bin/test-driver
```

### The admission gate of Arch

Arch is admitted in one commit with its CI matrix entry, once its admission
gate passes. The drivers that gate runs before that commit are in
`arch-gate.nix`, one set per Arch image its `expectations` name (arch-boxes
alone today), and run in the staged suite of `distro-e2e.yml`, beside the
smoke and records scenarios of arch-boxes. Each is a host driver that writes
what it found into the directory `NAILS_GATE_OUT` names.

`<image>-gate` is the Fedora gate's scenario run on Arch (`py/arch_gate.py`,
which builds on `py/fedora_gate.py`), with a test-only build that admits Arch
(`lib/admitted.nix`): the same power cycles, plain soft-reboots and sessions
in one QEMU process, each session ended by a power-off and a cold boot of the
same disk, the same reading of the kernel log, the same login and boot record
judgments (wtmp, btmp and lastlog2, which Arch keeps through `pam_lastlog2`),
and the decoy disk held against the plain soft-reboots and the plain power
cycle. What it does otherwise follows from Arch:

- before the decoy is prepared, check on the stock image must refuse its
  swap file and its persistent journal, and warn of a lid that suspends and
  of freed memory that is not zeroed; the decoy is then prepared as
  [the decoy requirements](../../docs/decoy-requirements.md) ask of any decoy
  (every swap line of the fstab `noauto` and the swap off, `init_on_free=1`
  through GRUB, which the next boot's command line must show, with the
  Fedora gate's `log_buf_len`, which every power cycle checks, the lid locking
  the screen, the journal made volatile after check refused it, then the core
  dumps discarded after check warned of them, a warning the journal's refusal
  hid in the same row), and check must refuse nothing and warn only of what
  the harness and the VM bring and, from fstab-policy, of exactly what the
  hidden session does with the image's own filesystems (its swap line masked,
  the ESP at `/efi` bound read-only and masked, `/var/lib/machines` masked)
  with no other note or warning in that row;
- no mandatory access control runs: in every root the kernel's list of
  security modules (`/sys/kernel/security/lsm`) holds neither SELinux nor
  AppArmor and is the first boot's, no selinuxfs exists, and `lsm-status`
  must pass and name each module. The decoy's boot after each session must
  show the module list, the lockdown mode and Yama's ptrace scope as they
  were before the entry. In place of the denials, the kernel log of every
  boot is judged whole as far as the gate reads it, a hidden session's up to
  its leave marker as in the Fedora gate: no record lost, every marker in it,
  no gap in the audit serial numbers and no notice of a suppressed record
  from the gate's first marker on;
- auditd is installed but off on arch-boxes: check must name no auditd;
  locate-database is judged where the image has a locate;
- the hidden volume is LUKS on a disk of its own, as the image ships
  cryptsetup;
- the drift control is a package the gate builds in RAM and installs with
  pacman (no signature checked, as the image's keyring is never set up): on
  the decoy before the reference boot, then a newer version in the first
  session, then a newer one again on the decoy, so that hidden sessions list
  it twice; check must warn of it with pacman's fix and the second entry show
  the advisory with that fix. pacman's hook leaves `/etc` and `/var` out of
  date with `/usr` after each transaction, and the next start of PID 1 runs
  the units that bring them up to date: the reference boot runs them for the
  first version, and the gate runs them by hand after the third, before the
  second entry. The gate reads the state as systemd judges it: out of date
  right after the first and the third install, the positive control of that
  reading, and up to date after the reference boot and after the run by hand.
  Each control (a plain soft-reboot or the plain power cycle) and each entry
  records its own state, and a control counts for a session only where the
  two match, as the cold boot after a session would run a pending update too;
- the zram checks run only where the cold boot set up zram or the image
  ships zram-generator. arch-boxes does neither, so they do not run there;
  each session must run no swap on a disk instead;
- NAILS's processes in each session must run as root from its copy in RAM,
  as `/proc/<pid>/exe` shows, and no process may run a program of NAILS's
  (`nails`, `control`, or one below `/run/overlay-runtime` or the hidden
  volume, a program deleted since it started judged by its path) from
  anywhere else, as the program of every process shows; each session writes
  a file on `/efi`, which the hidden session masks and binds read-only, and
  after the session's power-off that file must not be on the decoy;
- the guest runs the driver's Python from the Nix store the harness mounts,
  to read the kernel log and to drive the failed console logins, so the gate
  does not depend on a Python in the image (the run records whether the
  image has one).

It writes `<image>-gate.json`, `<image>-gate.raw.json` and
`<image>-gate.kmsg.txt`, and fails at its end when an assertion does not hold.
Of the decoy disk it compares what is mounted from it by the names, times and
inodes of its files and folders, with the btrfs subvolumes nested in the root
without a mount of their own (`/var/lib/portables`, `/var/lib/machines` and
`/swap` on arch-boxes), the files of its FAT filesystems by their contents
too, and its partitions that nothing mounts byte for byte. On arch-boxes the
first are the btrfs root and the ESP at `/efi`, and the last the BIOS boot
partition. The ESP is mounted by gpt-auto's `efi.automount`, which a start's
dbus-broker triggers and which lets it go after 120 idle seconds
(`TimeoutIdleSec=`), so the gate looks up each automount point of the decoy's
disks right before it reads them, before the entry and after the session's
cold boot, and each must have a filesystem of the same type mounted after the
cold boot as before the entry. It compares the type alone, not which
filesystem it is.
A mount whose device the gate cannot read fails the comparison, and a timer's
run by hand whose listing could not read one explains no change. Of the mounted ESP no
comparison reads the boot sectors, the FAT tables, the FSInfo sector, the
free clusters, the entries of deleted files, the files' attributes, or the
times of `/efi` itself, which a FAT root does not keep.

`<image>-btrfs` runs the btrfs scan controls of the Fedora gate on the stock
image, for an image whose root is btrfs. On arch-boxes the controls' folder is
on the root, the top level of the filesystem, so discard is turned off on `/`.

What the gate leaves to the admission:

- it runs on arch-boxes alone, which boots SeaBIOS and GRUB with a swap file.
  So UEFI and systemd-boot are not covered, and neither is the zram swap the
  zram checks would judge.
- the archinstall image (`arch-install` in `images.json`) is pinned and
  boots UEFI with systemd-boot, which its drivers would get with OVMF as any
  VM of it does (its `firmware` is `uefi`), its ESP at `/boot`, and swaps on
  zram. A row in `expectations` alone does not bring it into the gate:
  `arch_gate.py` sets `init_on_free=1` and `log_buf_len` through GRUB
  (`PREPARE_DECOY`) and expects the stock swap file refused
  (`STOCK_VERDICTS`). Its gate needs those arguments in its loader entries
  instead, stock verdicts of its own, and the `fstabPolicy` its own layout
  gives. systemd-boot's `loader/random-seed` on its ESP is rewritten at
  each start, so the comparison of the ESP's files will need an excuse for
  that file, held to the plain soft-reboots and the plain power cycle as the
  other paths are.
- the oracle nightly's records scan does not run on arch-boxes, as it plants
  a Fedora decoy's record controls, and no oracle runs on the archinstall
  image.
- no desktop session runs in the gate, as arch-boxes is a console image, and
  the tests with one (`lib/graphical-vm-config.nix`) boot NixOS alone.
- fstab-policy masks `/var/lib/machines` in the hidden session, so no session
  of the gate uses it.
- the comparison of the decoy disk excuses a path that a plain soft-reboot
  or the plain power cycle changes whatever its new contents: on arch-boxes
  the journal's
  `system.journal`, the random seed, the clock file of timesyncd, the
  keystore of tpm2-tss and `/var/tmp`; on Fedora, whose plain soft-reboots
  change about 70 paths on Fedora 44 and 30 on Fedora 45, among them
  `resolv.conf`, tuned's profile files, root's `.bashrc`, NetworkManager's
  state and chrony's drift. And it leaves
  the login and boot record files to the records checks, which read the
  records in them, while the comparison only holds each such file to
  growing.

### Running and CI

The tier needs KVM, so it is a VM tier, not a container one. A hosted
`ubuntu-26.04` runner exposes `/dev/kvm`; a self-hosted KVM runner is selected by
passing its label list. `.github/workflows/distro-e2e.yml` runs it in five
suites: `smoke`, `records` and `refusal`, which run together as `all`, `probe`
and `staged`. The CI matrix is planned by `python3 -m ci.e2e distro-plan`: the
smoke shards are kept at or below eight parallel jobs (distributions times their
shards), and each records scenario, refusal, probe and staged driver is a job of
its own that builds its driver and runs `bin/test-driver` on the runner. Each
staged scenario, the smoke or records scenario of an image staged for its
family's admission run with a test-only build that admits the family, is a job
of its own too, built in the sandbox as a smoke scenario is; only a dispatch
runs the staged suite. The nightly runs
run `all`. On a pull request, a push runs the records and refusal suites when
the change touches what the tier is built from, and `all` when the pull request
carries the `distro-e2e` label, and adding the label runs `all` at once. A
dispatch takes the suite and the runner as inputs. The records and refusal jobs
gate: the workflow's `distro-result` fails when one of them fails. The smoke
and staged scenarios, the staged drivers and the probes are informational
([details](../../docs/ci.md#the-vm-tests-distro-e2eyml)). The NixOS suite in
`e2e.yml` is unchanged and stays NixOS-only.

Build one scenario directly:

```sh
nix build -L .#legacyPackages.x86_64-linux.e2e-distro.debian-13-smoke
```

### Moving to newer images

The images are those of the pinned `nix-vm-test` revision. To move forward,
update that input (`nix flake update nix-vm-test`), check that every
`distro`/`image` pair in `images.json` still exists upstream (the `buildVmTest`
assertion names any that do not), and build the scenarios on a KVM host. A
newer image can fix a known failure, which fails the scenario until the entry's
`knownFailedUnits` is narrowed. An
attribute name containing a dot must be quoted on the command line, e.g.
`.#legacyPackages.x86_64-linux.e2e-distro."ubuntu-24.04-smoke"`.

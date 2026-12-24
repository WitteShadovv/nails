# Architecture overview

This is a map of how NAILS is put together: why the session takes the whole
root, the crates, the seam that keeps host-specific behaviour in one place, and
the runtime layers an activation runs through. It is an orientation document,
not a specification — the code is authoritative where it disagrees with this
page.

## Why one overlay over the whole root

The earlier live-overlay design overlaid the running decoy directory by
directory (`/etc`, `/home`, `/var` and others). The decoy kept running across
activation, so every process that existed before had to be found and restarted
or killed, journald had to be moved onto the overlay and the display manager
restarted. A writer the scan missed, such as a service in its own mount
namespace with binds onto the decoy filesystem, or a periodic writer that held
no file open during the scan, went on writing to the decoy, and nothing
reported it. No per-distribution heuristic closes that class of leak.

Overlays taken at boot (`overlayroot`, `systemd.volatile=overlay`, dracut's
overlay modules, Kicksecure's `grub-live`) need no such heuristics, but they
need a full reboot, keep the upper in RAM by default and leave an enabler on the
decoy: a package, a configuration file, a boot entry or a kernel command-line
flag. Such an enabler is evidence of a hidden mode in itself (see the
[invariant](threat-model.md#invariant)).

A soft-reboot into `/run/nextroot` (systemd 254 or newer) avoids both. NAILS
builds the overlay at runtime from the hidden volume, its upper stays on the
hidden volume, and nothing is installed on the decoy. systemd then stops all of
userspace, switches root into the overlay and starts a fresh userspace there:
every process of the hidden session starts inside the overlay, so there is
nothing to find, restart or kill, and whatever it writes through the decoy's
mounted filesystems lands in an upper on the hidden volume. Writes that go
around the mount layer (a device node, SCSI or NVMe commands, a new mount of a
decoy partition, EFI variables) meet the
[write fence](threat-model.md#the-write-fence): for the whole session the
decoy's disks are read-only in the kernel and closed to every process. What it
does not cover is listed there and under the
[residual channels](threat-model.md#residual-channels). The
kernel, its modules, the device-mapper mappings and `/run` survive the switch.
There is no way back into the decoy's kernel: every session ends in a
power-off, and the decoy boots afresh at the next power-on.

Each decoy filesystem below the overlay is also mounted read-only, a second layer
under the overlay's copy-up. The overlay already writes nothing to a lower — every
change copies up into the upper on the hidden volume — but NAILS binds the lower
read-only before it becomes the overlay's lower layer, so that is a property of the
mount and not only of the overlay: a write that reached the lower directly is
refused by the kernel, and the decoy's files keep their access times, because a
read-only mount updates no atime. The carried decoy filesystems and the boot
filesystems (the ESP) come in read-only for the same reason; only the upper on the
hidden volume is writable.

The price:

- Activation logs the user out, because the desktop itself runs inside the
  overlay, and every ending of the session is a power-off.
- Kernel and service-manager state is not reset at the entry: the boot ID, the
  uptime, the kernel ring buffer, the network state and, on systemd 256 and
  newer, the soft-reboot counter carry over from the decoy into the hidden
  session. The power-off that ends the session ends all of it, so none of it
  reaches the decoy's next boot.
- The hidden systemd would mount every other filesystem in the decoy's fstab
  directly and read-write, so the
  [fstab policy](configuration.md#what-the-session-covers) decides for each one
  before the switch.
- The policy covers only the filesystems the decoy knows about. A disk the
  hidden session mounts itself, the decoy's own block device mounted again
  included, is a real disk outside every overlay. NAILS alerts on a read-write
  mount of one, and `session_mounts.read_only` makes the disks the session does
  not use read-only (see
  [disks mounted during the session](configuration.md#disks-mounted-during-the-session)).
- A next root whose init does not resolve can freeze PID 1, and a populated
  `/run/nextroot` would turn a later plain `reboot` into a soft-reboot into it.
  NAILS checks the init the way PID 1 will before every switch, and detaches a
  next root it did not finish.
- A host whose systemd is older than 254 cannot soft-reboot and is refused.

The `soft-reboot-mechanics` VM test pins this kernel and systemd behaviour
independently of the `nails` code, and the session tests run the same steps
through `nails`. What a virtual machine cannot show (graphics, Wi-Fi and the
time to the login screen on real hardware, TPM-sealed decoy roots, GRUB) is
listed under
[what has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware).

## Crates

NAILS is a Cargo workspace with a deliberately thin binary, five library crates
split along the session's boundaries, and the leaf modules below them. Each crate depends only on the crates
below it in this list. The edges between them, as the manifests declare them
and `nails-core/tests/crate_graph.rs` pins them:

```mermaid
flowchart TD
    cli[nails-cli] --> core[nails-core]
    cli --> api[nails-api]
    core --> forensics[nails-forensics]
    core --> session[nails-session]
    core --> platform[nails-platform]
    core --> base[nails-base]
    core --> api
    forensics --> platform
    forensics --> base
    session --> platform
    session --> base
    platform --> base
    base --> sys[nails-sys]
    base --> api
    core --> sys
    forensics --> sys
    init[nails-init] --> fence[nails-fence]
    enter[nails-enter] --> fence
    enter --> sys
    kexec[nails-kexec] --> enter
    kexec --> fence
    kexec --> core
    kexec --> sys
```

- **`nails-cli`** parses arguments, renders human and JSON output, prompts, and
  turns results into the documented exit codes. It contains no activation logic:
  it builds a request, hands it to the library, and formats what comes back.
- **`nails-core`** ties the areas together: the manager (enter, leave,
  recover, discard), the settings writer behind `config set`, the pre-flight
  registry and the checks that need several areas, and `status`. It re-exports every module of the crates below
  under its own name (`nails_core::config`, `nails_core::verify`, …), so the
  CLI talks to one library.
- **`nails-forensics`** looks for traces and never makes or removes them:
  `verify` (live and offline, the examiner's view, the drift scanners), the
  read-only raw-device and tree readers, the residue catalog and its check, and
  `rehearse`.
- **`nails-session`** is the configuration-aware half of the whole-root
  session: the entry, the fstab policy, the hidden NixOS build, the end of a
  session,
  the session's checks and the probes `status` uses, the persona, and the
  session's runtime units (the RAM copy reader, the backend watcher and the
  sleep guard).
- **`nails-platform`** holds everything host-specific: detection, the
  `Platform` backends, the NixOS configuration layer and its checks, the NixOS
  builder and the backend chain resolver.
- **`nails-base`** is the foundation every library crate reads: the error type,
  the `Filesystem` and process seams (with the host-command resolver),
  configuration (with the edit of `nails.toml` that keeps its comments), state, the artifact registry, the attach gate (with the
  judge of whether the hidden root lives on the decoy's own storage), logging,
  output, notifications and the pre-flight framework. It also holds the
  `/etc/fstab` and `/etc/crypttab` parsers, the readers of the dpkg, pacman
  and rpm package databases, the walk of the block-device stack under a
  filesystem (read from sysfs) and the list of words that give hidden storage
  away in a name, and what a session of an older release leaves in `/run`
  (`old_session`).
- **`nails-sys`** holds the leaf modules the kexec entry shares with the
  library crates: the mountinfo parser, the rule for opening a file without
  updating its access time, the lookups that never fire an automount and those
  that stay inside another root, the loop driver's record, the shell kill
  through pidfds, the crash stores and the bounded tool runner. It depends on `rustix`, `libc`, `serde` and `serde_json`
  only, and `nails-sys/tests/boundary.rs` keeps it so.
- **`nails-api`** holds the machine-readable contract the CLI writes under
  `--json` — the envelope, the error body, the exit codes, the result payloads
  and the progress-event stream — as types that depend on `serde` alone and on
  no NAILS crate, so a window or another consumer can link the wire shapes
  without the tool. `nails-base` reaches it for the event types its progress
  reporter adapts into; `nails-core` and `nails-cli` reach it for the rest.
- **`nails-fence`**, **`nails-init`**, **`nails-enter`** and **`nails-kexec`**
  are an unreleased preview of a kexec entry: no release contains them and the
  `nails` binary links none of them. `nails-fence` holds the kernel interfaces the
  entry needs (device-mapper, block and bpf calls, the device program, the
  hidden kernel's command line, the hardware clock's reading and the
  configuration format), with `rustix`
  and `libc` as its only dependencies. `nails-init` is the PID 1 of the RAM
  disk the entry boots; of the NAILS crates it depends on `nails-fence`
  alone, and beside it only on `rustix` and `libc`. `nails-enter` is the
  entry's decoy side: the copies in RAM, the kernel and its modules, the RAM
  disk, the close and the load. It reaches `nails-fence` and the leaf modules
  of `nails-sys`, and beside them `rustix`, `libc` and `serde_json`.
  `nails-core/tests/core_crate_rules.rs` keeps these three small: their
  dependencies, their `unsafe` code, their code-line budgets and the shapes
  their code may not use. `nails-kexec` is the development binary with the
  verbs (`activate`, `deactivate`, `emergency`) and the order of `activate`;
  it adds the checks of `nails-core` that it keeps, and the same test file
  pins its refusal identifiers.

The logic lives in the libraries rather than in the binary, so the whole
threat-relevant surface can be tested without going through the binary or a
terminal, and each behaviour is defined once for every command. The crates
follow the session's areas so that one area cannot reach into another: besides
the graph test, `nails-forensics/tests/boundary.rs` keeps verification away
from the code that enters or ends a session, and
`nails-sys/tests/boundary.rs` fails when the leaf modules gain a dependency.

## The platform seam

Every host-specific decision is made in one module, `platform` (in
`nails-platform`), so the rest of
the code never branches on "is this NixOS?" directly.

1. **Detection.** `platform::detect` reads `/etc/os-release`,
   `/run/current-system`, `/run/ostree-booted` and PID 1 once, producing a
   `HostProfile`.
2. **Selection.** A single function maps that profile to a backend implementing
   the `Platform` trait:
   - `NixOsPlatform` — the first-class backend, with a declarative config layer
     that builds the hidden system into the next root's store.
   - `FhsPlatform` — the backend for Debian-family and Fedora hosts: Debian 13
     and newer, Ubuntu 24.04 and newer, provisionally derivatives whose
     `ID_LIKE` names `debian` or `ubuntu`, Fedora 44 and newer, and its
     derivatives Nobara and Ultramarine from release 44 on. A host whose
     `ID_LIKE` names `fedora`, `rhel`, `centos` or `arch`, anywhere in the
     list, and that the support table does not name is refused instead. The
     hidden configuration is whatever the upper's `/etc` holds.
     (A Debian 12 host is refused by the support table; its systemd could not
     soft-reboot either.) The support table also lists
     the releases NAILS targets. Its automated VM tests cover Debian 13,
     Ubuntu 24.04, Ubuntu 26.04 and the Cloud edition of Fedora 44 and 45, on
     which a Fedora host is tested; any other Fedora edition, or none, warns.
     Ubuntu 26.04 carries a warning for a known
     upstream issue. The tests expect its chrony half, a failed chrony in the
     hidden session; its printing (CUPS) half is checked
     by hand, as their image has no CUPS. Any other release it admits carries a
     warning in its `HostProfile`, which `init` and the `platform` pre-flight
     check report.
   - `UnsupportedPlatform` — refuses every other host with a typed error:
     ostree and image-based hosts, non-systemd init, Arch and unknown
     distributions. For those hosts the refusal *is* the behaviour. Arch is a
     row of the support table that is not admitted yet.
3. **Policy.** The trait collects the host-specific decisions: where host tools
   live (`host_command_dirs`) and which declarative build target activation and
   `check` use (`discover_build_target`). `verify` picks its read-only drift
   scanners from the detected platform kind.

The declarative part of a host is expressed through a separate `ConfigLayer`.
NixOS supplies one (`NixOsConfigLayer`), whose hidden system is built into the
next root's store; FHS hosts and any `--overlay-only` run have no layer, so the
build step is skipped and the session enters with the decoy's own system plus
the hidden `/etc`.

Adding a new distribution means adding a `Platform` backend (and, if it is
declarative, a `ConfigLayer`); nothing else in the codebase needs to learn about
it.

## Runtime layers

An activation moves through these layers; each names its modules and crates:

- **Configuration** (`config`, `nails-base`) loads strict TOML (`nails.toml`), layers CLI
  overrides on top, and derives the hidden-volume root from the binary location
  when it is not set. See the [configuration reference](configuration.md).
- **State machine** (`state`, `nails-base`) models the recorded state as a type-safe enum
  (`Inactive`, `Active`, `Degraded`) with only the legal transitions
  expressible, persisted to `state.json`. Because a soft-reboot keeps the boot
  ID, the live session (hidden root, entry under way, interrupted entry, plain
  decoy) is read from the mount table and the session plan
  (`session::probe`), not from the state file. Contradictory states cannot be
  represented, and a change to the variants is a change to the on-disk format.
- **Pre-flight** (the framework in `nails-base`, the registry and most checks
  in `nails-core`, `session::checks` in `nails-session`) runs a registry of
  trait-based checks — systemd version and the soft-reboot units, the decoy
  root, the fstab policy, backend readiness, overlay-filesystem capability,
  space, the amnesic-decoy guard, and more — before anything is mounted, and
  fails closed.
- **Verification** (`verify`, `nails-forensics`) scans for known residue, live or offline against
  a decoy image.

## Testing without root

Filesystem and process effects are reached through the `Filesystem` and process
traits, with mock implementations used in tests. This lets almost the entire
library be unit-tested without root or a real mount. End-to-end behaviour that
genuinely needs a booted system — real soft-reboots, the hidden NixOS system,
the fstab policy, forensic residue — is covered by the NixOS VM tests under
`nix/e2e-tests` and the Debian/Ubuntu tier under `nix/distro-tests`. Between
the two, a rootless real-kernel tier (`nails_base::test_support::Rerun`, for
example `nails-core/tests/whole_root_kernel.rs`) runs the session's mount
primitives, transition step and cgroup kill on real mounts in a user and mount
namespace; see [testing-strategy.md](testing-strategy.md).

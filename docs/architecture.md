# Architecture overview

How NAILS is put together: why a session is a system of its own, the steps of
an entry, and the crates. It is a map, not a specification. The code is right
where it disagrees with this page. The entry in detail is in
[How the entry works](kexec-preview.md), and what the design claims is in the
[threat model](threat-model.md).

## Why a system of its own

Earlier releases ran the hidden session on the decoy's own system, behind an
overlay: first directory by directory, then over the whole root, entered with a
soft-reboot. Both kept the decoy's kernel running and its disks attached. So
every service, mount, network setting and kernel record that crossed from one
side to the other had to be found and handled, distribution by distribution.
Each review found another one.

A kexec removes that class of problem. The session gets a kernel, a userland
and accounts of its own from the volume. No program of the decoy runs in it,
none of the decoy's disks is mounted, and what is left to protect is short:

- the time up to the kexec, in which the decoy still runs;
- the disks, which are still attached to the computer: the write fence;
- the end, which has to be a power-off.

The price:

- The volume holds a whole system, which you install once and update yourself.
- The entry shuts the decoy down, and there is no way back without a power-off.
- The computer has to survive a warm restart: its graphics, its watchdogs, its
  IOMMU. Not every computer does.
- Under Secure Boot the session is tied to the decoy's running kernel.

## The steps of an entry

1. **`nails activate`** (`nails-kexec`, `nails-enter`) runs from a sealed copy
   of itself in RAM. It makes its checks, asks once, closes the volume and
   forms the RAM disk: `nails-init`, the modules for the volume's disk, and a
   configuration with the volume's keys and place. It loads the kernel and that
   RAM disk, and asks logind for a restart into it. A second process, the
   guard, powers off if that restart does not come.
2. **The decoy shuts down** in its own order, and its systemd starts the loaded
   kernel.
3. **`nails-init`** is the first program of that kernel. It checks its command
   line, the age of the image and the disks, puts up the write fence
   (`nails-fence`), sets the volume's crypt layers up again, mounts the volume
   and starts the volume's systemd. Anything it does not expect ends in a
   power-off.
4. **In the session** the tripwire (`nails-tripwire`) watches the volume's
   disk. On a NixOS system a listener waits for the chord and the lid. A hook
   turns every kind of shutdown into a power-off.

The programs that run while keys are in memory are kept small on purpose:
`nails-core/tests/core_crate_rules.rs` limits the size, the dependencies and
the `unsafe` code of `nails-fence`, `nails-init` and `nails-enter`.

## Crates

NAILS is a Cargo workspace. `nails-core/tests/crate_graph.rs` pins these edges:

```mermaid
flowchart TD
    cli[nails-cli] --> kexec[nails-kexec]
    cli --> core[nails-core]
    cli --> api[nails-api]
    kexec --> core
    kexec --> enter[nails-enter]
    kexec --> fence[nails-fence]
    kexec --> tripwire[nails-tripwire]
    kexec --> sys[nails-sys]
    enter --> fence
    enter --> sys
    init[nails-init] --> fence
    init --> tripwire
    tripwire --> fence
    core --> forensics[nails-forensics]
    core --> platform[nails-platform]
    core --> base[nails-base]
    core --> teardown[nails-teardown]
    core --> api
    forensics --> platform
    forensics --> base
    forensics --> teardown
    platform --> base
    base --> teardown
    base --> sys
    base --> api
    teardown --> sys
    oracle[nails-oracle] --> forensics
```

**The entry:**

- **`nails-kexec`** holds the commands of the entry (`init`, `check`,
  `activate`, `status`, `deactivate`, `emergency`, `media`, `unfence`) and the
  order of `activate`.
- **`nails-enter`** is the decoy side below it: the copy in RAM, the kernel and
  its modules, the RAM disk, the close and the load.
- **`nails-fence`** holds the kernel interfaces both sides need: device-mapper,
  block and bpf calls, the device program of the fence, the session kernel's
  command line, the clock's reading and the configuration format.
- **`nails-init`** is the first program of the session's kernel, and the
  power-off hook.
- **`nails-tripwire`** watches the volume's disk during the session and records
  the arrival.

**The rest:**

- **`nails-cli`** is the `nails` binary. `main` hands the entry's commands to
  `nails-kexec` before it parses anything else, and runs `verify`, `config`,
  `completions` and the window's launcher and helper itself.
- **`nails-core`** holds the checks of the decoy that `activate` uses, the
  settings writer behind `config set`, and re-exports the crates below it.
- **`nails-forensics`** looks for traces and never makes or removes them:
  `verify`, the examiner's view and the residue catalog.
- **`nails-platform`** tells which system it runs on.
- **`nails-base`** is the foundation of the library crates: errors, the
  `Filesystem` and process seams, configuration, the check framework, and the
  parsers of `/etc/fstab` and `/etc/crypttab`.
- **`nails-teardown`** is what is left of the earlier engine. `verify` and the
  check of the volume's storage still use parts of it.
- **`nails-sys`** holds small modules that several crates share: the mount
  table's parser, opening files without changing access times, killing shells,
  the crash stores, and running a tool with a time limit.
- **`nails-api`** holds the types of the `--json` output and of the window's
  protocol.
- **`nails-oracle`** is the forensic oracle's verdict tool, used in CI only.

The window is in a Cargo workspace of its own, `gui/`, and links `nails-api`
only.

## Testing without root

File system and process effects of the library crates go through traits with
mock versions, so most tests need no root. What needs a real kernel runs in a
user namespace, and what needs a booted system runs in the VM cells
([testing-strategy.md](testing-strategy.md)).

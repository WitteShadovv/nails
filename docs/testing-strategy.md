# Testing strategy

This document says which test tier covers which kind of behaviour, and when a
mock is still the right tool. How to run each tier locally is in the
[development guide](development-guide.md#test-tiers). The CI jobs are in
[ci.md](ci.md).

The tiers grew out of bugs that passed every unit test and failed only in a VM,
found on earlier designs. The next section names some of them.

## Why mocks are not enough

Filesystem access sits behind the `Filesystem` trait so orchestration can be
tested without root. Each test double encodes a belief about the kernel or a
tool, and nothing checks that belief unless a test also runs against the real
thing. Past examples: overlayfs reporting its own anonymous device rather than
the upper's, the kernel printing mount options octal-escaped, `redirect_dir=off`
meaning different things on different kernel builds, and a closed stderr
turning `eprintln!` into a panic.

Ordered by how much NAILS depends on the behaviour and how wrong a mock can be,
these need a real kernel or a booted system:

1. **Mount and block-device semantics.** Mount ids, busy unmounts, option
   escaping, what mountinfo prints, and what the kernel lets through to a disk.
2. **`/proc` inspection.** `stat` and `status` of real processes, cgroups, and
   mountinfo seen from another namespace.
3. **File metadata.** `st_dev` and `st_ino` through an overlay, atime under
   `O_NOATIME`, `trusted.*` against `user.*` xattrs.
4. **Process lifetimes.** Signals, cgroup kills, process groups, broken pipes.
5. **systemd and the kexec.** The decoy's shutdown, the new kernel's start, unit
   ordering, output formats and timing. Only a booted system has these.

## The tiers

### (a) Real-kernel tests in an unprivileged user and mount namespace

`nails_base::test_support::Rerun` re-executes the calling test binary, filtered
to that one test. Before `exec`, while the child is still single-threaded, it
unshares `CLONE_NEWUSER | CLONE_NEWNS` and maps the caller to uid 0. The child
makes `/` recursively private and runs the body, and every mount dies with it,
even after a panic. `ScratchTmpfs` gives the body a tmpfs. On a host without user
namespaces the test prints why and passes vacuously. `NAILS_REQUIRE_USERNS=1`
turns that skip into a failure. A test that also needs something no CI runner
has (a delegated cgroup, a NixOS `/bin/sh`) ends with `skip_host` instead, which
stays a skip. Re-executing rather than forking avoids
inheriting a lock from another test thread, and works under libtest and nextest.

What runs in this tier:

| Tests | Covers |
| --- | --- |
| The `kernel_tests` modules of `nails-cli/tests/config_write.rs`, `nails-core/src/app/config_edit_tests.rs` and `nails-base/src/filesystem/pinned_dir_tests.rs` | The settings writer on a tmpfs hidden volume, through the real attach gate: `config set` and `config unset` from the binary bound into the volume as `<volume>/nails`, the template's comments kept, an invalid value, a link at the file and a `--config` file off the volume refused with the file elsewhere left as it was, and eight processes at once each landing their change; a volume with no NAILS layout refused; a tmpfs or a file bound inside the volume refused as another filesystem on the way |
| The `kernel_tests` modules of `nails-cli/tests/helper_stdio.rs` and of `nails-kexec` (`activate_tests.rs`, `guard_tests.rs`, `readiness_tests.rs`, `entry_faults_tests.rs`, `volume_files_tests.rs`, `init_nixos_tests.rs`) | The window's helper through the real binary; the entry's guard, its faults and the writes of `init` below the volume's top on real mounts |
| `nails-core/tests/kernel_semantics.rs` | Mountinfo round trips of awkward layer paths; `copy_tree` leaving source atimes untouched on a `strictatime` filesystem; a root's `/etc/fstab` read without touching its atime on a `relatime` filesystem; the mount queries answering for the mount a lookup reaches (a stacked one, none under a covering mount) |
| `nails-core/tests/filesystem_contract.rs` | One file contract and one mount-query contract, run against `MockFilesystem` and `RealFilesystem` (tier d) |
| `nails-core/tests/privileged_mounts.rs` | How mountinfo prints an overlay's options and an awkward mount point, a child started with every mount `noatime`, a read under the quiet mounts of a reload leaving a file's access time alone on btrfs mounted `relatime`, the loop driver's record of the file behind a real loop device, on a tmpfs and on btrfs, and a program started in place of its volume; the last two and the access-time test need root |
| `nails-kexec/tests/boot_mounts.rs` | How the kexec entry reads the decoy's `/boot` under lockdown: on the root's file system, as a file system of its own (read beneath its mount, a mount below it not crossed) and as a link (refused), rootless; and an idle direct autofs at `boot`, refused with no request reaching its daemon's pipe, which needs real root and runs in the `privileged-mounts` job |
| `nails-cli/tests/broken_pipe.rs` | The stderr helpers surviving a reader that has gone |
| `nails-fence/tests/kernel_facts.rs` | The kernel facts the write fence rests on, each beside a control (a run in which the same act succeeds, or a check of the state before it; see [ci.md](ci.md), the `fence-kernel` job). They need root of a machine thrown away afterwards, since one leaves `kexec_load_disabled` set, so they are `#[ignore]`d and refuse to run unless `NAILS_ROOT_KERNEL_TESTS=1`, and only that job runs them |
| `kernel_tests` modules in the crates | Unit-level checks that need a real mount table or process |

The limits are the kernel's: loop devices and some mounts need
root of the initial namespace. Those tests are `#[ignore]`d and run in CI's
`privileged-mounts` job. The [development guide](development-guide.md#running-the-root-only-mount-tests)
says how to run them.

### (b) Recorded real-world fixtures

`scripts/capture-kernel-fixtures.sh userns` captures, unprivileged, an overlay
scene, a hidden-root scene (a mapper-named tmpfs at a root with a space, an
overlay with its upper on it), a `setsid` child's `stat` and `status`, and
`/proc/swaps`. `... vm` captures the same from inside a live session. The files
live in `nails-base/tests/fixtures/kernel/` and `nails_base::kernel_fixtures`
reads them. The [fixture README](../nails-base/tests/fixtures/kernel/README.md)
says where each came from and which tests read it.

Fixtures catch format drift (escaping, extra columns, a missing field) at unit-test
speed. They do not catch semantics or timing, and they can go stale, so each set
records its kernel and systemd version.

### (c) VM tests of the entry

Whatever needs a booted system runs as a *cell* under
[nix/kexec-tests](../nix/kexec-tests/README.md) or `ci/kexec_distro.py`:

- the **fence cells** boot the session's kernel into `nails-init` with the cell's
  drives, attack the write fence, and end the session in every way there is
- the **flow cells** run `nails init` or `nails activate` on a NixOS decoy, most of
  them beside a control that restarts by kexec with stock tools
- the **clone cells** boot a distribution's cloud image as the decoy, copy it with
  `init --clone` and enter the copy. Three of them also run commands they read out of
  the [install guide](kexec-install.md). They hold that `check` changes nothing, enter
  from a volume whose key is in the kernel's keyring and update a copy by hand
  (`ci/kexec_guide.py`).

The host watches the drives from outside the VM, block by block. A cell that sees
a write it cannot explain fails and is never retried. Every end of a session has to
be a power-off that QEMU reports. No unit test runs a real power action.

What the cells do not do is in the threat model under
[Where the evidence ends](threat-model.md#where-the-evidence-ends). How CI picks
them is in [ci.md](ci.md#the-vm-cells-of-the-entry-e2eyml-distro-e2eyml-kexecyml).

### (d) Contract tests: one body, mock and real

`nails-core/tests/filesystem_contract.rs` runs the same contract against both
`Filesystem` backends, the real one inside `Rerun::in_user_mount_ns`. Since the
whole-root session the trait no longer mounts, so the mount half is a
mount-query contract: the mock is seeded, the kernel mounts a tmpfs, and both
must answer the same. `nails-platform/src/platform/contract.rs` does the same
for the platform backends.

Doubles without a cheap real side (systemctl, journalctl) use tier (b) instead:
their scripted output is captured output, not invented output.

## Mock policy

A mock or fake is **allowed** for:

- orchestration branches, ordering and rollback, where the decision logic is the
  subject and the effect is covered elsewhere
- **error injection** the kernel cannot produce on demand: fail operation N,
  `ENOSPC` mid-copy, a save that fails
- effects that are destructive or host-global in a test process: a restart,
  a power-off, swapoff, killing processes outside a PID namespace
- pure seams: environment, passwd, clock.

A mock is **not enough on its own** when:

1. **A parser reads kernel or tool output.** It needs at least one test fed with
   captured real output (tier b). Hand-written strings stay for edge cases.
2. **A `Filesystem` method's mock behaviour is relied on.** It belongs in the
   shared contract (tier d), or has a tier (a) counterpart.
3. **A `cfg(test)` hook bypasses host code.** A `should_skip_host_interaction()`
   early return, for example, needs a real-tier test of the code it skips.
   Splitting the host-touching function so it can be pointed at a test process
   or a scratch root usually makes that cheap.
4. **The code talks to systemd.** It needs a VM cell (tier c).

A unit test never depends on the host's devices. A path that a test expects to
be missing is one that cannot exist, such as `/nonexistent/root`, never a real
device name like `/dev/root` or `/dev/sda`. Runners differ: `/dev/root` exists
on GitHub's runners and not on the build servers, so such a test passes on one
and fails on the other. A test that needs a real device belongs in tier (a) or
(c). `just host-free` enforces this for the unit tests (`--lib`). It runs each
test binary under bwrap with a fresh minimal `/dev`, a fresh `/proc`, an empty
`/home` and `/tmp`, the rest of `/` read-only and no network. CI's first
shuffle job runs it.

And for every test: **assert the effect, not the call.** Check the state file,
the bytes on the volume, the mount table afterwards. A recorded operation
list is a supplement, never the only assertion.

The doubles in use, and what backs them: `MockFilesystem`
(`nails-base/src/filesystem/mock/`, backed by the contract), `FakePlatform`
(`nails-platform/src/platform/fake.rs`, backed by the platform contract),
`MockProcessRunner` (`nails-base/src/process/run/mock.rs`, backed by tests that
run a real `sh`) and `FakeJournalReader` (`nails-forensics/src/verify/journal.rs`,
not yet backed by a capture). Some tests write a program for themselves or the
code under test to run, such as a stub `systemctl` or a fake init. They write it
with `write_executable` from `nails_base::test_support`
(`crate::test_support` inside `nails-sys`). A test that copies a program,
such as the built binary, uses `copy_executable` from the same module.
Both write the file from a child process: a write descriptor held by the test
process would pass to whatever another test thread forks until that process
calls `exec`, and running the file in that window fails with `ETXTBSY`.

Reviewers apply this policy to new code. A pull request that adds a parser, a
`Filesystem` method or a test hook brings its real-tier test, or says which tier
owes one.

## What to run

- **Locally or in any sandbox:** `just kernel-tests`, which fails instead of
  skipping where user namespaces are missing. Plain `just test` runs the same
  tests and skips them there.
- **CI:** the `rust` job clears `kernel.apparmor_restrict_unprivileged_userns` on
  the Ubuntu runner and sets `NAILS_REQUIRE_USERNS=1`. The `privileged-mounts`
  job runs the tests that need root.
- **VM:** the cells in `nix/kexec-tests`, as its README describes. When a captured
  format changes, refresh the fixture as the fixture README says.

## The claims register

`docs/claims.toml` ties each security claim of the docs to the test that
proves it. `SCANNED_DOCS` in `ci/claims.py` names the documents, among them the threat
model, the operator documents, the README and `SECURITY.md`. A sentence there
needs a row when it says that the code enforces, detects, refuses, prevents or
guarantees something or fails closed. So does one that says the code never
writes, reads, mounts, opens, leaves or reaches something. The row holds
an exact piece of the sentence, the kind of proof and its name. The proof is a
Rust or Python test, a VM test, a kexec or distribution cell, the forensic
oracle, a CI job, or a documented step on real hardware. A sentence that states a
limit is registered as `residual`, one that nothing proves yet as `unproven`,
and the number of those is pinned in `ci/claims.py`. `just claims-check`
fails when a claim sentence has no row, a row's text is gone from its doc, or
a row names a proof that does not exist. The `docs-check` job and the
`ci/tests` suite run it. `python3 -m ci.claims --sentences` lists the claim
sentences it finds. A new claim brings its row, and a renamed test its
updated row.

## Mutation testing

cargo-mutants changes the code one spot at a time and runs the tests again: a
mutant the tests still pass is a gap that no coverage figure shows. It runs
weekly over the state machine and what is left of the earlier teardown code, and
on the lines a pull request into `next` changes ([ci.md](ci.md#important-gate-behavior)
says how; `just mutants` and `just mutants-in-diff` run the same locally). Both
run only the tests of the crate that holds the mutant, as cargo-mutants does by
default, so a mutant that only another crate's tests kill is reported as
surviving there. `--test-workspace=true` runs the whole workspace's tests.

A surviving mutant is killed with a test that asserts what a caller relies on,
never with a value picked only to differ from the mutant. The few that no test
can kill, not even with `--test-workspace=true`, are recorded in
`.cargo/mutants.toml`, each as an `exclude_re` entry with the reason above it.
An equivalent mutant behaves like the code on every input (a `^` in place of a
`|` between flags that share no bit). A near-equivalent one differs only where
no test can reach (an `O_CLOEXEC` dropped from a descriptor that lives for a
single read). Every cargo-mutants run reads that file, the weekly sweep and the
in-diff lane as well as a local one, so such a mutant is not reported again and
its reason is in one place. An entry names the file, the mutation and the
function, so it excludes its own mutant and no other.
`cargo mutants --list --no-config` against `cargo mutants --list` shows what
the file excludes. A mutant that is not equivalent is never recorded there,
even when only a VM test kills it, so the runs go on reporting it. When the
code an entry names changes, the entry is checked again: it must still match
its mutant, and that mutant must still be equivalent.

## Model checking

[Kani](https://model-checking.github.io/kani/) proves a few pure invariants of
nails-fence and nails-tripwire for every input within the bounds a proof states,
where a test checks the inputs it names. The proofs sit next to the code they
check, in `proofs.rs` or `*_proofs.rs` files that only `cargo kani` compiles
(`#[cfg(kani)]`), so the build, the tests and the coverage figure leave them
out. They run weekly and when dispatched, never on a pull request: the `kani`
task of `scheduled.yml` runs `just kani` with the Kani release the workflow
pins ([ci.md](ci.md#important-gate-behavior)). `just kani` runs each crate's
proofs. It fails when its `src` holds no proof, when a proof fails and when Kani
verified fewer proofs than its `src` holds. It also fails when fewer cover
properties (`kani::cover!`) were satisfied than its `src` holds. Kani counts a
proof as verified though a cover in it is never satisfied, and the branch that
cover marks then goes unchecked.

- **The range check of the entry**, in
  `nails-fence/src/range_proofs.rs`. For any range, partition, disk size and
  partition flag, a range the check accepts is the one given, holds at least
  one sector, and lies inside its partition, which lies inside the disk. With
  no partition, it lies inside a disk that has no partition. Two covers show
  that both kinds of range can be accepted.
- **The translation of a crypt layer onto the disk**, in the same file. For any
  partition (or none), offset, length, disk size and partition flag, a span
  `range::translate` accepts starts at the partition's start plus the layer's
  offset and is as long as the layer. So no sector in front of the offset (a
  VeraCrypt outer volume's data, in front of its hidden volume) and none past
  the layer's end is in it. It lies inside the partition or, with none,
  inside a disk that has none. Two covers show a layer past an outer volume's
  data and one on a whole disk. That `stack::place` feeds it the bottom layer's
  offset, in 512-byte sectors, with the right partition is held by tests, not
  proved.
- **The session's rules**, in `nails-fence/src/program_proofs.rs`. The proofs take the numbers
  the kernel gives its drivers as open and ask the rules about any device. A block device
  opens only when it is a loop device, zram, the session's root or a device opened with
  `nails unfence`. That is proven with and without zram, for the root and up to three opened
  devices. A character device is denied exactly when it is in the table. That is proven with
  all twelve drivers of the table registered and two TPM devices.
- **The device program**, in the same file. The proofs compile the rules and run the program
  for any device and any access. They do that for three sessions: the root alone, the root
  with zram and one opened device, and three drivers of the table with two TPM devices. The
  lists of other sessions are held by a property test over random rules and by a sweep over
  the `/proc/devices` of each family's kernels (`nails-fence/src/program_tests.rs`). The
  program runs in the same interpreter that the tests use. That Linux runs it the same way is
  held by the VM tests. Three functions are replaced in these proofs: the text of an error, a
  byte search of the standard library, and the conversion of a number. The last one has a
  proof of its own. That a number it refuses gives no program is a test.
- **The tripwire's rule**, in `nails-tripwire/src/judge_proofs.rs`. For any counters, a sample
  with no write of the volume under way passes only when the disk wrote exactly as many
  sectors as the volume's mapping. With writes under way the difference is at most what they
  can explain. That proof goes up to 255 writes at once and requests of 64 MiB.

Two tests go through every case of a small set in the same spirit.

- `nails-init/src/faults_tests.rs` runs the whole start-up of one configuration on a simulated
  kernel, with one fault at a time. Each call to the kernel fails with each of seven errors.
  Each file the run finds is missing, empty and garbage. Each file and directory it makes
  finds its place taken. A run that still reaches the switch must leave the same device rules
  and the same files as a run without a fault, and the test names every such fault. A fault
  that needs another configuration, such as a volume on a whole disk, is not in it.
- `the_check_accepts_no_line_one_edit_away` in `nails-fence/src/cmdline_tests.rs` changes the
  right kernel command line in one place. It puts in, takes out and replaces each printable
  character and the tab, and it leaves out, doubles and moves each word. The check accepts
  only the lines whose words are still the right ones.

Kani is not in the development shell, and its setup needs rustup, which
installs the nightly toolchain the Kani release was built against. On NixOS
without a working loader at `/lib64` (as `nix-ld` gives), the setup also
patches the binaries it unpacks, and needs `patchelf`, `NIX_CC` and a
`<nixpkgs>` that `nix-instantiate` finds. `cargo kani setup` on its own
downloads the release bundle and checks no hash. So install the release that
the `kani` job of `scheduled.yml` pins as that job does, with the bundle
checked against the SHA-256 it pins. Then run the recipe:

```bash
workflow=.github/workflows/scheduled.yml
version=$(sed -n 's/^ *KANI_VERSION: *\([0-9.]*\).*/\1/p' "$workflow")
sha256=$(sed -n 's/^ *KANI_BUNDLE_SHA256: *\([0-9a-f]*\).*/\1/p' "$workflow")
bundle="kani-$version-x86_64-unknown-linux-gnu.tar.gz"
cargo install --locked kani-verifier --version "=$version"
curl -sSfL -o "$bundle" "https://github.com/model-checking/kani/releases/download/kani-$version/$bundle"
echo "$sha256  $bundle" | sha256sum --check --strict -
cargo kani setup --use-local-bundle "$bundle"
just kani
```

## Fuzzing

The parsers that read what NAILS does not control are also fuzzed, with
[cargo-fuzz](https://rust-fuzz.github.io/book/) and libFuzzer, in the crate
`fuzz/`. It is a workspace of its own, so `just check` checks only its
formatting, and clippy, cargo-deny and the release build never see it. Like the
workspace, it denies unsafe code. Its `fuzz/Cargo.lock` takes the versions of
the crates it shares with NAILS from `Cargo.lock`: `just fuzz-lock` rewrites it
from there, and CI fails on one that no longer matches the manifests, as after a
version bump. Each target in `fuzz/fuzz_targets/` drives product code without
touching the host (a filesystem is a `MockFilesystem`, a disk an in-memory file)
and checks more than that nothing panics or hangs:

| Target | Input | Checks |
| --- | --- | --- |
| `mountinfo` | a mount table and its overlay options | entries printed back as the kernel prints them parse the same; overlay layers survive NAILS's escaping and the kernel's; a lookup answers with a mount at the path asked for |
| `nixos_reference` | `configuration.nix` and udev's record of the hidden volume's partition | every reference lies in the file; ASCII case changes nothing; the scan reads forward only |
| `udev_label` | udev's record of a block device, `/run/udev/data/b<major>:<minor>` | a label read is never empty and is what the record's first `ID_FS_LABEL_ENC` decodes to; a label written in front of the record as udev writes it reads back unchanged |
| `udev_partition_entry` | udev's record of a partition, `/run/udev/data/b<major>:<minor>` | an entry has the record's first table kind and type, and flags of 0 where the record has none, else the number its first `0x` value spells; an entry written in front of the record as udev writes one reads back unchanged |
| `systemd_conf` | logind, journald, coredump and sleep configuration with drop-ins | the assignments are the ones the daemon applies, in order |
| `exec_command` | a decoy's `ExecStart=` value | the words of each command, quoted and escaped again, split into the same command |
| `fstab` | a decoy's fstab, which the attach gate and `verify`'s examiner read | each entry reads again from its own line, every unread option `unread_fstab_options` names is one of the entry's, and a line of plain fields reads as glibc's `getmntent()` and libmount read it |
| `crypttab` | a decoy's crypttab, which `verify`'s examiner reads | each entry has a name and a source without white space, a resolved device is the node systemd opens, and an entry written back as one line reads the same |
| `os_release` | `/etc/os-release` | written back with os-release(5) quoting, it reads the same |
| `config_edit` | an operator's `nails.toml`, then the edits `config set` and `config unset` make of it, one a line | an edit of a file that parses writes TOML that parses; each key set holds the value asked for and each key unset is gone, while every other key, known or not, holds what it held; every comment stays; when no value changes the file comes back byte for byte; the same edits a second time change nothing |
| `nix_db` | the dump `run-scan.sh` writes of a decoy's Nix store database for the forensic oracle, one JSON row a line, then after a NUL the rows a session adds | the oracle reads exactly the lines a model of the row reads, one finding each, and reads each row the same under other ids, times and pages; two rows give one finding exactly when the model holds them the same; the verdict fails on exactly the added rows `before` holds none like, as added, and as removed when the session takes them away |
| `apt_conf` | an apt configuration file of the decoy, from which NAILS reads whether unattended-upgrades installs at shutdown | an empty line, or one holding only a comment, put in before any of the first 16 lines changes nothing but the line numbers, and a file the reader refuses stays refused for the same reason; after a file that ends outside every block and comment, a statement setting `Unattended-Upgrade::InstallOnShutdown`, a `#clear` of it and a `#clear` of its scope are each read last, on their line; an item read as that setting has its two tags; a value never reads as the opposite of the default, and one the reader leaves to the system's locale reads as the default |
| `disk_layout` | the start of a raw disk | partitions and free ranges lie on the disk, in order, apart; a GPT entry's name fits its field and holds no NUL, an MBR entry has no flags, no name and no type systemd discovers partitions by; what a rehearsal scan reads at the start of each region (its signature, a compressing filesystem's magic, an f2fs's compression feature, an ext4's or f2fs's encrypt feature, the size a superblock, boot sector or swap header records) is read without an error |
| `helper_request` | a request line a window writes to the engine's root helper, for any of its operations, up to past its length limit | a line past the length limit is refused as too long and one holding a newline is refused; an accepted request follows the protocol's version, has arguments of the shape the protocol states, checked by the target on its own (absolute paths, a well-formed token, no two options the CLI refuses together, a configuration change of 1 to 32 keys of a setting's shape, each named once, with bounded values free of control characters), and written back reads as the same request: through the decoder, or, where the written form, which names every field, no longer fits within the limit, past its length check |
| `time_text` | an RFC 3339 timestamp of the state file or a log line | written back in both forms, it reads as the same instant |
| `nails_conf` | the configuration the entry hands to the PID 1 of its RAM disk, `/nails.conf` | reading never panics; a file that reads writes back as exactly the same bytes, which read again as the same configuration; each crypt line of a file that reads is printable ASCII words split by single spaces with no backslash, so the kernel reads the words written, and none of its words after the offset asks for a trim or an integrity layout, in any case |

What systemd, libmount, GLib, GDM, LightDM, SDDM, KConfig, dpkg and libalpm
do, where a target compares NAILS with them, is modelled in `fuzz/src/`, each
model written from the C or C++ function it follows.
Each target starts from its seed corpus in `fuzz/seeds/<target>/`, inputs
taken from the fixtures and tests, and all but `systemd_conf_decode`, whose
input is raw bytes, with a dictionary in `fuzz/dicts/`. The
proptests in `nails-core/src/fuzz/` (`just fuzz`) cover some of the same
parsers with generated inputs on every `cargo test`. The fuzz targets search
with coverage feedback, for much longer, in CI ([ci.md](ci.md#fuzzing)).

To run a target in the development shell, which provides cargo-fuzz:

```bash
just fuzz-run mountinfo        # for a minute
just fuzz-run fstab 3600       # for an hour
```

The recipe builds the target as CI does (a release build with debug assertions,
overflow checks and the address sanitizer) with the pinned toolchain, starts
from the seeds and the dictionary, and keeps what it finds in
`fuzz/corpus/<target>/`. A crash, or an input that runs longer than 25 seconds
(a hang, here and in CI), stops it and leaves the input in
`fuzz/artifacts/<target>/`. Replay it with
`RUSTC_BOOTSTRAP=1 cargo fuzz run --release --debug-assertions <target> <input>`.
For the exact build CI runs, use OSS-Fuzz's helper on a checkout named `nails`:
`python3 infra/helper.py build_image --external --no-pull <checkout>`, then
`build_fuzzers --external --sanitizer address <checkout>` and
`run_fuzzer --external <checkout> <target>`. `.dockerignore` sends Docker only
the files the build reads, so a development checkout with its `target/`
directories works as well as a fresh clone.

A crash is a bug in NAILS until shown otherwise: fix it with a regression unit
test next to the code, and add the input to the target's seeds, so every later
run starts from it. A target that checks something NAILS does not promise is
corrected instead.

**A new parser of bytes NAILS does not control is not admitted without a fuzz
target and a seed corpus.** Coverage-guided fuzzing has already caught real
parser bugs on hostile input, the kind that table tests with hand-written
strings miss. Such a parser reads bytes from the host or the decoy, for example
a login record, a package database, a unit drop-in or a label xattr. The change
that adds it also adds a target that drives it and a seed corpus taken from its
fixtures. `just new-fuzz-target
<name>` scaffolds the stub, an empty starter seed and the `[[bin]]` entry.
Implement the stub, replace the starter seed with real inputs and run
`just fuzz-lock`. `scripts/check-fuzz-targets.sh`, which the pre-commit hook,
`just check` and CI's `lint` job run, checks that:

- every target is wired into `fuzz/Cargo.toml`
- no target is still the scaffold's stub (its TODO markers, or a body that only
  discards the input)
- every target has a seed corpus in `fuzz/seeds/<target>/` with at least one input
  that is not empty
- no seed corpus is orphaned

The review checks that a new parser has a target at all and that the target checks
the parser.

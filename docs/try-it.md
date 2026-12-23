# Try NAILS in a virtual machine

NAILS starts a hidden session on an ordinary-looking Linux system, the
"decoy". Everything the session writes goes to an encrypted volume you
provide, the "hidden volume", and not to the decoy's disk. Ending the session
powers the machine off.

Short version: install Nix, clone the repository, and run the command in
[step 1](#1-watch-a-whole-session). If it ends without an error, the test
passed.

NAILS is alpha software (see the README's
[Project status](../README.md#project-status)). A session replaces the running
system of the machine it runs on: `activate` soft-reboots into it, and
`deactivate` and `emergency` power the machine off. Do not try it first on a
computer whose data you care about.

The safest way to see it work is in a virtual machine. The repository does not
ship a demo image. What it has is its own VM test suite, and that is what this
page uses. Every command below is developer tooling from that suite: it builds
NAILS from source and boots throwaway VMs. The NAILS sessions run only inside
those VMs. Apart from the clone, nothing on your system changes but the Nix
store, which receives the build, the VM images and, in section 4, the
downloaded cloud images. Expect that to take several GB of disk space.

## What you need

- An x86_64 Linux machine with KVM. The VM tests need it
  ([CONTRIBUTING.md](../CONTRIBUTING.md)). `ls -l /dev/kvm` shows whether it
  is there and whether your user may open it.
- [Nix](https://nixos.org/download/) with flakes turned on. To turn them on,
  add `experimental-features = nix-command flakes` to your `nix.conf`
  (`~/.config/nix/nix.conf` or `/etc/nix/nix.conf`), or add
  `--extra-experimental-features 'nix-command flakes'` to each `nix` command.
- A clone of the repository:

  ```bash
  git clone https://github.com/WitteShadovv/nails.git
  cd nails
  ```

Each NixOS test VM gets 2 cores and 2 GB of memory, a graphical one 4 GB
([VM test suite](../nix/e2e-tests/README.md#running-tests)). The first run
builds NAILS and the VM images, so it takes a while.

## 1. Watch a whole session

```bash
nix build .#e2e.session-lifecycle --no-link -L
```

This boots a NixOS VM set up as a decoy, with a LUKS volume on a second
virtual disk as the hidden volume. Then it runs the real `nails` commands and
checks each step. `-L` prints the log as it runs. The main steps, in order:

1. `nails init` and `nails check` on the decoy.
2. `nails activate`: a soft-reboot into the hidden session.
3. `nails verify --deep` inside the session reports nothing critical.
4. A file written in the session lands on the hidden volume, never on the
   decoy disk.
5. `nails deactivate`: the VM powers off, boots again cold, and the decoy has
   no trace of the hidden file.
6. A second session finds the hidden file again.
7. `nails emergency` in the session powers off at once.
8. `nails recover` and `nails emergency` on the plain decoy change nothing.

When the build ends without an error, every step passed. There is no special
success message: the command just returns. If a step fails, the build fails
and the log shows where. A second run reuses the result and returns at once,
with no log and no VM. Add `--rebuild` to run the VM again, or use the
interactive driver below. The test is
[`session-lifecycle.nix`](../nix/e2e-tests/tests/session/session-lifecycle.nix).

## 2. See what NAILS prints

```bash
nix build -L .#e2e.session-readme-captures
```

This runs `nails init`, `nails check`, `nails activate` and
`nails status --json` on a decoy set up as
[decoy-requirements.md](decoy-requirements.md) recommends. The log shows the
output of `check`, `activate` and `status --json`. The check, activate and
status screenshots in the README come from a run of this test
([how they are made](assets/README.md#terminal-screenshots)). The test fails if
`check` or `activate` prints a warning.

## 3. Step through it yourself

```bash
nix run .#e2e.session-lifecycle.driverInteractive
```

This opens a Python prompt instead of running the test. At the prompt:

- `start_all()` boots the VM.
- `machine.shell_interact()` opens a shell in the guest, where you can look
  around the decoy. Ctrl-D leaves the guest shell.
- `test_script()` runs the whole test and returns to the prompt.

Right after `start_all()`, the hidden volume is not set up yet: the test
script does that, so `nails init` has nothing to work on in that shell. Use it
to look at the decoy before the test. The test ends with the VM powered off,
so for the session itself, watch the log of `test_script()`.

The same prompt opens with `./scripts/run-e2e-tests.sh -i session-lifecycle`
inside `nix develop`. See the
[VM test suite](../nix/e2e-tests/README.md#running-tests) for more.

Two things in the test VM differ from a real setup:

- The test VM has `nails` on its `PATH`. On a real machine the binary lives
  only on the hidden volume and you run it by its full path
  ([README, Installation](../README.md#installation)).
- The hidden volume's passphrase is a fixed test value in the harness. Never
  reuse anything from the test setup for real use.

## 4. Other distributions

The same lifecycle runs on stock cloud images of Debian, Ubuntu and Fedora, on
the same test driver. There the hidden root is backed by a file in RAM instead
of a second disk, so it is gone after the power-off. For example:

```bash
nix build -L .#legacyPackages.x86_64-linux.e2e-distro.debian-13-smoke
nix build -L .#legacyPackages.x86_64-linux.e2e-distro."ubuntu-24.04-smoke"
nix build -L .#legacyPackages.x86_64-linux.e2e-distro.fedora-44-smoke
```

These download the pinned cloud image first. Fedora 44 and 45, Cloud edition,
are provisional until a run on real hardware has passed. Arch is refused: it
has no validated backend yet. See the README's
[Requirements](../README.md#requirements) and the
[distribution tier](../nix/e2e-tests/README.md#portable-distribution-tier-nixdistro-tests).

## 5. By hand, in a VM of your own

If you want to type the commands yourself, make a VM you can throw away. Give
it a supported distribution from the README's
[Requirements](../README.md#requirements) and a second virtual disk for the
hidden volume. Then follow [Installation](../README.md#installation) and the
[Quick start](../README.md#quick-start) inside it. Take a snapshot before you
start, so you can go back. If you only want to watch, the
[short version](#1-watch-a-whole-session) above is quicker.

Keep in mind that the decoy must meet the
[decoy requirements](decoy-requirements.md) (a volatile journal, no disk swap,
and more). `nails check` tells you what is missing before anything is changed.

## The kexec preview

The kexec entry (`nails-kexec`) is an unreleased preview. No release contains
it, and it makes no safety claim. Its own VM harness is for developers; see
[the kexec preview](kexec-preview.md) and
[its test harness](../nix/kexec-tests/README.md).

## What a VM does not tell you

A VM run shows how a session works. It does not show that NAILS is safe on your
hardware. Inside a VM, the host can see everything the guest does: it can read
the guest's memory and disk images and keep them in its own swap, snapshots or
logs. A VM is for trying NAILS, not for real hidden work. The session is validated in virtual machines, and some things are
still open until they are measured on real hardware: GPU, Wi-Fi and Bluetooth
after the switch, docks, a TPM-sealed decoy key, and more. The operator guide
lists them under
[What has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware).
What NAILS claims, and what it does not, is in the
[threat model](threat-model.md).

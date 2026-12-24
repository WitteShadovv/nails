# Try NAILS in a virtual machine

There is no ready image to play with. What the repository has is its own VM
tests, and this page shows how to run one. Everything happens inside a
throwaway VM; your own system is not entered or powered off.

Do not run this on a computer you use as a decoy, or plan to: the clone, the
Nix store and the caches would put NAILS on its disk.

## What you need

- An x86_64 Linux machine with KVM (`ls -l /dev/kvm` shows it).
- [Nix](https://nixos.org/download/) with flakes turned on: add
  `experimental-features = nix-command flakes` to your `nix.conf`.
- A good deal of free disk space, and time: the first run builds NAILS and the
  test systems.
- The repository:

  ```bash
  git clone https://github.com/WitteShadovv/nails.git
  cd nails
  ```

## 1. A whole entry on NixOS

```bash
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-flow-f1
```

The test boots a NixOS decoy with a LUKS2 volume and does this:

1. As a control, it closes the volume with stock tools and restarts the decoy
   by kexec into its own kernel.
2. It runs the volume's own `activate`. It answers `no` once, then `yes`. The
   decoy shuts down, the volume's kernel starts, and the hidden system comes up
   and powers off.
3. It boots the decoy again from the same disks.

Meanwhile QEMU, outside the VM, records every block written to every disk. The
test fails when the session writes anywhere but the volume, or when the entry
writes more to the decoy's disk than the control did.

`-L` prints the log as it runs. There is no success message: the command
returns without an error, and leaves a `result` link that you can delete. A
second run reuses the result and returns at once; add `--rebuild` to run it
again.

## 2. The real `init`

```bash
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-init-n1
```

This one runs `nails init` on an empty volume, as you would on NixOS, and then
enters the system it installed.

## 3. The write fence

```bash
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-fence-f1
```

The session tries to write to the decoy's partitions in many ways, as root, and
every one has to fail. The [list of cells](../nix/kexec-tests/README.md) says
what each one covers.

## 4. Another distribution

`ci/kexec_distro.py` boots a distribution's cloud image as the decoy, copies it
with `init --clone` and enters the copy. It is written for CI's Ubuntu runners:
it takes QEMU, `genisoimage` and Ubuntu's OVMF files (`/usr/share/OVMF`) from
the host. On such a host, with Nix:

```bash
nix build .#nails-kexec -o out-nails && nix build .#nails-init -o out-init
mkdir -p bin && cp out-nails/bin/nails-kexec out-init/bin/nails-init bin/
python3 -m ci.kexec_distro run kexec-clone-d13 --bin bin --work work
```

## 5. By hand, in a VM of your own

Make a VM you can throw away, with a supported distribution and a second
virtual disk for the volume, and follow [kexec-install.md](kexec-install.md)
inside it. The VM needs a virtual IOMMU: with QEMU, the `q35` machine with
`-device intel-iommu`, and `intel_iommu=on` on the guest's kernel command line.
Take a snapshot before you start.

## What a VM does not tell you

It shows how a session works, not that NAILS is safe on your computer. The host
sees everything the VM does, so a VM is not a place for real hidden work.
Graphics, Wi-Fi, lids and firmware behave differently on real hardware
([what has not been validated](threat-model.md#what-has-not-been-validated)).

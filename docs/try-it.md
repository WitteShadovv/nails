# Try NAILS in a virtual machine

The repository has its own VM tests, and you can run them to see a session. This
happens inside a VM. Your own system is not entered or powered off.

Do not run this on a computer you use as a decoy or plan to use as one. The clone,
the Nix store and the caches would put NAILS on its disk.

## What you need

- an x86_64 Linux machine with KVM (`ls -l /dev/kvm` shows it)
- [Nix](https://nixos.org/download/) with flakes turned on. Add
  `experimental-features = nix-command flakes` to your `nix.conf`.
- a good deal of free disk space and time, because the first run builds NAILS and
  the test systems
- the repository:

  ```bash
  git clone https://github.com/WitteShadovv/nails.git
  cd nails
  ```

## 1. A whole entry on NixOS

```bash
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-flow-f1
```

The test boots a NixOS decoy with a LUKS2 volume and does this:

1. It closes the volume with stock tools and restarts the decoy by kexec into its
   own kernel. This run is the control.
2. It runs `activate` from the volume and answers `no` once and then `yes`. The
   decoy shuts down and the volume's kernel starts. The hidden system comes up and
   powers off.
3. It boots the decoy again from the same disks.

Meanwhile QEMU, outside the VM, records every block written to every disk. The
test fails when the session writes anywhere but the volume, or when the entry
writes more to the decoy's disk than the control did.

`-L` prints the log as it runs. There is no success message. The command returns
without an error and leaves a `result` link that you can delete. A second run
reuses the result and returns at once. Add `--rebuild` to run it again.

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

The session tries to write to the decoy's partitions in many ways as root, and
every one has to fail. The [list of tests](../nix/kexec-tests/README.md) says
what each one covers.

## 4. Another distribution

`ci/kexec_distro.py` boots a distribution's cloud image as the decoy, copies it
with `init --clone` and enters the copy. It is written for CI's Ubuntu runners and
takes QEMU, `genisoimage` and Ubuntu's OVMF files (`/usr/share/OVMF`) from the
host. On such a host with Nix, run:

```bash
nix build .#nails-release -o out
python3 -m ci.kexec_distro run kexec-clone-d13 --archive out/nails-*.tar.gz --work work
```

## 5. By hand, in a VM of your own

Make a new VM with a supported distribution and a second virtual disk for the
volume. Then follow [kexec-install.md](kexec-install.md) inside it. The VM needs a
virtual IOMMU. With QEMU use the `q35` machine with `-device intel-iommu`, and add
`intel_iommu=on` to the guest's kernel command line.
Take a snapshot before you start.

## What a VM does not tell you

Graphics, Wi-Fi, lids and firmware differ from one computer to the next, so run
`nails check` and a practice session on your own
([where the evidence ends](threat-model.md#where-the-evidence-ends)). The host sees
everything the VM does, so don't use a VM for real hidden work.

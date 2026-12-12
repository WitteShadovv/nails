# nails-enter fixtures

Excerpts of the depmod files of the two kernels the kexec harness boots
(`nix/kexec-tests/hidden-system.nix`): `nixos-6.12` is `linuxPackages_6_12`
(6.12.112), `nixos-7.2` is `linuxPackages_latest` (7.2.9), both of the
repository's pinned nixpkgs.

Each file keeps the lines of the modules that the entry's needs reach, as
modprobe resolves them: the drivers of virtio, NVMe, USB storage, SCSI disks
and SD cards, zram, dm-mod, dm-crypt, ext4, the providers of the character
devices the device program denies, and the AES, XTS, CBC, ESSIV, Serpent and
SHA-256 algorithms. `modules.alias` keeps only the alias lines of those
names, `modules.builtin.modinfo` only the built-in `crypto-*` aliases, and
`modules.builtin` is whole.

`modprobe --show-depends` of kmod 31 on the whole trees gave the module
sets the tests in `src/modules_tests.rs` expect.

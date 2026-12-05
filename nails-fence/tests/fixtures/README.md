# nails-fence fixtures

Captured from real kernels, so that the parsers are tested on what the
kernel and its tools write.

## Kernels of the five families

One directory per stock image, each booted in a VM with no change:

| Directory | Image | Kernel (`release`) |
|---|---|---|
| `debian-13` | Debian 13 cloud image | 6.12.107+deb13-amd64 |
| `ubuntu-26.04` | Ubuntu 26.04 cloud image | 7.0.0-31-generic |
| `fedora-45` | Fedora 45 Cloud | 7.2.11-300.fc45.x86_64 |
| `arch` | Arch Linux `arch-boxes` image | 7.2.9-arch1-1 |
| `nixos-6.12` | NixOS (nixos-unstable), `linuxPackages_6_12` | 6.12.112 |
| `nixos-7.2` | NixOS (nixos-unstable), `linuxPackages_latest` | 7.2.9 |

- `proc-devices-boot`: `/proc/devices` after the boot.
- `proc-devices-providers`: `/proc/devices` after `modprobe` of `sg`,
  `bsg`, `nvme_core`, `tpm`, `mtd`, `vfio`, `uio` and `mmc_block`, the
  modules that register the character devices the device program denies by
  name. Fedora 45 Cloud ships no `mtd`, `uio` or `mmc_block` module.
- `modules.builtin` and `modules.dep`: excerpts of the kernel's files, its
  first ten lines and every line of those modules and of the modules they
  depend on.

## Device-mapper replies (`dm/`)

The replies of Linux 6.12 to `DM_LIST_DEVICES` and `DM_TABLE_STATUS`
(with `DM_STATUS_TABLE_FLAG`), as hex, header included, up to the
`data_size` the kernel set (at least the header). The devices were made
with `dmsetup` over a loop device (7:0):

- `fence-linear` (254:0): `0 8192 linear 7:0 2048`;
- `fence-crypt` (254:1): `0 4096 crypt aes-xts-plain64 <key> 0 254:0 0 1
  sector_size:4096`, where the key is the test key 00 01 02 ... 3f;
- `fence-two` (254:2): `0 1024 linear 7:0 16384` and
  `1024 1024 linear 7:0 32768`.

`table-crypt-full` and `list-devices-full` are the replies to buffers too
small for them: the kernel set `DM_BUFFER_FULL_FLAG` and a `data_size`
below the header's size.

## The configuration (`nails.conf`, `crypt-params.txt`)

`nails.conf` is the golden `/nails.conf` of `src/conf_tests.rs`, which the
kexec harness's configuration writer (`nix/kexec-tests/py/nails_kexec/conf.py`)
must write byte for byte for the same inputs. `crypt-params.txt` lists dm-crypt
parameters a crypt line may and may not carry, among them every spelling of a
refused word the kernel would still read as that word; the parser and the
harness's writer must give each case its verdict. Neither is a capture.

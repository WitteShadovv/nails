# Storage backends

`nails` never creates, encrypts or unlocks the volume. You do that with
`cryptsetup` or VeraCrypt. For a LUKS2 volume the release archive has
[a script](kexec-install.md#with-the-script) that runs `cryptsetup` for you. The backend you choose decides what someone who
reads the disk can learn from it. This page lists what the entry takes and what
each choice shows.

The examples use the mapping name `data` and the mount point `/run/data`. Keep
yours neutral too and give the file system no label.

**Contents:** [What the entry takes](#what-the-entry-takes) ·
[Per backend](#per-backend-summary) ·
[What the checks look at](#backend-detection-in-preflight) ·
[Host traces](#common-host-traces) ·
[Deniability hazards](#deniability-hazards)

## What the entry takes

The volume is **dm-crypt over a partition or a whole disk with ext4 in it** and
nothing else between them. ext2 and ext3 work too.

| Backend | Taken | Tested in |
|---|---|---|
| LUKS2 | yes, but its header has to be accepted | most VM tests, on virtio, NVMe, SATA, USB and SD |
| LUKS1 | yes, the same as LUKS2 | `kexec-fence-f4` |
| VeraCrypt hidden volume, opened with `cryptsetup --type tcrypt` | yes | `kexec-fence-v1`, `kexec-flow-v1` |
| VeraCrypt volume opened by VeraCrypt itself with the kernel's dm-crypt (Argon2id too) | yes | `kexec-fence-v2`, `kexec-flow-v2` |
| Plain dm-crypt | yes | `kexec-fence-f2` |
| LUKS with a detached header | yes, by its design | nothing |
| An encrypted container file, or crypt layers on Linux software RAID (md) | no (`stack-disk`) | |
| LVM, multipath or dm-integrity above or below the crypt layer (LUKS2 with its integrity option too), or md above it | no (`stack-not-crypt`) | |
| LRW mode | no (`crypt-cipher`) | |
| xfs, btrfs, f2fs, ZFS, FUSE and network file systems | no (`volume-filesystem`) | |
| A disk behind Thunderbolt or USB4 | no (`disk-tunnel`) | |

"Taken" means that NAILS can start a session from it. It does not mean that
the volume is deniable.

The volume must also be storage of its own. `hidden-volume` refuses a volume
that lies on storage the decoy uses or that is mounted at a second place.

## Per-backend summary

| | VeraCrypt hidden volume | LUKS2 | Plain dm-crypt |
|---|---|---|---|
| **What the disk shows** | random-looking data that the outer volume is there to explain | a header that says "encrypted volume" | random-looking data with nothing to explain it |
| **Settings line needed** | none | `accept-visible-header` | none |
| **Main risk** | writing to the outer volume can destroy the hidden one | the header | a mistyped passphrase or option opens garbage without an error |

### VeraCrypt hidden volume on a whole device

Make the outer and the hidden volume with VeraCrypt on another computer. Put
them on a partition or a whole disk and not in a file. Format the hidden volume
as ext4. Open and mount it on the decoy:

```bash
sudo cryptsetup open --type tcrypt --veracrypt --tcrypt-hidden /dev/sdX2 data
sudo mkdir -p /run/data
sudo mount /dev/mapper/data /run/data
```

- cryptsetup cannot protect the hidden volume while the outer one is open for
  writing. Put the decoy files into the outer volume once, when you make it.
  Later open it read-only.
- VeraCrypt's own
  [requirements for hidden volumes](https://veracrypt.jp/en/Security%20Requirements%20for%20Hidden%20Volumes.html)
  say to use one under Linux only from a live system whose writes stay in RAM.
  With NAILS you unlock the volume on an installed decoy, so that condition is
  not met. Weigh that for your own case.

### VeraCrypt volumes made with Argon2id

VeraCrypt 1.26.29 and newer can protect a volume with Argon2id ("Argon2" in
the wizard) instead of PBKDF2. When this was last checked on 2026-11-25, no
released cryptsetup could open such a volume. It prints
`No device header detected with this passphrase.` as it does for a wrong
passphrase. This includes the cryptsetup of every decoy NAILS supports and of
Tails.

So keep the wizard's default (PBKDF2) for both volumes. To change a volume you
already made, use VeraCrypt's *Set Header Key Derivation Algorithm* on another
computer. The alternative is to install VeraCrypt itself on the decoy. That is a
trace of its own.

### LUKS2

```bash
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mkdir -p /run/data
sudo mount /dev/mapper/data /run/data
```

- `--disable-keyring` keeps the key where the entry can carry it. Without it
  `activate` asks for the passphrase once more to refresh the mapping
  (`crypt-keyring`).
- The header at the start of the partition says that an encrypted volume is
  there, so you need a believable reason for it. `activate` refuses it until
  the settings file has `accept-visible-header`.
- A detached header (`luksFormat --header <file>`) leaves no header on the
  disk. Fill the partition with random data first.

### Leftover LUKS headers

If a partition held a LUKS volume before, its old headers can still be there.
One is at the start. LUKS2 has a second one 16 KiB to 4 MiB further in.
`backend-detect` warns when it finds one that does not belong to the open
volume. Overwrite it only if it lies before the start of the current volume's
data (`cryptsetup luksDump <header file>` shows that offset). Otherwise make
the volume again. NAILS never writes to the device itself.

## Backend detection in preflight

`check` and `activate` read the volume's device stack:

- `backend-detect` **refuses** while discards can reach the volume or when it
  cannot tell. It warns about:
  - a leftover LUKS header
  - a LUKS2 token that names how the volume is unlocked (`systemd-tpm2`,
    `systemd-fido2`, `systemd-pkcs11`)
  - a loop device that stays bound
- `outer-volume` **warns** while another VeraCrypt mapping of the same device
  is open for writing. VeraCrypt 1.26.30 and newer names its mappings so that
  this can be told. It may miss those of older versions.
- The stack itself is judged by the identifiers in
  [What the entry takes](#what-the-entry-takes) and in
  [kexec-refusals.md](kexec-refusals.md#the-hardware-and-the-volume).

## Partition type

Give the volume's partition the generic Linux type. At the decoy's next boot
systemd can mount a partition typed as `/home`, `/srv`, `/var` or `/var/tmp`, or
use one typed as swap. The type also shows in the partition table. On a disk the
decoy boots from, the entry refuses those types (`backend-partition-type`).

## Common host traces

Unlocking any volume on the decoy leaves the same traces there:

- Shell history names the tool, the partition and the mapping. Type with
  history off ([how](operator-guide.md#history-off-on-the-decoy)).
- The journal gets every `sudo` command line and the kernel's messages about the
  mapping. It has to be in RAM.
- Desktop tools keep state and may offer to save the passphrase. Unlock in a
  terminal.
- A line in the decoy's configuration names the volume. Never list it in
  `/etc/crypttab`, `/etc/fstab` or the NixOS configuration of the decoy. The
  entry refuses while one names it (`backend-entries`,
  `suspicious-nails-reference`).

If you unlocked the volume and do not enter, close it again with
`sudo umount /run/data` and then `sudo cryptsetup close data`. After an entry
there is nothing to close.

## Deniability hazards

### Discards (TRIM)

A discard tells the drive that a block is unused. dm-crypt passes discards on
only when the mapping was opened with `--allow-discards`. Never use that option:

- On the hidden volume, discards leave a map of what is used inside space that
  should look random.
- On the outer volume, its file system discards its free space. The hidden
  volume lies there, so this can destroy it.

LUKS2 can store the option in its header. `cryptsetup luksDump` must say
`(no flags)`. To remove a stored one, run
`cryptsetup refresh --persistent data` without `--allow-discards`.

### Old copies

An SSD keeps old copies of blocks for a while. So do snapshots and backups of
the disk. Someone with two images of the disk from different times can see that
space changed which should have been unused. That is
[out of scope](threat-model.md#out-of-scope) and no backend prevents it.

### Container files

NAILS takes none (`stack-disk`), and the refusal comes too late to leave no
trace. Mounting the volume writes to the file. Starting `nails` from it reads
the file. On most systems that already changes the file's access time on the
decoy's disk before the program can refuse. So do not try it out on the decoy.

A container file also shows by its size and its timestamps, and a copy-on-write
file system keeps old versions of it. VeraCrypt 1.26.6 to 1.26.28 could write
plain zero sectors into a new container file that holds a hidden volume
([GHSA-jjcr-75w7-58jp](https://github.com/veracrypt/VeraCrypt/security/advisories/GHSA-jjcr-75w7-58jp)).
Make such a container again with a newer version.

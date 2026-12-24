# First install from Tails

[Tails](https://tails.net) is a live system: it starts from a USB stick, runs from memory and
forgets everything when it shuts down. It connects through Tor and unlocks VeraCrypt and LUKS
volumes. That makes it a good place for the first installation of NAILS, which has to happen
outside the decoy system (see [Where to verify](verify-release.md#where-to-verify)). This page goes
through it with Tails 7, the current version in October 2026. Later updates come from inside a
hidden session instead (see [Updating NAILS](operator-guide.md#updating-nails)).

## Before you start

- **A Tails USB stick.** [tails.net](https://tails.net/install/) explains how to make one.
- **The hidden volume, made beforehand.** Tails can unlock VeraCrypt volumes but cannot create
  them: make a VeraCrypt volume with VeraCrypt on another computer. The hidden volume's file
  system must be ext4 (see [What the entry takes](backends.md#what-the-entry-takes)).
- **PBKDF2, not Argon2id.** When you make the outer and the hidden volume in VeraCrypt, keep its
  default KDF or choose any entry other than Argon2. Tails unlocks VeraCrypt volumes with the
  cryptsetup of Debian 13 (2.7.5), which cannot open a volume made with Argon2id, and neither can
  that of any decoy NAILS supports. Tails would refuse your correct password with the same error as a
  wrong one. [VeraCrypt volumes made with Argon2id](backends.md#veracrypt-volumes-made-with-argon2id)
  has the versions and says how to change a volume you already made.
- **A drive or partition of its own** for the volume, not a container file: the
  entry takes no container files. Do not use Tails to mount the decoy's own file
  systems: mounting writes to them.

Before you choose the volume's passphrase, read
[Passphrase strength](operator-guide.md#passphrase-strength).

## 1. Start Tails

Start Tails, on another computer if the hidden volume is on an external drive: then the first
installation does not touch the decoy computer at all. On the Welcome Screen, set an administration
password (Tails offers this under its additional settings; see Tails' own Welcome Screen
documentation for the exact steps). Copying NAILS onto the hidden volume needs `sudo`, and Tails
cannot set the password once it has started. Then connect to Tor.

## 2. Unlock the hidden volume

Unlock the hidden volume, not the outer one. Opening a VeraCrypt volume outside the VeraCrypt
application — as you do here, through the system's disk tools — gives no hidden-volume protection,
so a write to the outer volume could overwrite the hidden one; never unlock or write to the outer
volume from Tails.
The Tails guide to [VeraCrypt volumes](https://tails.net/doc/encryption_and_privacy/veracrypt/) has
the steps for a partition: give the hidden volume's
password and choose to unlock the hidden volume. A LUKS2 volume on an external drive unlocks from
the dialog that appears when you plug the drive in.

Tails mounts the volume in a folder under `/media/amnesia/`, named after the filesystem's label, or
its UUID when it has none. The commands below use `/media/amnesia/data`; put in your folder's name.

## 3. Download the release

This page describes NAILS 0.4.0, which is not released yet. No published release
has the design these documents describe, so until 0.4.0 is out there is nothing
to download here: build the programs on another computer instead
([The programs](kexec-install.md#the-programs)) and skip to step 5.

Open Tor Browser and download the release archive, `checksums.txt` and
`provenance.sigstore.json` for the release you are installing from the
Releases page into a folder in your Home folder. In Tails that folder is in memory and is gone at
shutdown. Do not save the files in the Persistent Storage, if you have one: it would keep them on
the Tails stick.

## 4. Check the download

Open a terminal (Apps ▸ System Tools ▸ Console), change to that folder and follow
[Verify a release](verify-release.md):

- **The checksum check** works in Tails as written.
- **The provenance check** uses `cosign` (see [Verify a release](verify-release.md)). Tails does not
  include it, and the distribution packages Tails can install for the session are older than the
  version that guide requires, so run the provenance check for the same release on another computer
  you trust before you run `nails` for the first time on the decoy. Until then only the checksum has been checked, and it does not say who built the file.

## 5. Copy NAILS onto the hidden volume

Unpack the two programs from the archive you checked, in the folder it is in:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
sudo tar -xzf $release.tar.gz -C /media/amnesia/data \
  --strip-components=1 $release/nails $release/nails-init
```

`tar` run with `sudo` leaves the programs owned by root and writable by root
alone. The volume's top directory must be root's too: if your account owns it,
run `sudo chown root:root /media/amnesia/data`.

## 6. Close the volume and shut down

Eject the volume with the eject button next to it in the sidebar of Files, then shut down Tails.

## Next

Prepare the decoy as [its distribution's section](kexec-install.md#what-the-decoy-needs)
says and restart it. Then unlock and mount the volume there
([backends.md](backends.md#per-backend-summary)) and continue with `init`.

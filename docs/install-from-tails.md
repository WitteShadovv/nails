# First install from Tails

[Tails](https://tails.net) is a live system that starts from a USB stick. It runs from memory and
forgets everything when it shuts down. It also connects through Tor and unlocks VeraCrypt and LUKS
volumes. That makes it a good place for the first installation of NAILS, which has to happen outside
the decoy ([why](verify-release.md#where-to-verify)). This page uses Tails 7, the current version in
October 2026. Later [updates](operator-guide.md#updating-nails) come from inside a hidden session.

## Before you start

- **A Tails USB stick.** [tails.net](https://tails.net/install/) explains how to make one.
- **The hidden volume, made beforehand.** Tails can unlock VeraCrypt volumes but cannot create
  them. Make a VeraCrypt volume with VeraCrypt on another computer. The hidden volume's file
  system must be ext4 (see [What the entry takes](backends.md#what-the-entry-takes)).
  For a LUKS2 volume with a visible header, skip steps 2 and 5 and run the archive's
  [script](kexec-install.md#with-the-script) in Tails after step 4. It closes the volume itself, so
  step 6 is only the shutdown. For a NixOS decoy that section says how to add the flake first.
- **PBKDF2, not Argon2id.** When you make the outer and the hidden volume in VeraCrypt, keep its
  default KDF or choose any entry other than Argon2. Tails uses the cryptsetup of Debian 13 (2.7.5),
  which cannot open a VeraCrypt volume made with Argon2id. Neither can that of any decoy NAILS
  supports. Tails would refuse your correct password with the same error as a
  wrong one. [VeraCrypt volumes made with Argon2id](backends.md#veracrypt-volumes-made-with-argon2id)
  has the versions and says how to change a volume you already made.
- **A drive or partition of its own** for the volume. The entry takes no container files.

Do not use Tails to mount the decoy's own file systems, because mounting writes to them.

Before you choose the volume's passphrase, read
[Passphrase strength](operator-guide.md#passphrase-strength).

## 1. Start Tails

Start Tails. If the hidden volume is on an external drive, use another computer. Then the first
installation does not touch the decoy computer at all.

On the Welcome Screen, set an administration password under the additional settings. Copying NAILS
onto the hidden volume needs `sudo`, and Tails cannot set the password once it has started. Then
connect to Tor.

## 2. Unlock the hidden volume

Unlock the hidden volume. Never unlock or write to the outer one from Tails. Here you open a
VeraCrypt volume through the system's disk tools and not with VeraCrypt itself. That gives no
hidden-volume protection, so a write to the outer volume could overwrite the hidden one.

The Tails guide to [VeraCrypt volumes](https://tails.net/doc/encryption_and_privacy/veracrypt/) has
the steps for a partition. Give the hidden volume's password and choose to unlock the hidden volume.
A LUKS2 volume on an external drive unlocks from
the dialog that appears when you plug the drive in.

Tails mounts the volume in a folder under `/media/amnesia/`. The folder is named after the file
system's label, or its UUID when it has none. The commands below use `/media/amnesia/data`. Put in
your folder's name.

## 3. Download the release

Until 0.4.0 is released, build the programs on another computer instead
([The programs](kexec-install.md#the-programs)) and skip to step 5.

Open Tor Browser and download the release archive, `checksums.txt` and
`provenance.sigstore.json` from the Releases page into a folder in your Home folder. In Tails that
folder is in memory and is gone at shutdown. Do not save the files in the Persistent Storage, because
it would keep them on the Tails stick.

## 4. Check the download

Open a terminal (Apps ▸ System Tools ▸ Console), change to that folder and follow
[Verify a release](verify-release.md):

- **The checksum check** works in Tails as written.
- **The provenance check** uses `cosign`. Tails does not include it, and the packages Tails can
  install for the session are older than the version that guide requires. Run this check for the same
  release on another computer you trust before you run `nails` for the first time on the decoy. The
  checksum alone does not say who built the file.

## 5. Copy NAILS onto the hidden volume

Unpack the two programs from the archive you checked, in the folder it is in:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
sudo tar -xzf $release.tar.gz -C /media/amnesia/data \
  --strip-components=1 $release/nails $release/nails-init
```

`tar` run with `sudo` leaves the programs owned by root and writable by root alone. The volume's top
directory must be root's too. If your account owns it, run
`sudo chown root:root /media/amnesia/data`.

For a NixOS decoy, write [the volume's flake](kexec-install.md#the-volumes-system) now too.
Make the folder `nixos` on the volume with `sudo` and put `flake.nix` in it. On the decoy that
folder is then `/run/data/nixos`.

## 6. Close the volume and shut down

Eject the volume with the eject button next to it in the sidebar of Files, then shut down Tails.

## Next

Prepare the decoy as [its distribution's section](kexec-install.md#what-the-decoy-needs)
says and restart it. Then unlock and mount the volume there
([backends.md](backends.md#per-backend-summary)),
[run `check`](kexec-install.md#check-before-you-install) and continue with `init` on NixOS or
`init --clone` on the others.

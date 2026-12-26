# Moving from a release before 0.4.0

Releases before 0.4.0 entered a hidden session with a soft-reboot. The decoy's own
system started again on an overlay, and the session's files went into a layer on the
hidden volume. That is gone. `nails activate` now shuts the decoy down and starts a
separate system from the volume ([how](threat-model.md#how-a-session-runs)).

The commands kept their names, but an old volume does not work as it is. Your files do
not move by themselves. Follow this guide before you replace the program.

Moving from 0.2.0 works the same way. End its session with its own `nails deactivate`
first.

## What changes for you

| | Before 0.4.0 | Now |
|---|---|---|
| The session's system | the decoy's, on an overlay | the volume's own: a NixOS configuration, or a copy of the decoy |
| Accounts and home | the decoy's | the volume system's own, with new passwords |
| The programs | `nails` | `nails` and `nails-init`, side by side |
| The volume | several kinds | dm-crypt over a partition or a whole disk, ext4 inside, nothing between |
| Distributions | NixOS, Debian, Ubuntu, Fedora | the same, and Arch |
| `init` | `init <mount point>` | `init <volume>/nixos#<name>` on NixOS, `init --clone` elsewhere |
| In the session | `sudo <mount>/nails ...` | `sudo /nails ...` |
| The end | a power-off | a power-off |

Some commands and options are gone. `recover`, `rehearse`, `discard` and the options of
the old engine (`--json` for the entry's commands, `--overlay-only`,
`--allow-persistent-decoy` and the rest) are refused with a line that names this guide.

| Gone | Instead |
|---|---|
| `recover` | There is nothing to recover. A stopped entry leaves the decoy as it was or powers off. `activate --cancel` unloads a kernel that stayed loaded. |
| `rehearse` | No replacement yet. `verify --offline --examiner` checks an image of the decoy for known traces. |
| `discard` | Delete the file in the session. |
| `--allow-...` | No replacement. The checks have no overrides. |
| most keys of `nails.toml` | They have [no effect any more](configuration.md#nailstoml). The entry reads `etc/nails/kexec.conf`. |

`emergency` is the exception. Every line whose command is `emergency` still powers
off, whatever options it holds.

## Panic keys and shortcuts

Look for units, key bindings and scripts in your old hidden system that end a session.
Take them out of the new one.

- The old operator guide's panic unit ran `/run/overlay-runtime/control`. That
  file does not exist in a session any more. The unit still powers off, but only
  because its `FailureAction` does.
- A unit that runs `<mount>/nails emergency` with an old path does **nothing**
  when that path is not there, unless it has a `FailureAction` of its own. In
  a session the program is `/nails`.
- The session has quick endings of its own. Press Ctrl+Alt+Backspace twice or close the
  lid. Test the one you want to use before you need it.

## Before you start

1. Back up the files you need from inside an old session. Do it before you replace the
   program, because only the old one can enter an old session. The new session cannot
   unlock an encrypted drive (LUKS, BitLocker, VeraCrypt), so it could not read a
   backup on one. Write an encrypted archive to an ordinary USB drive with the `tar`
   and `gpg` commands of [Backups](operator-guide.md#backups). An old session has no
   `unfence`, so mount the drive there as usual.
2. Check the volume. Open it as you do now and look at it:

   ```bash
   lsblk -o NAME,TYPE,FSTYPE /dev/sdX
   ```

   It can stay only if it is one crypt layer with `ext4`, `ext3` or `ext2` in it, directly
   on a partition or a whole disk. VeraCrypt's two layers for a hidden volume are fine
   too. A file container, LVM, md, an integrity layer or another file system needs a new
   volume.
3. Prepare the decoy and the computer as [kexec-install.md](kexec-install.md) says.
   The new rules are an IOMMU, graphics that start again warm, no hardware watchdog and
   no firmware event log.
4. Get `nails` and `nails-init` from one release on another computer or a live system
   ([The programs](kexec-install.md#the-programs)).

## Path 1: keep the volume (NixOS)

This is for a NixOS decoy and a volume of the right shape. Do steps 1 to 4 on the other
computer or live system where you got the programs. On the decoy, a file or an editor's
history can be recovered.

1. Unlock the volume and mount it at `/run/data`.
2. Move the old program and its window out of the way and put the new programs in
   place. Leave out the line with `gui` if you did not install the window:

   ```bash
   sudo mkdir /run/data/old
   sudo mv /run/data/nails /run/data/old/
   sudo mv /run/data/gui /run/data/old/
   sudo cp --remove-destination nails nails-init /run/data/
   sudo chmod 0755 /run/data/nails /run/data/nails-init
   ```

   The old program does not work from the new place. It is only there in case
   you have to move it back.
3. Write a NixOS configuration for the volume's system. Put it in a flake on the volume
   that only root can write, for example `/run/data/nixos-new`. Do not reuse the old
   hidden flake, because it was built around a module that no longer exists. Leave the
   old [panic unit](#panic-keys-and-shortcuts) out.
4. If the volume needs it, write the
   [settings file](kexec-install.md#the-settings-file)
   (`accept-visible-header` for a LUKS volume).
5. Close the volume. On the decoy, with the shell's history off,
   [open and mount it](kexec-install.md#opening-the-volume-on-the-decoy).
   [Check first](kexec-install.md#check-before-you-install), install the system, check
   again and enter for the first time:

   ```bash
   sudo /run/data/nails check
   sudo /run/data/nails init /run/data/nixos-new#<name>
   sudo /run/data/nails check
   sudo /run/data/nails activate
   ```

   The first `check` also sees what the old release left on the volume, so it can report
   more about the volume than `kernel-none`.

6. In the session the volume is `/`. The files your old sessions changed are
   below `/root/upper`, for example `/root/upper/home/<you>`. Copy what you
   need into your new home as root and give it to your new account with
   `chown`. Or restore it from the encrypted archive
   ([Backups](operator-guide.md#backups)).
7. When everything is there, delete what is left of the old release:
   - `/old`
   - `/root/upper`, `/root/work`, `/root/mounts` and `/root/cache`
   - `/config`, `/logs`, `/reports` and `/state.json`
   - the old flake (`/nixos`)

No test covers this path from end to end.

## Path 2: a new volume (every other case)

`init --clone` needs an empty file system, so Debian, Ubuntu, Fedora and Arch
always take this path. So does a volume whose shape no longer fits.

1. Keep the old volume until the new one works.
2. Make the new volume on another computer
   ([The volume](kexec-install.md#the-volume)).
3. There, put `nails` and `nails-init` on it, and for NixOS the flake. Then, on
   the decoy, [open and mount it](kexec-install.md#opening-the-volume-on-the-decoy),
   [run `check`](kexec-install.md#check-before-you-install) and then `init --clone`,
   or on NixOS `init /run/data/nixos#<name>`. Then run `check` again and `activate`.
4. A clone is a copy of the decoy. Packages, settings and units you added in old
   sessions are not in it. That includes your [panic key](#panic-keys-and-shortcuts), so
   use the session's own endings.
5. In the session, restore your files from the encrypted archive
   ([Backups](operator-guide.md#backups)).
6. Wipe the old volume, or keep it as a backup. A second encrypted volume on
   the computer is a trace of its own.

## What does not carry over

- **The decoy's accounts and homes.** The session no longer sees the decoy's
  home. A clone has the same account names with a new password and empty
  homes.
- **Packages installed in old sessions.** Put them into the NixOS configuration or
  install them in the clone.
- **The old hidden flake and `nails.toml`.** Write a new flake. You need no
  `nails.toml`.

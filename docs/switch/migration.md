# Moving from the soft-reboot entry to design A

> **For the switch.** This guide moves a hidden volume set up for the
> soft-reboot entry (`nails activate`) to design A, the entry by kexec
> (`nails-kexec activate`), once the switch commit makes design A the
> default. Until that commit lands, design A is an unreleased preview that
> makes no safety claim: keep using the soft-reboot entry as the
> [operator guide](../operator-guide.md) describes it.

## What changes for you

| | Soft-reboot entry | Design A |
|---|---|---|
| What runs in the session | the decoy's kernel, with a whole-root overlay over the decoy's disks | the volume's own kernel and system; no decoy disk is mounted |
| What the volume holds | the engine `nails`, `config/nails.toml`, the hidden flake and the overlay's layers (`root/upper`, `root/work`, `root/mounts`, `root/cache`), `state`, `logs` | a whole system: a NixOS system in the volume's own Nix store, or a copy of the decoy (`init --clone`), with `nails-kexec` and `nails-init` |
| The volume's shape | several backends, file containers included ([backends.md](../backends.md)) | dm-crypt over a partition or a whole disk, ext4 inside, nothing between |
| Distributions | NixOS, Debian, Ubuntu, Fedora (Arch refused) | NixOS, Debian 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45, Arch |
| The end | `deactivate` or `emergency`, a power-off | the same names on the volume's `/nails`, and the chord or the lid; every end is a power-off |
| Commands | `sudo <mount>/nails ...` | `sudo <mount>/nails-kexec ...` on the decoy, `sudo /nails ...` in the session |

Your hidden files do not move by themselves. The soft-reboot session keeps
them in the overlay's upper layer on the volume (`<mount>/root/upper`); the
design A session runs a system of its own and does not read that layer.

## Before you start

1. **Make a backup** of the files you need, from inside a soft-reboot
   session, to a second encrypted drive prepared elsewhere
   ([Backups](../operator-guide.md#backups)). The steps below may make a new
   file system on the volume.
2. **Check the volume's shape.** Open it as you do now and look at its stack:

   ```bash
   lsblk -o NAME,TYPE,FSTYPE /dev/sdX
   ```

   Design A takes the volume as it is only when it is crypt layers alone
   (one, or VeraCrypt's two for a hidden volume) directly on a partition or
   a whole disk, with `ext4` in it. A VeraCrypt
   file container, a volume on LVM or md, an integrity layer and any other
   file system need a new volume (below).
3. **Check the decoy.** Design A has rules of its own for the decoy and the
   hardware: an IOMMU, graphics that start again warm, no hardware watchdog,
   no firmware event log. Read [the decoy requirements](decoy-requirements.md)
   and prepare the decoy before you unlock the volume.
4. **Build both programs** on another machine or in a session, from one
   build: `nix build .#nails-kexec` and `nix build .#nails-init`.

## Path 1: keep the volume (NixOS, a volume of the right shape)

A NixOS volume of the right shape can hold both entries. `init` makes a link
`<mount>/nails` to `nails-kexec`, where the engine lives now, so the engine
moves first. `init` refuses (`init-link-taken`) while anything else is at
`<mount>/nails`.

1. Unlock and mount the volume with `cryptsetup open --disable-keyring`.
2. Move the engine and its window folder into a folder of their own, and put
   both kexec programs beside it, root's:

   ```bash
   sudo mkdir /mnt/data/engine
   sudo mv /mnt/data/nails /mnt/data/engine/nails
   sudo mv /mnt/data/gui /mnt/data/engine/gui        # if you have the window
   sudo install -m0755 kexec/bin/nails-kexec init/bin/nails-init /mnt/data/engine/
   ```

3. Move the engine's configuration beside it, and set the volume's mount
   point in it, since the engine takes the folder of its file for the volume
   otherwise:

   ```bash
   sudo mkdir /mnt/data/engine/config
   sudo mv /mnt/data/config/nails.toml /mnt/data/engine/config/nails.toml
   ```

   Then set `hidden_volume_root = "/mnt/data"` in that file by hand.
   `config set` from the folder refuses until the file names the mount point
   there.
4. Change every command line, unit and shortcut that names
   `<mount>/nails` to `<mount>/engine/nails`. A panic unit of an older guide that runs `<mount>/nails emergency --poweroff` still powers off: every line whose verb is `emergency` does, whatever options it holds. The current
   [panic unit](../operator-guide.md#panic-switch) runs the RAM copy and
   needs no change.
5. Write a NixOS configuration for the volume's system, a flake's
   `nixosConfigurations.<name>`, kept where only root can write. The hidden
   flake of the soft-reboot entry is built around the engine's hidden module;
   using it with `init` is not tested, so start from your decoy's
   configuration or a new one.
6. Write the settings file the volume needs (`accept-visible-header` for a
   LUKS volume, `accept-drive-log <serial>` for a logging NVMe drive), then
   run `init`:

   ```bash
   sudo /mnt/data/engine/nails-kexec init /path/to/flake#<name>
   ```

7. Run `sudo /mnt/data/engine/nails-kexec check` until it reports ready, then
   make the first entry as a trial
   ([the operator guide](operator-guide.md#the-first-entry)).
8. In the session, copy your files from the backup drive into the new
   system (plug it in after the session started and open it with
   `nails-kexec unfence`, [Removable media](operator-guide.md#removable-media)).

In the design A session the volume is `/`, so the soft-reboot layers appear
under `/root`, which is also root's home, and the engine at `/engine/nails`.
Remove `root/`, `state/`, `logs/` and the hidden flake from the volume once
you no longer need the soft-reboot entry.

## Path 2: a new volume (any distribution, or a volume of another shape)

`init --clone` copies only onto an empty file system (`clone-not-empty`), so
Debian, Ubuntu, Fedora and Arch always need a new or emptied volume. So does a
volume whose shape design A does not take.

1. Make the backup above, and keep the old volume until the new one works.
2. Make the new volume on storage the decoy does not use, prepared elsewhere,
   as [kexec-install.md](../kexec-install.md#the-volume) shows: dm-crypt over a
   partition or a whole disk, ext4, no discards.
3. Prepare the decoy for its distribution
   ([decoy requirements](decoy-requirements.md#per-distribution)) and restart.
4. Unlock and mount the new volume, put both programs on it, and run `init`
   (NixOS) or `init --clone` (the others), then `check` and the first entry.
5. In the session, copy your files from the backup drive.
6. Wipe the old volume, or keep it as the backup it now is. A second
   encrypted volume on the machine is itself a trace
   ([residue catalog](residue-catalog.md#setup-traces)).

## What does not carry over

- **The engine's settings.** `nails.toml` configures the soft-reboot entry.
  Design A reads only `etc/nails/kexec.conf` on the volume, which has three
  settings ([kexec-install.md](../kexec-install.md#the-settings-file)).
- **Personas and shared decoy accounts.** The design A session is a system
  of its own. A clone has the decoy's accounts, with one new password and
  homes that start empty; a NixOS system has the accounts of its
  configuration, with passwords `init` asks for. The decoy's password
  hashes do not carry over into either.
- **`nails rehearse`, `verify` and `recover`.** They belong to the soft-reboot
  entry. `verify --offline --examiner` still reads a decoy image for setup
  traces; there is no rehearsal of design A yet.
- **Packages installed in hidden sessions.** On NixOS they go into the
  volume's configuration; a clone is updated inside its own session.

## Open points

- A soft-reboot session that builds the hidden system still writes two paths
  on the decoy (Nix's user pool lock and a temporary build directory); the
  fix is in review (#435). Build the volume's system from design A's `init`,
  not from a soft-reboot session.
- `init --clone` replaces whatever is at `<volume>/nails`, the engine
  included, until #438 lands. Do not clone onto a volume that holds the
  engine.

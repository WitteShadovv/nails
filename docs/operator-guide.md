# Operator guide

How to set NAILS up, enter and end a session, and what to do when something
goes wrong. What NAILS promises, and where it stops, is in the
[threat model](threat-model.md). The commands for each distribution are in
[kexec-install.md](kexec-install.md), and every refusal, with its fix, is in
[kexec-refusals.md](kexec-refusals.md).

The examples use the mapping name `data` and the mount point `/mnt/data`.

**Contents:** [Where each step runs](#where-each-step-runs) ·
[Setting up](#setting-up) · [The first entry](#the-first-entry) ·
[In the session](#in-the-session) · [Ending the session](#ending-the-session) ·
[When something goes wrong](#when-something-goes-wrong) ·
[If you are made to unlock the decoy](#if-you-are-made-to-unlock-the-decoy) ·
[Advice for you](#advice-for-you) · [Limits](#limits-to-keep-in-mind)

## How it works

You keep an ordinary computer, the decoy, and an encrypted volume that holds a
whole second system. When you enter, the decoy shuts down and restarts
straight into the volume's system, without going through the firmware and
without mounting any of the decoy's disks. The session runs entirely from the
volume. It ends only in a power-off, and the next power-on starts the decoy.

## Where each step runs

| Step | Where |
|---|---|
| Make the volume, get and verify NAILS | another computer, or a live system such as Tails |
| Prepare the decoy | the decoy, before you unlock the volume |
| `init` or `init --clone`, once | the decoy, with the volume mounted |
| `check`, `activate` | the decoy, as root, from the volume |
| Work, `deactivate`, `emergency` | the session |
| Update NAILS | another computer or a session, never the decoy |

### Where setup happens

Make the volume on another computer, on a disk or partition the decoy does not
use. Making it on the decoy leaves traces that NAILS cannot see
([setup traces](residue-catalog.md#setup-traces)).

### Keeping NAILS off the decoy

The `nails` program holds text that identifies it, and a deleted file can be
recovered. Never download, build or copy it onto the decoy's disk, not even for
a moment. Run it from the mounted volume by its full path. The same goes for
these docs: read them on another device.

## Setting up

1. **The computer.** Turn the IOMMU on in the firmware, choose hybrid or
   integrated graphics where the firmware offers it, and turn off a hardware
   watchdog and Intel VMD
   ([details](kexec-install.md#the-computer)).
2. **The decoy.** Prepare it as
   [its distribution's section](kexec-install.md#what-the-decoy-needs) says,
   and restart.
3. **The volume**, made on another computer. An empty ext4 file system on dm-crypt over a partition or a
   whole disk ([backends.md](backends.md)).
4. **The programs.** On that other computer, unpack `nails` and `nails-init` from one
   release archive onto the volume ([the command](kexec-install.md#the-programs)).
   For NixOS, write the volume's flake there too, not in an editor on the decoy.
5. **The volume's system.** On the decoy, open the volume with
   `cryptsetup open --disable-keyring` and mount it. On NixOS, `init /mnt/data/nixos#<name>` builds a
   configuration of your own, kept on the volume, into it. On Debian, Ubuntu, Fedora and
   Arch, `init --clone` copies the running decoy. Both ask for new passwords
   and refuse one that opens an account of the decoy.
6. **The settings file**, `etc/nails/kexec.conf` on the volume, if you need it
   ([configuration.md](configuration.md#the-volumes-settings-file)).

### History off on the decoy

Turn the shell's history off before the first command that names the volume:
`set +o history` in bash, `unset HISTFILE` in zsh, or a new shell started with
`fish --private`. Every command you run with `sudo` also goes to the journal,
which is why the journal has to be in RAM before you start.

## The first entry

1. Run the readiness report. It makes the checks `activate` makes and enters
   nothing:

   ```bash
   sudo /mnt/data/nails check
   ```

   Each refusal has a `fix:` line. Fix what it names and run it again until it
   reports ready. `activate` checks again, so a pass is no promise.
2. Plug in the charger, and leave it plugged in until the session has powered off.
   UPower, which GNOME and KDE Plasma run, writes the battery's charge with the
   time to `/var/lib/upower` on the decoy. A session on battery leaves a charge
   that fell while the computer seems to have been off, and NAILS cannot undo
   that. `activate` warns you when the battery is discharging.
3. Save your work on the decoy. Then:

   ```bash
   sudo /mnt/data/nails activate
   ```

   It checks again, lists the start settings it will not carry over, and goes
   on only when you type `yes`.
4. The decoy shuts down and the screen changes. The first entry with a new
   kernel or firmware is a trial. If the screen stays dark, **wait**: when the
   session's system started but nobody logged in, the computer turns itself
   off after about ten minutes. A kernel that crashed or hung leaves it on, with
   the keys in memory: if it has not turned off after about ten minutes, hold the
   power button. When `activate` said that an update or an SELinux relabel is
   waiting, give it two hours instead ([below](#in-the-session)).
5. Log in as your normal user, with the volume system's password, not the
   decoy's. A login as root alone does not stop the ten-minute limit, not even
   with `su - <user>` after it, and neither does a domain user whose UID is
   below 1000.

On GNOME and KDE Plasma the volume's system shows a marker: a striped dark
image on the desktop and the lock screen. If you do not see it, you are not in
the volume's system.

### What `check` touches

`check` changes no file and leaves nothing mounted. It reads the decoy through a
copy of its mounts that keeps no access times, and starts the decoy's programs
there too. `activate` does the same up to its question. When no check before it refused, it also makes a trial load of the
session's kernel. That load holds no key and is undone at once. As with every `sudo` command, the
journal gets a line.

## In the session

- **The program** is `/nails`: `sudo /nails status`, `sudo /nails deactivate`.
- **The decoy's disks** are closed to every program. You cannot open, mount or
  read them.
- **Updates of the volume's system.** On NixOS, change the configuration and
  run `init` again from the decoy; never run `nixos-rebuild switch` in a Tor
  mode session. Update a clone with its own package manager inside a session.
  An update that installs at a restart (GNOME Software's "Restart & Install",
  `dnf system-upgrade`) powers the computer off instead: run `activate` again,
  and it installs during that start. Nobody can log in meanwhile and the volume
  is open, so stay with the computer. It powers off when the update is done, or
  after two hours even if it is not, which can leave the system half updated
  ([details](kexec-preview.md#an-offline-update)). Then run `activate` once more
  and log in.
- **Sync, backup and remote access.** `activate` and `status` name the services
  they recognise in the volume's system, by name only. What such a client sends
  stays on the other side, and the same account on the decoy can bring it back.
- **There is no suspend.** Suspend and hibernation are off in the session, and the
  suspend key can power the computer off. Leave it alone.

### Removable media

A disk plugged in during the session stays closed until you open it:

```bash
sudo /nails media              # lists each disk and its identity
sudo /nails unfence <identity> # opens one
```

Only a USB disk or an SD card that showed up after the start can be opened.
Open only a disk you plugged in yourself during this session, and check its
name and size in the list first. What you save on it leaves the session with
it. An encrypted disk can be opened but not unlocked, so
[encrypt the files](#backups) you save. Unmount the disk before you unplug it.
A changed card has to be opened again.

## Ending the session

Every end is a power-off. Pick by urgency:

| How | What happens |
|---|---|
| `sudo /nails deactivate`, or the desktop's power-off | an orderly power-off; the desktop's restart powers off too |
| `sudo /nails emergency` | an immediate power-off |
| Ctrl+Alt+Backspace twice within two seconds | an immediate power-off, from the desktop, the lock screen or a text console |
| Closing the lid | the same; a lid that was closed at the start does nothing until it opens and closes |
| Holding the power button | cuts the power; the firmware may record it |

**Save first, whichever you pick.** An orderly power-off stops the programs and
unmounts the volume, but it does not wait for ever: a service gets ten seconds
unless it sets its own time, and after 30 seconds in all the power goes off. The immediate ones
stop no program and unmount nothing. They write out what is waiting in memory for
at most a second, so a file you saved just before can be lost too.

If the screen is not dark within three seconds of an emergency, hold the power
button.

Leave the computer off for a few minutes before anyone else gets it.

### Cold-boot and running-memory attacks

RAM keeps its contents for a while after the power goes, longer when it is
cold. A restart without a power cut keeps them too, so never use the reset
button. Nothing in software protects a running session against someone who can
read its memory.

## When something goes wrong

- **A refusal.** Nothing was entered. Fix what the line names and try again.
  Most refusals leave the volume open; the text says so when it is closed.
- **The computer turned off during the entry.** After the final kernel load
  every failure powers off at once and prints nothing. The decoy's file systems
  replay their journals at its next start. Run `check`, and see the last entry
  with `sudo /mnt/data/nails status`.
- **The session did not arrive.** The next `activate` says so, and offers the
  newest kernel that did arrive, where there is one.
- **A kernel stayed loaded** (`kexec-loaded`). It may hold the volume's keys.
  `sudo /mnt/data/nails activate --cancel` asks for a `yes`, unloads it and
  powers off at once. Save your work first.
- **After an update.** Under Secure Boot or lockdown the session runs the
  decoy's running kernel, so after a kernel update on the decoy install the
  same kernel in the volume's system (`kernel-modules`). A new `nails` needs
  the `nails-init` of the same release beside it, and the volume's system needs
  the new one too (`init-version`, `kernel-hook`):
  [After an update](kexec-install.md#after-an-update) has the commands.
- **The volume is damaged.** Restore from your backup. There is no repair
  command.

## If you are made to unlock the decoy

NAILS is built for this case: you unlock the decoy once, and it is then
examined offline
([threat model](threat-model.md#compelled-disclosure-of-the-decoy)).

- Never use one password for both the decoy and the volume, or for the
  accounts in them.
- Prefer a volume with no visible header.
- End every session with a power-off before the computer can be taken.
- Use the decoy normally between sessions.
- Look at what an examiner would see (below), and remove or be ready to explain
  each trace.

NAILS does not help when you are made to disclose the volume's passphrase,
when the disk is copied more than once and compared, or when the pressure goes
on after the decoy is unlocked.

### Checking the decoy for traces

`verify --offline` looks for known traces on the decoy's file system, and
`--examiner` adds the setup traces. The session cannot read the decoy's disk, so
attach that disk to another computer, or start the computer from a live
system. Make the device read-only first, since even a read-only mount can
write to a disk that was not shut down cleanly:

```bash
sudo blockdev --setro /dev/sdb /dev/sdb2
sudo mount -o ro,noload /dev/sdb2 /mnt/decoy      # ext4
sudo ./nails verify --offline --root /mnt/decoy --examiner --disk /dev/sdb
```

Use `ro,rescue=nologreplay` and the system's `subvol=` for btrfs, and
`ro,norecovery` for XFS and f2fs. If the decoy is encrypted, open it with
`cryptsetup open --readonly` and mount the mapping.

`--deep` also searches the shell histories, the temporary directories and the
desktop's recent-files lists. Run from another system, `verify` cannot know
where the decoy mounted the volume, and lists that as not checked. Name the
path in a file in memory:

```bash
echo 'hidden_volume_root = "/mnt/data"' > /dev/shm/nails.toml
sudo ./nails --config /dev/shm/nails.toml verify --deep --offline --root /mnt/decoy
```

The exit code is 0 when it found nothing it knows, 10 for warnings and 11 for
critical findings. The setup traces count too: a decoy with an encrypted disk
has a LUKS header, so `--examiner` with `--disk` always ends with 10 there.
**A clean result is evidence, not proof**: `verify` knows only the traces it was
written for, and lists the areas it did not check.

## Updating NAILS

Follow the [releases feed](https://github.com/WitteShadovv/nails/releases.atom)
in a session or on another device, never on the decoy. Download and
[verify](verify-release.md) a release there too. Then follow
[After an update](kexec-install.md#after-an-update).

## Removing NAILS

Nothing is installed on the decoy, so there is nothing to uninstall there.

1. Copy what you want to keep to other storage, as [Backups](#backups) says: a
   session cannot unlock another encrypted drive.
2. End the session. From another computer or a live system, overwrite the volume's
   partition or disk with random data. On an SSD old blocks can survive that.
3. The settings you changed on the decoy (a journal in RAM, no swap, kernel
   options) stay until you undo them. On their own they are ordinary choices.
4. Setup traces do not go away with the volume. Look for them as
   [Checking the decoy for traces](#checking-the-decoy-for-traces) says.

## Advice for you

NAILS can check none of this.

### A laptop that was out of your control

This covers a border check, a repair, a seizure, or a laptop left where
someone could work on it.

- Assume that it was changed and that its disks were copied. You cannot prove
  otherwise, and NAILS does not notice it.
- Do not type the volume's passphrase on it, do not attach the volume to it,
  and do not run `nails` from it. Changed firmware or a hardware keylogger can
  record what you type, and reinstalling the decoy removes neither.
- If the volume was on a disk they had, stop writing to that disk. Two copies
  taken at different times can show that unused-looking space changed.
- To get your data back, unlock the volume read-only on a computer you trust,
  copy the files out, and move to new storage with a new passphrase. Do not run
  programs from the old volume.

### Typing the passphrase safely

- `nails activate` can ask for the volume's passphrase in one case: it runs
  `cryptsetup refresh` when the key is in the kernel keyring. Otherwise only
  the unlock tool you started asks for it.
- Never put it on a command line or in a file, and never let a desktop or
  password manager save it.
- Do not type it in view of cameras or other people, or on a computer you
  doubt.

### Passphrase strength

- Use at least seven words picked by dice from a list such as the EFF long
  list, about 90 bits. Take eight for data that must stay secret for many
  years.
- Do not use quotes, names, dates or words you chose yourself.
- Whoever has a copy of the disk can guess for as long as they like.
- Use different passphrases for the decoy, the outer volume and the hidden
  volume.

### Backups

- **A session cannot unlock an encrypted drive.** The fence denies the device
  mapper to every program, also after `unfence`, and `cryptsetup` and the
  desktop need it for a LUKS, BitLocker or VeraCrypt drive. What you copy to an
  ordinary drive as it is, anyone who finds the drive can read. So encrypt the
  backup itself, before it reaches the drive.
- In the session, plug in a USB drive with an ordinary file system that was
  prepared elsewhere (ext4 or exFAT: FAT32 holds no file above 4 GB). Open it
  with [`unfence`](#removable-media) and mount it at `/mnt`, not from the desktop:
  an ext4 drive keeps its last mount point, and the desktop's has your user name
  in it. Then, in bash or zsh, write one encrypted archive of your home, and read
  it back:

  ```bash
  set -o pipefail
  export GPG_TTY=$(tty)
  sudo mount /dev/<partition> /mnt
  tar -C "$HOME" -c -f - . | gpg --symmetric --cipher-algo AES256 --no-symkey-cache \
    | sudo tee /mnt/archive.gpg > /dev/null
  gpg --decrypt --no-symkey-cache /mnt/archive.gpg | tar -t -f - > /dev/null && echo readable
  sudo umount /mnt
  ```

  `gpg` asks for a passphrase: use one of [its own](#passphrase-strength), as
  strong as the volume's. On NixOS add `gnupg` to the configuration first. To
  restore in a session, run
  `gpg --decrypt --no-symkey-cache /mnt/archive.gpg | tar -C "$HOME" -x -f -`.
- Whoever finds the drive sees that it holds an encrypted file, its name, size
  and date, and that it was used. Keep it away from the computer, and never plug
  it into the decoy.
- To copy to an encrypted drive instead, do it outside a session: on another
  computer you trust, never the decoy, unlock the volume read-only and the drive,
  and copy the files.
- Do not copy hidden files while on the decoy, and do not sync them to a cloud
  service.
- Do not keep images of the disk that holds the volume. Comparing an old image
  with the disk can reveal it.
- A header backup opens with the old passphrase for ever. Never keep one on the
  decoy.
- A clone starts with empty home directories, and a NixOS system can be built
  again from its configuration: back up the data and that configuration.

### Network anonymity and Tor

The session uses the computer's own connection. For anonymity use a tool made
for it. The optional [Tor mode](kexec-preview.md#the-tor-mode) sends a NixOS
session through Tor. It hides where you connect, not that you use Tor: if the
decoy never uses Tor, your provider's records of Tor date your sessions.

### SSD wear-levelling

An SSD keeps old copies of blocks, so deleting or overwriting a file does not
remove it for certain. Keep the decoy's disk encrypted, and never allow
discards on a volume that holds hidden data
([backends.md](backends.md#discards-trim)).

## Limits to keep in mind

- NAILS is alpha software, and its automated tests run in virtual machines. Try the
  whole routine on your own computer with nothing at stake first
  ([what has not been validated](threat-model.md#what-has-not-been-validated)).
- There is no built-in rehearsal that searches the decoy's raw disk after a
  session.
- The [residue catalog](residue-catalog.md) lists what NAILS cannot keep off
  the decoy or other records, and the threat model lists the
  [open findings](threat-model.md#open-findings).

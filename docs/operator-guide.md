# Operator guide

This guide covers the daily use of NAILS and what to do when something goes wrong.
The [install guide](kexec-install.md) has the commands for each distribution, and
[kexec-refusals.md](kexec-refusals.md) has the fix for every refusal. What NAILS
protects against is in the [threat model](threat-model.md).

The examples use the mapping name `data` and the mount point `/run/data`.
[These commands](kexec-install.md#opening-the-volume-on-the-decoy) open the volume each day.

**Contents:** [Where each step runs](#where-each-step-runs) ·
[Setting up](#setting-up) · [The first entry](#the-first-entry) ·
[In the session](#in-the-session) · [Ending the session](#ending-the-session) ·
[When something goes wrong](#when-something-goes-wrong) ·
[If you are made to unlock the decoy](#if-you-are-made-to-unlock-the-decoy) ·
[Advice for you](#advice-for-you) · [Limits](#limits-to-keep-in-mind)

## Where each step runs

| Step | Where |
|---|---|
| Make the volume, get and verify NAILS | another computer or a live system such as Tails |
| Prepare the decoy | the decoy, before you unlock the volume |
| `check`, then `init` or `init --clone` once | the decoy, with the volume mounted |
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
a moment. Run it from the mounted volume by its full path. Read these docs on
another device too.

## Setting up

1. Prepare the computer. Turn the IOMMU on in the firmware. Choose hybrid or
   integrated graphics where the firmware offers it. Turn off a hardware watchdog
   and Intel VMD ([details](kexec-install.md#the-computer)).
2. Prepare the decoy as
   [its distribution's section](kexec-install.md#what-the-decoy-needs) says and
   restart it.
3. Make the volume on another computer. It is an empty ext4 file system on dm-crypt
   over a partition or a whole disk ([backends.md](backends.md)). The release archive has
   [a script](kexec-install.md#with-the-script) for a LUKS2 volume, which does step 4 too.
4. On that other computer, unpack `nails` and `nails-init` from one release archive
   onto the volume ([the command](kexec-install.md#the-programs)). For NixOS, write
   the volume's flake there too. Don't write it in an editor on the decoy.
5. On the decoy, open the volume with `cryptsetup open --disable-keyring` and mount
   it. Run `check` and follow its `fix:` lines for the decoy and the computer
   ([what is left](kexec-install.md#check-before-you-install)).
6. On NixOS run `init /run/data/nixos#<name>`, which builds your configuration
   from the volume into it. On Debian, Ubuntu, Fedora and Arch run `init --clone`,
   which copies the running decoy. Both ask for new passwords and refuse one that
   opens an account of the decoy.
7. Write the settings file `etc/nails/kexec.conf` on the volume if you need it
   ([configuration.md](configuration.md#the-volumes-settings-file)). Use
   [the command](kexec-install.md#the-settings-file) and no editor on the decoy.

### History off on the decoy

Turn the shell's history off before the first command that names the volume. Use
`set +o history` in bash, `unset HISTFILE` in zsh or a new shell started with
`fish --private`. A root shell from `su`, `sudo -i` or `sudo -s` keeps a history of its own, so turn
it off there too. If you forgot it in bash or zsh, type `unset HISTFILE` before you close the
terminal. That does not help in a shell that saves each command as it runs.

Every command you run with `sudo` also goes to the journal, so the journal has to be in RAM
before you start.

## The first entry

1. Run the readiness report again. It makes the checks `activate` makes and enters
   nothing:

   ```bash
   sudo /run/data/nails check
   ```

   Each refusal has a `fix:` line. Fix what it names and run it again until it
   reports ready. `activate` makes the checks again later.
2. Plug in the charger and leave it plugged in until the session has powered off.
   GNOME and KDE Plasma run UPower, which writes the battery's charge with the time
   to `/var/lib/upower` on the decoy. After a session on battery the charge has
   fallen while the computer seems to have been off, and NAILS cannot undo that.
   `activate` warns you when the battery is discharging.
3. Do not count on a Thunderbolt 3 dock. Thunderbolt devices are not authorised in a
   session, so a keyboard, mouse or network behind the dock may not work. Use the
   laptop's own keyboard or a USB port.
4. Save your work on the decoy. Then:

   ```bash
   sudo /run/data/nails activate
   ```

   It checks again and lists the start settings it will not carry over. It goes on
   only when you type `yes`.
5. The decoy shuts down and the screen changes. The first entry with a new kernel or
   firmware is a trial. If the screen stays dark, **wait**. When the session's
   system started but nobody logged in, the computer turns itself off after about
   ten minutes. A kernel that crashed or hung leaves it on with the keys in memory.
   So if it has not turned off after about ten minutes, hold the power button. When
   `activate` said that an update or an SELinux relabel is waiting, give it two
   hours instead ([below](#in-the-session)).
6. Log in as your normal user with the password of the volume's system. A login as
   root alone does not stop the ten-minute limit, not even with `su - <user>` after
   it. A domain user whose UID is below 1000 does not stop it either.

On GNOME and KDE Plasma the volume's system shows a striped dark image on the
desktop and the lock screen. If you do not see it, you are not in
the volume's system.

### What `check` touches

`check` changes no file and leaves nothing mounted. It reads the decoy through a
copy of its mounts that keeps no access times. It starts the decoy's programs there
too. It reads the volume the same way. Only the program itself and the link
`/run/data/nails` get a new access time when you start it. When no check before it
refused, it also makes a trial load of the session's kernel. That load holds no key and
is undone at once. As with every `sudo` command, the journal gets a line.

`activate` does all of this too before its question, but the files it reads on the volume
can get a new access time. It also stops abrt, turns off the kernel's crash store and
takes the volume's key out of the kernel keyring if it is there
([for how long](kexec-refusals.md#how-a-refusal-reads)).

## In the session

The program is `/nails` here, for example `sudo /nails status`.

The decoy's disks are closed to every program. You cannot open, mount or read them.

Suspend and hibernation are off. The suspend key can power the computer off, so
leave it alone.

`activate` and `status` name the sync, backup and remote access services they
recognise in the volume's system. They go by the name only. What such a client sends
stays on the other side, and the same account on the decoy can bring it back.

### Updating the volume's system

On NixOS, change the configuration in a session, where it is `/nixos/flake.nix`. Then run
`init` again from the decoy. Don't open it in an editor on the decoy
([why](kexec-install.md#the-volumes-system)). Never run `nixos-rebuild switch` in a Tor
mode session. Update a clone with its own package manager inside a session.

Some updates install at a restart, such as GNOME Software's "Restart & Install" and
`dnf system-upgrade`. In a session that restart powers the computer off. Run
`activate` again and the update installs during that start. Nobody can log in
meanwhile and the volume is open, so stay with the computer. It powers off when the
update is done. It also powers off after two hours when the update is not done, which
can leave the system half updated ([details](kexec-preview.md#an-offline-update)).
Then run `activate` once more and log in.

### Removable media

A disk plugged in during the session stays closed until you open it. The first command
lists each disk with its name and size. For a disk you can open it also shows the
identity. The second opens one:

```bash
sudo /nails media
sudo /nails unfence <identity>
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
| `sudo /nails deactivate`, or the desktop's power-off | an orderly power-off. The desktop's restart powers off too |
| `sudo /nails emergency` | an immediate power-off |
| Ctrl+Alt+Backspace twice within two seconds | an immediate power-off, from the desktop, the lock screen or a text console |
| Closing the lid | the same. A lid that was closed at the start does nothing until it opens and closes |
| Holding the power button | cuts the power. The firmware may record it |

Save first, whichever you pick. An orderly power-off stops the programs and unmounts
the volume. A service gets ten seconds unless it sets its own time, and after 30
seconds in all the power goes off. An immediate power-off stops no program and
unmounts nothing. It writes out what is waiting in memory for at most a second, so a
file you saved just before can be lost too.

If the screen is not dark within three seconds of an emergency, hold the power
button.

If nobody does that and a driver holds up the power-off, the computer restarts into the
decoy. That takes about 30 seconds, or up to two minutes after an orderly power-off or a
closed lid. Turn the computer off then too, because a restart does not clear the memory.

Leave the computer off for a few minutes before anyone else gets it.

### Cold-boot and running-memory attacks

RAM keeps its contents for a while after the power goes, and longer when it is cold.
A restart without a power cut keeps them too, so never use the reset button. No
software protects a running session against someone who can read its memory.

## When something goes wrong

- **A refusal.** Nothing was entered. Fix what the line names and try again. Most
  refusals leave the volume open, and the text says so when it is closed.
- **The computer turned off during the entry.** After the final kernel load every
  failure that NAILS sees powers off at once. If you saw `nails-init: stop` with a
  number, [look it up](kexec-preview.md#the-stop-numbers). When a driver or the volume was
  missing, the number stands for ten seconds. The decoy's file systems replay their
  journals at its next start. Run `check`, and look at the last entry with
  `sudo /run/data/nails status`.
- **The session did not arrive.** The next `activate` says so. On a terminal it can
  offer the newest kernel that did arrive
  ([when](kexec-preview.md#the-entry-journal-and-status)).
- **A kernel stayed loaded** (`kexec-loaded`). It may hold the volume's keys. Save your
  work and run `sudo /run/data/nails activate --cancel`. It asks for a `yes`, unloads
  the kernel and powers off at once.
- **Something stopped working after an update.** Under Secure Boot or lockdown the
  session runs the decoy's running kernel. After a kernel update on the decoy,
  install the same kernel in the volume's system (`kernel-modules`). A new `nails`
  needs the `nails-init` of the same release beside it, and the volume's system needs
  the new one too (`init-version`, `kernel-hook`).
  [After an update](kexec-install.md#after-an-update) has the commands.
- **The volume is damaged.** Restore from your backup. There is no repair
  command.

## If you are made to unlock the decoy

NAILS is built for this case: you unlock the decoy once, and it is then
examined offline
([threat model](threat-model.md#compelled-disclosure-of-the-decoy)).

- Never use one password for both the decoy and the volume or for the accounts in
  them.
- Prefer a volume with no visible header.
- End every session with a power-off before the computer can be taken.
- Use the decoy normally between sessions.
- Look at what an examiner would see (below). Remove each trace or be ready to
  explain it.

NAILS does not help when you are made to disclose the volume's passphrase or when the
pressure goes on after the decoy is unlocked. It does not help either when the disk is
copied more than once and the copies are compared.

### Checking the decoy for traces

`verify --offline` looks for known traces on the decoy's file system, and
`--examiner` adds the setup traces. The session cannot read the decoy's disk, so
attach that disk to another computer or start the computer from a live system. Make
the device read-only first, because even a read-only mount can write to a disk that
was not shut down cleanly:

```bash
sudo blockdev --setro /dev/sdb /dev/sdb2
sudo mount -o ro,noload /dev/sdb2 /mnt/decoy
sudo ./nails verify --offline --root /mnt/decoy --examiner --disk /dev/sdb
```

`ro,noload` is for ext4. Use `ro,rescue=nologreplay` and the system's `subvol=` for
btrfs, and `ro,norecovery` for XFS and f2fs. If the decoy is encrypted, open it with
`cryptsetup open --readonly` and mount the mapping.

`--deep` also searches the shell histories, the temporary directories and the
desktop's recent-files lists. From another system `verify` cannot know where the
decoy mounted the volume and lists that as not checked. Name the path you used in a
file in memory:

```bash
echo 'hidden_volume_root = "/run/data"' > /dev/shm/nails.toml
sudo ./nails --config /dev/shm/nails.toml verify --deep --offline --root /mnt/decoy
```

The exit code is 0 when it found nothing it knows, 10 for warnings and 11 for critical
findings. The setup traces count too. A decoy with an encrypted disk has a LUKS
header, so `--examiner` with `--disk` never ends with 0 there. Without a critical
finding it ends with 10. `verify` knows only
the traces it was written for and lists the areas it did not check. A clean result
does not prove that there are no traces.

## Updating NAILS

Follow the [releases feed](https://github.com/WitteShadovv/nails/releases.atom)
in a session or on another device, never on the decoy. Download and
[verify](verify-release.md) a release there too. Then follow
[After an update](kexec-install.md#after-an-update).

## Removing NAILS

Nothing is installed on the decoy, so there is nothing to uninstall there.

1. Copy what you want to keep to other storage as [Backups](#backups) says. A session
   cannot unlock another encrypted drive.
2. End the session. From another computer or a live system, overwrite the volume's
   partition or disk with random data. On an SSD old blocks can survive that.
3. Undo the settings you changed on the decoy if you want to, such as the journal in
   RAM, the missing swap and the kernel options. On their own they are ordinary
   choices.
4. Look for setup traces as
   [Checking the decoy for traces](#checking-the-decoy-for-traces) says. They do not go
   away with the volume. `verify` does not list an empty folder you once mounted the
   volume on. The [setup traces](residue-catalog.md#setup-traces) name it.

## Advice for you

NAILS can check none of this.

### A laptop that was out of your control

This covers a border check, a repair, a seizure or a laptop left where someone could
work on it.

- Assume that it was changed and that its disks were copied. You cannot prove
  otherwise, and NAILS does not notice it.
- Do not type the volume's passphrase on it. Do not attach the volume to it or run
  `nails` from it either. Changed firmware or a hardware keylogger can record what you
  type, and reinstalling the decoy removes neither.
- If the volume was on a disk they had, stop writing to that disk. Two copies
  taken at different times can show that unused-looking space changed.
- To get your data back, unlock the volume read-only on a computer you trust and copy
  the files out. Move to new storage with a new passphrase. Do not run programs from
  the old volume.

### Typing the passphrase safely

- `nails activate` asks for the volume's passphrase only when the key is in the kernel
  keyring, because it then runs `cryptsetup refresh`. Otherwise only the unlock tool
  you started asks for it.
- Never put it on a command line or in a file. Never let a desktop or a password
  manager save it.
- Do not type it on a computer you doubt or in view of cameras or other people.

### Passphrase strength

- Use at least seven words picked by dice from a list such as the EFF long list. That
  is about 90 bits. Take eight for data that must stay secret for many years.
- Do not use quotes, names, dates or words you chose yourself.
- Whoever has a copy of the disk can guess for as long as they like.
- Use different passphrases for the decoy, the outer volume and the hidden
  volume.

### Backups

A session cannot unlock an encrypted drive. The fence denies the device mapper to
every program, also after `unfence`. `cryptsetup` and the desktop need it for a LUKS,
BitLocker or VeraCrypt drive. Anyone who finds an ordinary drive can read what is on
it, so encrypt the backup itself before it reaches the drive.

Use a USB drive with an ordinary file system that was prepared elsewhere. Take ext4 or
exFAT, because FAT32 holds no file above 4 GB. In the session:

1. Plug the drive in and open it with [`unfence`](#removable-media).
2. Mount it at `/mnt` and not from the desktop. An ext4 drive keeps its last mount
   point, and the desktop's has your user name in it.
3. In bash or zsh, write one encrypted archive of your home and read it back:

   ```bash
   set -o pipefail
   export GPG_TTY=$(tty)
   sudo mount /dev/<partition> /mnt
   tar -C "$HOME" -c -f - . | gpg --symmetric --cipher-algo AES256 --no-symkey-cache \
     | sudo tee /mnt/archive.gpg > /dev/null
   gpg --decrypt --no-symkey-cache /mnt/archive.gpg | tar -t -f - > /dev/null && echo readable
   sudo umount /mnt
   ```

`gpg` asks for a passphrase. Give the archive [one of its own](#passphrase-strength)
that is as strong as the volume's. On NixOS add `gnupg` to the configuration first. To
restore in a session, run
`gpg --decrypt --no-symkey-cache /mnt/archive.gpg | tar -C "$HOME" -x -f -`.

- Whoever finds the drive sees that it was used and that it holds an encrypted file
  with a name, a size and a date. Keep it away from the computer and never plug it into
  the decoy.
- To copy to an encrypted drive, use another computer you trust and never the decoy.
  Unlock the volume read-only and the drive there and copy the files.
- Do not copy hidden files while on the decoy, and do not sync them to a cloud
  service.
- Do not keep images of the disk that holds the volume. Comparing an old image
  with the disk can reveal it.
- A header backup opens with the old passphrase for ever. Never keep one on the
  decoy.
- Back up your data and, on NixOS, the configuration. A NixOS system can be built again
  from it. A clone starts with empty home directories.

### Network anonymity and Tor

The session uses the computer's own connection. For anonymity use a tool made for it.
The optional [Tor mode](kexec-preview.md#the-tor-mode) sends a NixOS session through
Tor. It hides where you connect but not that you use Tor. If the decoy never uses Tor,
your provider's records of Tor date your sessions.

### SSD wear-levelling

An SSD keeps old copies of blocks, so deleting or overwriting a file does not remove
it for certain. Keep the decoy's disk encrypted. Never allow discards on a volume that
holds hidden data
([backends.md](backends.md#discards-trim)).

## Limits to keep in mind

- Make a backup, and practise the whole routine on your own computer with nothing at
  stake before you need it.
- There is no built-in rehearsal that searches the decoy's raw disk after a session.
- The [residue catalog](residue-catalog.md) lists what NAILS cannot keep off the decoy
  or other records. The threat model has the
  [open findings](threat-model.md#open-findings) and
  [where the evidence ends](threat-model.md#where-the-evidence-ends).

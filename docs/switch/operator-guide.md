# Operator guide for design A

> **For the switch.** This guide covers design A, the entry by kexec
> (`nails`), as it is to stand once the switch commit makes it the
> default. Until that commit lands, design A is an unreleased preview that
> makes no safety claim, and the [operator guide](../operator-guide.md) of the
> soft-reboot entry is the one to follow.

What design A promises, and where it stops, is in the
[threat model of design A](threat-model.md). This guide is the practice:
setting up, entering, ending, and what to do when something goes wrong. The
install commands per distribution are in
[kexec-install.md](../kexec-install.md), and every identifier the program
prints, with its fix, in [kexec-refusals.md](../kexec-refusals.md).

## The idea in one paragraph

You keep an ordinary computer, the decoy, and an encrypted volume that holds
a whole second system. When you enter, the decoy shuts down and restarts
straight into the volume's system, without the firmware and without
mounting any of the decoy's disks. The session runs entirely from the
volume. It ends only in a power-off, and the next power-on starts the decoy
as if it had been switched off.

## Where each step runs

| Step | Where |
|---|---|
| Make the volume, build the two programs | another computer, or a session |
| Prepare the decoy | the decoy, before you unlock the volume |
| `init` or `init --clone` | the decoy, once, with the volume unlocked |
| `check`, `activate` | the decoy, as root, from the volume |
| Work, `deactivate`, `emergency` | the session |

Make the volume on storage the decoy does not use, prepared on another
computer: what making a volume leaves behind on the computer it is made on
is a setup trace ([residue catalog](residue-catalog.md#setup-traces)).

## Setting up

1. **The computer.** Turn on the IOMMU in the firmware, set hybrid or
   integrated graphics where the firmware offers it, and turn off a hardware
   watchdog and Intel VMD. See
   [The computer](../kexec-install.md#the-computer).
2. **The decoy.** Prepare it as its distribution's section in
   [the decoy requirements](decoy-requirements.md#per-distribution) says,
   and restart.
3. **The volume.** An empty ext4 file system on dm-crypt over a partition or
   a whole disk. Open it with `cryptsetup open --disable-keyring` and mount
   it. Give it a neutral mapping name and no file system label.
4. **The programs.** Unpack `nails` and `nails-init` from one release archive
   onto the volume ([the command](../kexec-install.md#the-programs)). They must be root's, and no
   directory above them may be writable by anyone else. `init` puts them in
   place in the volume's system and leaves `<mount>/nails` as a link, so the
   path stays the same.
5. **The volume's system.** On NixOS, `init <mount>/nixos#<name>` builds
   a configuration of your own into the volume. On Debian, Ubuntu, Fedora and
   Arch, `init --clone` copies the running decoy. Each asks for a new
   password: choose one that opens no account of the decoy (`init --clone`
   does not check that yet).
6. **The settings file**, `etc/nails/kexec.conf` on the volume, if the volume
   needs it: `accept-visible-header` for LUKS, `accept-drive-log <serial>` for
   an NVMe drive with a persistent event log, `network tor` for the Tor mode
   of a NixOS system. On NixOS write it before `init`, for a clone after.

Type every command with shell history off (`set +o history` in bash). Started
through `sudo`, `init`'s command line reaches the decoy's journal, so make
the journal volatile first.

## The first entry

1. Run the readiness report, which makes every check `activate` makes and
   enters nothing:

   ```bash
   sudo /mnt/data/nails check
   ```

   Follow each `fix:` line it prints, and run it again
   until it reports ready. A pass is no promise: `activate` checks again.
2. Save your work on the decoy and close programs that might not shut down
   cleanly. Then:

   ```bash
   sudo /mnt/data/nails activate
   ```

   It checks again, lists the start settings it will not carry over, and asks
   you to type `yes`. On battery it warns you first: the decoy keeps a history
   of the charge, so plug in the charger and leave it in until the computer is
   off again.
3. The decoy shuts down and the screen changes. The first entry with a new
   kernel and firmware is a trial, and `activate` says so: if the screen stays
   dark, **wait**. The computer turns off by itself within about ten minutes
   when the session does not arrive. Do not hold the power button before
   that.
4. Log in with the volume system's password, not the decoy's.

On GNOME and KDE Plasma the volume's system shows a marker: a striped dark
image on the desktop and the lock screen, and a matching accent colour. If
you do not see it, you are not in the volume's system.

## In the session

- **The program** is `/nails`: `sudo /nails status`, `sudo /nails
  deactivate`, `sudo /nails emergency`.
- **The decoy's disks** are closed to every program, root's included. You
  cannot open, mount or read them, and you do not need to.
- **Updates** of the volume's system: on NixOS change the configuration on
  the decoy and run `init` again; never `nixos-rebuild switch` inside a Tor
  mode session. A clone is updated with its own package manager inside a
  session.
- **The window**, with its folder at `<mount>/gui/`: `sudo /nails
  gui` in a terminal of the session. It has the session's pages: its status,
  End Session, Emergency and Removable Media.

### Removable media

Every disk plugged in during the session stays closed until you open it:

```bash
sudo /nails media              # lists each disk: entry, fenced or unfenced
sudo /nails unfence <identity> # opens one that came after the start
```

What you save on an opened disk leaves the session with it. Plug the disk in
only after the session has started and check its name in the list before you
open it: until an [open finding](threat-model.md#open-findings) is fixed, a
decoy disk that the session's kernel found late can show as new. Card
readers are not closed again when you swap the card.

## Ending the session

Every end is a power-off. Pick by urgency:

| How | What happens |
|---|---|
| `sudo /nails deactivate`, or the desktop's power-off or restart | an orderly power-off; a restart powers off too |
| `sudo /nails emergency` | an immediate power-off, which does not wait for a sync that hangs |
| Ctrl+Alt+Backspace twice within two seconds | an immediate power-off, after a sync of at most a second, from the desktop, the lock screen or a text console |
| Closing the lid | the same as the chord; a lid already closed at the start (on a dock) ends nothing until it opens and closes |
| Holding the power button | the firmware's forced power-off, which it records, and which both systems note at their next start |

### A panic key

To end a session with a key of your own, add a unit to the volume's system and
bind the key to `systemctl start panic.service`. It runs the program at its
one place:

```ini
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/nails emergency
```

### The card

Keep this card: "The chord. If the screen is not dark within 3 seconds,
hold the power button."

Until two [open findings](threat-model.md#open-findings) are fixed, the chord
ends nothing on a cloned system, and on KDE Plasma the lid ends nothing while
the desktop holds the lid. Use `emergency` there.

Leave the machine off for a few minutes before anyone else gets it: RAM keeps
data for a while after the power goes. A warm reset (a reset button, or SysRq)
keeps RAM.

## When something goes wrong

- **A refusal before the question or after it.** Nothing happened: fix what
  the line names and try again. Most refusals leave the volume open.
- **The computer powered off during the entry.** From the final kernel load
  on, every failure powers off at once, with nothing printed first. The
  decoy's file systems replay their journals at its next start. Run `check`
  next time, and read the last entry with `status`.
- **The session did not arrive.** The next `activate` says so, and outside
  lockdown offers once the newest kernel that did arrive.
- **A kernel stayed loaded** (`kexec-loaded`), after an entry stopped halfway:
  `sudo /mnt/data/nails activate --cancel` asks for a `yes`, unloads it and
  powers off.
- **After an update.** Under Secure Boot or lockdown the session runs the
  decoy's running kernel, so after a kernel update on the decoy install that
  kernel in the volume's system too (`kernel-modules`). A new `nails`
  needs the `nails-init` of the same build, and on NixOS `init` again
  (`init-version`, `kernel-hook`).

## If you are made to unlock the decoy

Design A is built for the same case as the soft-reboot entry: you are made to
unlock the decoy once, and the decoy is examined offline
([Compelled disclosure](../threat-model.md#compelled-disclosure-of-the-decoy)).
For that case to hold:

- Keep the volume's passphrase and its system's passwords apart from every
  credential of the decoy, and never reuse one. On NixOS `init` refuses a
  password that opens an account of the decoy; `init --clone` does not
  compare yet, so the choice is yours there.
- Prefer a volume with no visible header (VeraCrypt, plain dm-crypt, LUKS with
  a detached header). A LUKS header you accepted shows that an encrypted
  volume is there.
- End every session with a power-off before the machine can be taken, and
  leave it off for a few minutes.
- Use the decoy normally between sessions, so its records account for the
  hours the machine ran; the drive's power-on hours do not stop for a session.
- Look at what an examiner would see: `verify --offline --examiner` of the
  engine lists the setup traces on an image of the decoy (encryption tooling,
  headers, history). Remove or be ready to explain each.

Design A does not help when you are made to disclose the volume's
credentials, when the disk is imaged more than once and compared, or when
coercion goes on after the decoy is unlocked. The volume's own records (its
entry journal and logs) show whoever opens it when it was used.

## Backups

The volume can fail or be lost. Keep a backup of what you need:

- Copy files from inside a session to a second encrypted drive prepared
  elsewhere, plugged in after the start and opened with `unfence`. Unmount it
  before you unplug it, and store it apart from the computer.
- Do not copy hidden files while on the decoy, and do not keep images of the
  whole disk that holds the volume: comparing an old image with the disk can
  reveal it.
- Do not sync hidden files to a cloud service, and check that the volume's
  system starts no sync client of the decoy: `activate` and `status` name the
  sync, backup and remote-access programs it finds, but only by name.
- A LUKS header backup is as sensitive as the volume and opens with the old
  passphrase; never keep one on the decoy.
- A clone's home directories start empty, and a NixOS system's files are
  your own: back up the data, and keep the configuration to rebuild the rest.

## Limits to keep in mind

- No real computer has run a session yet; every test runs in a VM. Try the
  entry on the computer you will use before you rely on it.
- The network sees the session: the decoy's MAC address and host name, and a
  clone's SSH host keys. The Tor mode hides where you connect, not that you
  use Tor.
- The [residue catalog](residue-catalog.md) lists every channel design A
  cannot close, and the [open findings](threat-model.md#open-findings) what
  is still being fixed.

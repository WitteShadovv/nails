# The window

NAILS has a window, a graphical front end in `gui/nails-gui`. The release
carries it: the archive's `gui/` folder goes beside the engine on the hidden
volume ([Installing the window](#installing-the-window)), and `nails gui`,
hidden from `nails --help`, opens it. This page says how it opens, what its main page on
the decoy shows, and what its kexec pages do, as the code on `next` does it. The
engine's own pages (Verify, Rehearsal, Discard Hidden Changes, Set Up Hidden
Volume, Activation Options) and its pages in the engine's hidden session are
not described here yet. The pages for the kexec entry belong to the
[kexec preview](kexec-preview.md), which is unreleased and makes no safety
claim.

The window does nothing on its own. Every action goes to the engine's root
helper (`nails helper --stdio`), which runs the same code the command line runs.
The window only shows what the helper answers.

## Installing the window

The release archive, `nails-<version>-x86_64-unknown-linux-musl.tar.gz`, holds
the engine `nails` and the window's folder `gui/`. Verify the archive as
[verify-release.md](verify-release.md) says, then unpack `gui/` straight onto
the mounted hidden volume, into the folder that holds the engine, as root, so
that nothing of it touches the decoy disk:

```bash
sudo tar -xzf /path/to/verified/nails-<version>-x86_64-unknown-linux-musl.tar.gz \
  -C /mnt/data --strip-components=1 nails-<version>-x86_64-unknown-linux-musl/gui
```

`nails gui` looks for the window at `<root>/gui/bin/session`, beside the
engine. Root must own every file of `gui/` and every folder above it, and
nobody else may be able to write one: the launcher judges each file before it
starts the window, which holds the root helper's pipe, and refuses with
`untrusted_file` otherwise. The engine and the window come from one release:
at the start they compare versions, and a window of another release is
refused. Built from source, `nix build .#nails-release` makes the same
archive, and `nix build .#nails-gui-bundle` the folder alone.

The folder is a bundle: the window carries its own glibc loader and every
library it loads (fonts, keyboard, Wayland and X11), so the same files run on
every distribution and no library of the computer is ever loaded, NixOS
included:

| Path | What it is |
|---|---|
| `gui/bin/session` | The entry, a static program. It opens the bundle's loader and runs the window with its arguments and environment unchanged, so the process list shows `session` and its command line, not the loader's. |
| `gui/libexec/session` | The window. |
| `gui/lib/` | The loader (`ld-linux-x86-64.so.2`), glibc, the GCC runtime and the toolkit's libraries. |
| `gui/share/doc/libraries.json` | Each bundled project with its version, licence, source and files. |
| `gui/share/licenses/` | The licence text of each of them. |

What the window still reads from the computer is data, not code: the
fontconfig setup in `/etc/fonts` and the fonts it names, and, where `LANG` or
an `LC_` variable names a locale, the bundled glibc's locale archive:
`/run/current-system/sw/lib/locale/locale-archive` on NixOS, else
`/usr/lib/locale/locale-archive`. Every path into a Nix store that the bundled
libraries were built with now points into `/dev/null`, so no code and no data
is ever looked for in a store.
The bundle carries no keyboard Compose tables, so dead keys and Compose
sequences may not work in the window's text fields.

## Opening the window

Type `sudo <root>/nails gui` in a terminal, where `<root>` is the folder that
holds the engine (for example `/mnt/data`). The launcher:

1. finds your own account (`PKEXEC_UID`, then `SUDO_UID`) and refuses to run
   the window as root;
2. decides whether the window may open here (see below);
3. makes the window a folder of its own in your runtime folder in RAM, for its
   home and every XDG folder;
4. starts the helper as root and the window (`<root>/gui/bin/session`) as you,
   on the two ends of one socket pair.

The prompt comes back at once. The window and the helper start sessions of
their own, so you can close the terminal. (Enter by Restart still refuses with
`unit` where the terminal's systemd unit could stop it halfway: start the
launcher from a console or ssh login, or with `systemd-run --scope`.) At the
start they compare versions, and a window of another release is refused.

Where the window opens:

- **In a hidden session** it always opens: whatever it writes lands on the
  hidden volume. This holds for the engine's hidden session and for a session
  that `nails` entered.
- **On the decoy** it opens only when the decoy keeps no persistent record
  (a volatile journal, no syslog or audit daemon) and the desktop is one whose
  trace test has passed. No desktop has passed yet, so today the window does
  not open on the decoy. The refusal names every reason and the command that
  works instead.

In the engine's hidden session the menu entry that activation writes starts the
window with `--engine <root>/nails`, and the window asks pkexec to start the
helper. Started by hand anywhere else, the window opens nothing, prints the
`sudo` line to use, and exits.

## How the window knows where it runs

The window and the helper each read where they run before they offer anything.
They read the mount table themselves and never rely on the state file alone.

**The session check.** A session that `nails` entered is told apart like
this: `/` (the last mount on `/` in `/proc/self/mountinfo`) is ext4, and its
device is the device-mapper device named `nails-root`, which `nails-init` makes
for the volume's top crypt layer. Anything the window cannot read counts as
"not such a session". The session's pages show only where both the window and
the helper say yes; where they disagree, nothing runs. In such a session the
helper refuses the decoy's operations (Enter by Restart, its Unload, Install,
Copy).

## The main page on the decoy

The main page is the engine's status and its check: **Ready to Activate** or
**Not Ready to Activate** (**Check Failed** when the check could not run), with
every failure and its fix, then the warnings. The passed checks are counted,
not listed. A failure you may accept for one activation offers that. The main
action is **Activate…**, which asks first, when the check passed, or **Check
Again**. After an interrupted activation the page offers **Clean Up**, and
when the state record cannot be read it offers **Reset Record**. Both run
`nails recover`.

Under the check are rows that open the other pages: **Verify**, **Rehearsal**,
**Discard Hidden Changes**, **Set Up Hidden Volume** and **Activation Options**,
the engine's pages. The kexec pages below follow them, but only when the
window knows its engine, and never inside a session that
`nails` entered.

## The kexec pages on the decoy (preview)

These pages run `nails` from the volume through the helper. The helper
runs it only when root owns the file and every folder above it, and nobody
else can write any of them. It opens the file without following a link and
runs the file it checked. The window cannot name another program.

For each of these pages, only the exit code says whether the run passed: 0 is
a pass, anything else is not. No line the program prints can turn a refusal
into a pass. Each refusal is shown with its identifier, its text and what to
do (see [Refusal lines](#refusal-lines)).

### Install the Volume's System

Runs `nails init <flake folder>#<configuration>`: it builds a NixOS
configuration's system into the volume's own Nix store. Do this once, before
the first Enter by Restart.

- **NixOS configuration**: the flake's absolute folder, `#` and the
  configuration's name, as `/mnt/data/nixos#laptop`: keep the configuration on
  the volume. The window sends only the
  shape `init` takes: an absolute folder of letters, digits and `/ . _ + -`,
  then `#`, then a name of letters, digits and `. _ -`.
- **Install…** asks first. Each run adds a generation, and it can take a long
  while. The program's lines show as they come.
- Exit code 0 shows **The system is installed**; anything else shows **Not
  installed** with the refusals.

`docs/kexec-install.md` has the steps.

### Copy This System onto the Volume

Runs `nails init --clone`: it copies this Debian, Ubuntu, Fedora or Arch
system onto the volume and gives the copy's accounts a new password. Do this
once, before the first Enter by Restart.

- **Also copy (optional)**: any of `/opt`, `/usr/local` and `/var/lib/sss`,
  separated by spaces (each becomes a `--with`).
- **New password of the copy's accounts**, typed twice. The copy keeps none of
  this system's passwords. The fields show dots, and the window sends the
  password only when both match. The helper gives it to the program on its
  input, never on its command line. Once the copy is asked for, the window
  forgets the password.
- Before it takes a password, the page runs the engine's swap check. Where it
  fails (swap on a disk, a zram backed by a disk, or hibernation set up), the
  page takes no password: it could end up on this computer's disk. Turn that
  off and open the page again.
- **Copy…** asks first. Exit code 0 shows **The volume holds a copy of this
  system**; anything else shows **Not copied** with the refusals.

The copy carries the [session marker](#the-session-marker).

### Enter by Restart

Runs `nails activate` from the volume: it checks this computer, then
closes the volume, shuts this system down and starts the volume's system.

- **Kernel release (optional)**: empty for the volume's default kernel, or a
  release such as `6.12.30` (sent as `--kernel`). It must be printable
  characters, may not contain `/`, and may not start with `-`.
- **Check** runs every check up to the program's question and stops there.
  Like the command, it mutes this system's crash stores, stops a crash
  reporter (abrt) where one runs, and refreshes crypt layers that open by
  token. Nothing is closed and nothing shuts down: **Every check passed** means
  the volume is still open.
- **Enter…** runs the same checks. When they pass, the window asks the
  program's own question, **Shut Down and Enter?**, after the lines the
  program printed before it. Only **Shut Down and Enter** answers yes. Any
  other answer withdraws the run, and the program stops with the volume open
  (**Not confirmed**).
- After a yes, the page shows **Shutting down**: this system shuts down and the
  volume's system starts.
- **Last Entry** shows what `nails status` says: the last entry from the
  entry journal, and whether a kernel is loaded. When the last start did not
  finish, the page says to enter with the release it names, or to check the
  volume's system first. On the first start with a kernel and firmware, the
  page says: if the screen stays dark after the restart, wait, the volume's
  system powers off by itself within ten minutes, and never hold the power
  button.
- **Unload and Power Off…** shows when a kernel that an earlier entry left
  loaded may still hold the volume's keys (refusal `kexec-loaded`, or the
  status says a kernel is loaded). It runs `nails activate --cancel`
  after a question: it unloads the kernel and powers off at once, with no
  orderly shutdown. If no kernel was loaded, nothing happens and the page says
  so.
- If a line says the power-off did not happen, or that the running kernel may
  hold the volume's keys, the page shows **Switch This Computer Off Now**: hold
  the power button until the computer is off.

If you close the window while a run waits, the program stops the way Ctrl+C
stops it on a terminal, with the volume still open. After the final load
there is no such stop: from there on, a cancel is a power-off.

## The hidden session's pages (preview)

In a session that `nails` entered, the window shows none of the engine's
pages. It asks the engine nothing: no status, no check, no setting. Its pages
are the session's status, **End Session**, **Emergency** and **Removable
Media**.

### Hidden Session (the status)

The main page reads `nails status` and shows each of its lines, with
refusals shown as refusals. It says that the session started from the volume
by restart and that every way it ends powers this computer off. If the status
cannot be read, the heading says so. The three rows below open
whatever the status said.

### The Emergency control

The Emergency control shows at the top of every page from the start. Press and
hold it until the bar is full, then release; or press Enter on it twice. It
never asks a question. In this session it always powers off: the helper runs
`nails emergency`, which powers off at once with no orderly shutdown.
If the helper cannot act within a short grace, the window runs `systemctl
poweroff` itself. If the screen is not dark within 3 seconds, hold the power
button.

### End Session

Runs `nails deactivate`: the system shuts down in order and the computer
powers off. Save your work on the volume first.

- **Power Off…** asks **Power Off Now?** first. Work not saved on the volume is
  lost.
- When the shutdown has begun, the page shows **Powering Off**. If the screen is
  not dark within a minute, the computer powers off at once. If it still is
  not, hold the power button.
- If the shutdown cannot start, or ends with any code but 0, the helper runs
  `nails emergency` and then powers off itself. The window also fires its
  own Emergency, and the page shows **Switch This Computer Off Now**.

### Emergency

A page with one button, **Power Off at Once**. It does what the Emergency
control does.

### Removable Media

The session reads and writes no disk but the volume. A USB disk or an SD card
that showed up after the session started can be opened to it, one at a time.
No other disk ever can: not one that was there when the session started, and
not a disk inside the computer that the system found later.

Open only a disk you plugged in yourself during the session. A USB disk or a
card that was in the computer before can be listed as closed too, when the
system you came from did not show it as a disk with a medium (ejected but
left plugged in, blocked by USBGuard, handed to a virtual machine, or without
a driver there). The page shows each disk's name, its size and, after a `#`,
a mark of its serial number, so you can tell your disk from another.

- The page lists what `nails media` prints, in four groups:
  - **Closed to the session**: USB disks and SD cards that showed up since
    the start. Each one offers **Open** with its name and size. For a card put
    into a reader that was already there, the size shown may be the last
    card's or 0: the system reads it when the disk is opened.
  - **Open to the session**: disks you opened.
  - **Present at the start, never opened**: these stay closed.
  - **Found later, no USB disk or SD card, never opened**: these stay closed
    too.
- **Open…** asks first: the disk becomes readable and writable in this session
  until it is unplugged or its card is changed, you should open it only if
  you plugged it in during this session, and whatever you write to it
  leaves the session with it. Anyone who reads that disk later can find it.
  Unmount it before you take a card out: what is still mounted or open then
  goes on to the next card. Plug in only a disk you trust, and unplug it
  before the session ends. A yes runs `nails unfence
  <major>:<minor>:<diskseq>`, and the list is read again.
- **Look Again** reads the list again.
- When an opened disk is removed or the card in an opened reader is changed,
  systemd runs `nails refence`, which keeps open only the disks still
  there with the same identity and size. A new card must be opened again. If
  `refence` cannot change the fence, the computer powers off. There is no
  button for this.

A disk is named by `<major>:<minor>:<diskseq>`. The kernel never gives two
disks the same sequence number in one boot, and gives a reader a new one when
it sees that its card changed, so a new disk on an old number has a new
identity. A disk counts as present at the start when its sequence number is
below that of `nails-root`.

## Refusal lines

`nails` prints for a terminal. The window reads three shapes of line
(`gui/nails-gui/src/kexec_lines.rs`):

- **A refusal**, `<text> (<id>)`. The page shows it under **Refusals** with its
  text, its identifier and what to do (the table below). An identifier the
  window does not know shows as the raw line, marked **Unknown refusal**.
- **A kept check**, `<name>: refused: <message>` or `<name>: warning:
  <message>`. The line after it, if it has no other shape, is its fix.
- **Anything else** is a note, shown as printed under **What it said**.

A line that says the power-off did not happen, or that the running kernel may
hold the volume's keys, is marked **Switch off**: hold the power button until
the computer is off. For `init` and `init --clone`, whose lines carry the
builders' own output, only a refusal with a known identifier counts as one;
every other line is a note.

A run with no readable refusal that still ended with a code other than 0 shows
as refused, with its code (or that a signal ended it).

`docs/kexec-refusals.md` explains each refusal in more
detail. This is what the window tells you for each one:

| Identifier | What the window says to do |
|---|---|
| `cancel` | See the text. If it says the power-off did not happen, switch this computer off by hand now with its power button. If it cannot tell whether a kernel is loaded, power off with the power button or with sudo <volume>/nails emergency in a terminal. |
| `cancelled` | The entry was stopped. The volume is still open; start again when ready. |
| `clock` | The hardware clock did not read or did not move as expected. Make sure nothing holds /dev/rtc0 and that no clock sync runs, then try again. If the clock setting changed between UTC and local time, restart the computer once first. |
| `clone-busy` | The system is changing its own files, for example during an update. Let it finish, then install again. See the text. |
| `clone-image-based` | This system is image-based (Silverblue, Kinoite, CoreOS or a bootc image), which the copy does not support. Use a system installed from packages. |
| `clone-not-empty` | The volume already holds other files where the copy would go, and a copy needs an empty one. See the text. Emptying the volume erases its files. |
| `clone-password` | The password for the copy's accounts was not set. Install again with a password that opens no account of this computer, typed twice the same. |
| `clone-source` | This system cannot be copied as it is. See the text. |
| `close` | The volume could not be closed. Close every program that uses it, then mount it again and try again. |
| `close-align` | The volume's range on the disk is not aligned as the entry needs. Recreate the volume with aligned offsets. |
| `copy` | The program could not run from a copy in memory. Start it from the volume itself, not through a link. |
| `crash-collector` | A crash collector would keep a report on this system's disk. Turn it off and try again. For ACPI ERST, add erst_disable to the kernel command line and restart (see the install guide). |
| `crash-kernel` | A crash kernel is loaded. Unload it and try again. |
| `crash-reporter` | A crash reporter would keep a report on this system's disk. Turn it off and try again. |
| `crypt-cipher` | The volume uses a cipher mode the entry refuses (LRW). Use a volume with another mode. |
| `crypt-feature` | The volume uses a crypt feature the entry cannot carry. Open it without that feature. |
| `crypt-iv` | The volume uses an IV mode the entry cannot carry. Use a volume with another mode. |
| `crypt-keyring` | A crypt layer's key is in the kernel keyring. Open the volume with cryptsetup open --disable-keyring, or run the refresh named in the text in a terminal, then try again. |
| `deactivate` | The power-off through systemd did not start. Switch this computer off by hand with its power button. |
| `disk-driver` | The volume's disk needs a driver the entry cannot load. Use a disk on another controller. |
| `disk-tunnel` | The volume's disk is reached through Thunderbolt or USB4. Plug it into a USB port on another controller. |
| `display-no-reset` | This graphics chip cannot be brought back without a power cycle. The entry cannot run on this computer. |
| `display-nvidia-only` | No connected display is on graphics other than NVIDIA. Set the firmware to hybrid or integrated graphics. |
| `drive` | An NVMe drive could not be identified, could not be opened, or did not answer. See the text, then try again. |
| `drive-log` | An NVMe drive of this computer keeps an event log the volume's settings do not accept. See the text. |
| `emergency` | The immediate power-off did not happen. Switch the computer off by hand. |
| `end` | See the text. If it says the running kernel may hold the volume's keys, or that the power-off did not happen, switch this computer off by hand now with its power button. Otherwise the volume is closed: mount it again to try again. |
| `ending` | The session's quick power-off did not happen. Hold the power button until the computer is off. |
| `fapolicyd` | fapolicyd runs or starts at boot. Turn it off for good, restart, and unlock the volume only after that. |
| `firmware-log` | The firmware keeps an event log that dates every start. The entry cannot run on this computer. |
| `guard` | The guard's power-off did not happen. Switch the computer off by hand. |
| `hardware-watchdog` | A hardware watchdog is running or kept armed. Stop it and try again. |
| `init-build` | The volume's system could not be built. See the text. |
| `init-install` | The volume's system could not be installed. See the text. |
| `init-jobs` | The configuration runs a job on its own that set up cannot name or turn off. See the text. |
| `init-link-taken` | Something is already at the volume's top under the name nails, which init makes its link. Move it aside, then install again. |
| `init-missing` | nails-init is missing beside the program. Copy it onto the volume. |
| `init-namespace` | Set up needs the computer's first namespace. Run it outside containers. |
| `init-option` | The configuration turns on something the volume's system may not have. See the text. |
| `init-password` | A password for the volume's system was not taken. Choose one that opens no account of this computer and type it twice the same. |
| `init-source` | The configuration reference is not one set up takes. See the text. |
| `init-space` | The volume has too little free space to install the system, or it could not be read. See the text. |
| `init-version` | nails-init on the volume is not the version this program boots. Copy both from one build. |
| `init-write` | Set up could not write to the volume. See the text. |
| `iommu-off` | This system runs without a working IOMMU. Add intel_iommu=on (on AMD amd_iommu=force_isolation) to its kernel command line and turn on VT-d or the IOMMU in the firmware. With AMD graphics on Linux 7.4 or newer, start an older kernel instead, as the text says. |
| `kept-check` | One or more checks of this system refused. Fix each one listed above, then check again. |
| `kernel-header` | The volume's kernel could not be read as a kernel. Reinstall it. |
| `kernel-hook` | The volume's power-off hook is not the nails-init this entry boots. On NixOS install the system again. In a copy, put both programs there as docs/kexec-install.md says. Do not empty the volume for this: that erases its files. |
| `kernel-init` | The volume's system has no init the entry can start. If the volume holds no system yet, install one. Emptying a volume erases its files. |
| `kernel-lockdown` | Kernel lockdown stands in the way. See the text. |
| `kernel-lockdown-lsm` | The copy's kernel would not start the lockdown module. See the text. |
| `kernel-modules` | The volume's kernel lacks modules the entry needs. See the text. |
| `kernel-none` | No kernel was found on the volume. If it holds no system yet, install one; otherwise install a kernel in its system. Emptying a volume erases its files. |
| `kernel-pci-stub` | The volume's kernel would let a late NVIDIA device get a driver. Use a kernel that builds pci-stub in. See the text. |
| `kernel-release` | The kernel release asked for is not on the volume, or there is more than one to choose from. Name one that is there. |
| `kernel-storage` | The volume's kernel cannot drive the volume's disk. See the text. |
| `kernel-unreadable` | The volume's kernel could not be read. See the text. |
| `kexec-disabled` | Loading a kernel is turned off on this system. The text names where. |
| `kexec-limit` | A kexec load limit is set on this system. Remove it and restart. |
| `kexec-load` | The kernel did not load. See the text. |
| `kexec-loaded` | A kernel an earlier entry left loaded may hold the volume's keys. Use Unload and Power Off, which powers this computer off. |
| `kexec-target` | systemd's kexec units are masked or missing. Unmask kexec.target and systemd-kexec.service. |
| `kexec-unload` | The loaded kernel did not unload. Switch the computer off by hand. |
| `load-kexec` | Something on this system loads its own kernel at shutdown. Turn it off and try again. |
| `log-accounting` | This system keeps a record of every program that runs. Turn the process accounting or atop off for good, restart, and unlock the volume only after that. |
| `log-audit` | An audit daemon writes its records to a disk. Turn it off, restart, and unlock the volume only after that. |
| `log-journal` | The journal is kept on a disk. Make it volatile, restart, and unlock the volume only after that. |
| `log-syslog` | A syslog daemon takes the system's messages. Turn it and its socket off, restart, and unlock the volume only after that. |
| `management-log` | This computer has a management controller, which logs every start, and the volume's settings do not accept that. See the text. |
| `media-changed` | The disk on that number is not the one listed. Use Look Again, then open it from the new list. |
| `media-empty` | This reader holds no card. Put one in, use Look Again, then open it from the new list. |
| `media-entry` | This disk was present when the session started, so it never opens to the session. Use a USB disk or an SD card plugged in after the start. |
| `media-fence` | The session's fence did not change, so the disk stays closed. See the text; if it says the power-off returned, switch the computer off by hand now. |
| `media-fixed` | This disk is no USB disk and no SD card, so it never opens to the session, even though the system found it after the start. Use a USB disk or an SD card. |
| `media-identity` | That is no disk identity. Use Look Again and open a disk from the list. |
| `media-node` | The disk is open to the session, but its device node was not made. See the text, then unplug it and plug it in again. |
| `media-partition` | That is a partition. Open its whole disk instead. |
| `media-revoke` | The session cannot close a disk again once it is unplugged or its card is changed, so no disk opens. Restart into the volume's system with a nails-init of the same version as its nails, which writes the revocation. |
| `media-unreadable` | The session's disks could not be read. See the text. |
| `memory` | The program could not lock its memory. See the text. |
| `module-missing` | A module the entry needs is missing from the volume's kernel. Install the distribution's extra kernel modules for that kernel (on Ubuntu linux-modules-extra-<kernel version>), then try again. |
| `module-name` | A module name could not be read. See the text. |
| `module-unreadable` | A module could not be read. See the text. |
| `network-mode` | The volume's system was built without its network setting. Run init again. |
| `no-diskseq` | This kernel numbers no disk, so no disk can be told from another. Removable media need Linux 5.15 or later in the volume's system. |
| `not-confirmed` | The entry was not confirmed. The volume is still open. |
| `not-session` | This works only in the session that Enter by Restart started, whose root is the volume. |
| `nvme-other` | Another NVMe drive stands beside the volume's. See the text. |
| `pid-namespace` | The program runs in a container or another process namespace. Run it from the computer itself. |
| `platform` | This system could not be identified. See the text. |
| `root` | The program must run as root. Start the window with sudo. |
| `secret-store` | A keyring holds a saved disk passphrase. Remove it from the keyring and try again. |
| `selinux` | The SELinux setup stands in the way. See the text. |
| `settings-line` | A settings file has a line the entry cannot read. See the text. |
| `settings-unreadable` | A settings file could not be read. See the text. |
| `shutdown-blockers` | A program blocks the shutdown. Close it and try again. |
| `shutdown-under-way` | A shutdown or sleep is already under way. Wait for it, then try again. |
| `signals` | The program could not set its signals. See the text. |
| `smartd-log` | smartd keeps a record of the drive's counters. Turn its log and saved state off, remove their files, restart, and try again. |
| `stack-disk` | The volume's disk could not be told. See the text. |
| `stack-not-crypt` | The volume is not dm-crypt over a partition or a whole disk. Use such a volume. |
| `stack-unreadable` | The volume's crypt stack could not be read. See the text. |
| `storage-attached` | A disk that can be unplugged holds media. Unplug it, or eject the disc or virtual CD, then try again. |
| `storage-unreadable` | The attached disks could not be read. See the text. |
| `terminal-recorded` | Something records what this terminal shows, by sudo's settings or a recording program. Turn it off, delete its records, and start again in a new terminal. |
| `tools` | busctl or systemctl was not found in the system's directories. |
| `unit` | The window runs in a unit that stops when the terminal closes. Start it by its full path on the volume, as systemd-run --scope sudo <path>/nails gui, or from a console or ssh login. |
| `unreadable` | Something the checks need could not be read. See the text: a check that cannot read refuses. |
| `visible-header` | The volume has a header that shows it is encrypted. To accept this, add the line accept-visible-header to etc/nails/kexec.conf on the volume, after a system is copied onto it. |
| `vmd` | Intel VMD drives other disks on this computer, and the volume's disk is not behind it. Turn VMD off in the firmware. |
| `volume-mount` | The program does not run from the mounted volume. Mount the volume and start the window from it. |
| `watch-mark` | A program watches the volume's files. Close the window or end the program, then try again. |
| `watchdog` | A watchdog stands in the way. See the text. |

## The session marker

A volume's system that `nails` installed or copied shows a marker, so you
can tell at a glance that you are in it: a striped image in one dark colour on
the desktop and the lock screen, the desktop's accent colour to match, and on
GNOME a small tile of it as the login screen's logo. The marker holds no words,
only a colour. It is written into the volume's system only, never onto the
decoy, and its settings are locked so a wallpaper change cannot remove it. It
is a reminder, not a proof: anyone can give the decoy a wallpaper of the same
colour.

- **Installed NixOS system** (`init`): where dconf is on (GNOME). Choose the
  colour with the NixOS option `desktop.colour`: `teal` (the default), `green`,
  `blue`, `purple`, `red` or `slate`.
- **Copied system** (`init --clone`): always dark teal (`#0b4f4a`). GNOME gets
  a locked dconf database where the copy has `dconf`; KDE Plasma gets locked
  Kiosk settings and a wallpaper script where the copy has `plasmashell`.

Other desktops get no marker yet.

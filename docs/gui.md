# The window

NAILS has a window for people who don't want to type every command. It is in the `gui/`
folder of the 0.4.0 archive, and `nails gui` opens it. It opens in a hidden
session and on [six tested desktops](#on-the-decoy) of the decoy. Automated tests click
Enter by Restart on a NixOS desktop with GNOME, arrive in the hidden system and open the
window there. One ends the session from it and one presses Emergency.

Every action goes to a root helper (`nails helper --stdio`), which runs the same code as
the command line. The window only shows what the helper answers.

## Installing the window

The release archive, `nails-<version>-x86_64-unknown-linux-musl.tar.gz`, holds
`nails` and the window's folder `gui/`. Verify the archive as
[verify-release.md](verify-release.md) says. Never download, copy or unpack the archive on
the decoy, because a deleted copy can be recovered. Use the other computer or live system
where you put `nails` on the volume. There, unpack `gui/` as root straight onto the mounted
hidden volume, into the folder that holds `nails`:

```bash
sudo tar -xzf /path/to/verified/nails-<version>-x86_64-unknown-linux-musl.tar.gz \
  -C /run/data --strip-components=1 nails-<version>-x86_64-unknown-linux-musl/gui
```

You can also do it in a hidden session, with `/` in place of `/run/data`.

`nails gui` looks for the window at `<root>/gui/bin/session`, beside `nails`.
Root must own every file the window runs and every folder above it, and nobody
else may be able to write one. The launcher checks `gui/bin/session`,
`gui/libexec/session` and everything in `gui/lib/` before it starts the window.
It refuses with `untrusted_file` otherwise.

Your account may run the window's two programs, `gui/bin/session` and
`gui/libexec/session`, but not read them. They have mode 0711 in the archive.
Because of that the kernel lets no other program of yours attach to the window
from the moment it starts, so none can take the root helper's pipe from it. The
window also runs in the group 65534 (`nogroup` on Debian and NixOS, `nobody` on
Fedora and Arch), which none of your programs is in. This keeps them out while
the window ends too, when kernels without the fix for CVE-2026-46333 forget the
first rule. The launcher refuses programs you can read and names the `chmod` to
run. It also refuses where `fs.suid_dumpable` is 1, which undoes this.

`nails` and the window must come from one release. They compare versions at the
start, and a window of another release is refused. If you build from source,
`nix build .#nails-release` makes the same archive, modes included.
`nix build .#nails-gui-bundle` makes the folder alone. A Nix store keeps every
file readable, so take the read bits off a copy of that folder:

```bash
sudo chmod go-r /run/data/gui/bin/session /run/data/gui/libexec/session
```

`nails init` and `nails init --clone` do not copy or change the folder. It stays
on the volume where you unpacked it, and a hidden session runs it from there.

The window carries its own glibc loader and every library it loads for fonts, keyboard,
Wayland and X11. The same files run on every distribution, NixOS included, and no library of
the computer is ever loaded.

| Path | What it is |
|---|---|
| `gui/bin/session` | The entry, a static program. It opens the bundle's loader and runs the window with its arguments and environment unchanged, so the process list shows `session` and its command line, not the loader's. |
| `gui/libexec/session` | The window. |
| `gui/lib/` | The loader (`ld-linux-x86-64.so.2`), glibc, the GCC runtime and the toolkit's libraries. |
| `gui/share/doc/libraries.json` | Each bundled project with its version, licence, source and files. |
| `gui/share/licenses/` | The licence text of each of them. |

The window still reads some data from the computer:

- the fontconfig setup in `/etc/fonts` and the fonts it names
- the locale archive, where `LANG` or an `LC_` variable names a locale. It is
  `/run/current-system/sw/lib/locale/locale-archive` on NixOS and
  `/usr/lib/locale/locale-archive` elsewhere.

Every path into a Nix store that the bundled libraries were built with points into
`/dev/null`, so no code and no data is ever looked for in a store. The bundle carries no
keyboard Compose tables, so dead keys and Compose sequences may not work in the window's
text fields.

## Opening the window

Type `sudo <root>/nails gui` in a terminal. `<root>` is the folder that holds
`nails`, for example `/run/data`. On the decoy, [turn the shell's history
off](operator-guide.md#history-off-on-the-decoy) first because the line names
the volume. The launcher then does four things:

1. It finds your own account. The first of `NAILS_TARGET_UID`, `PKEXEC_UID`,
   `SUDO_UID` and `DOAS_UID` that is set names it. Without them
   `NAILS_TARGET_USER`, `SUDO_USER` or `DOAS_USER` does, then the session at the
   screen. The window never runs as root. An account in the window's group
   (65534) is refused.
2. It checks that the window may open here.
3. It makes a folder for the window in your runtime folder in RAM. The window's
   home and every XDG folder are in there. The window deletes it when it closes.
   A window that crashed or was killed leaves it there, in RAM only, until you
   log out or switch the computer off.
4. It starts the helper as root and the window (`<root>/gui/bin/session`) as
   you, on the two ends of one socket pair. On the decoy both run from copies in
   RAM, so Enter by Restart can close the volume while they run.

The prompt comes back at once. Close the terminal then, because an open terminal
can keep what you typed. NAILS does not close terminals for you. The window stays
open without it.

Enter by Restart refuses with `unit` where systemd could stop it halfway. This
happens in a terminal that the desktop runs as a service. A terminal in a scope
of its own is fine. Otherwise start the window with
`sudo systemd-run --scope <root>/nails gui`, or from a console or ssh login.

In a hidden session the window always opens. Whatever it writes lands on the
hidden volume.

### On the decoy

The window opens on the decoy only when all of these hold:

- The decoy keeps no persistent record. The journal is volatile and there is no
  syslog or audit daemon.
- No swap on a disk is on, because the window's memory could be written there.
  Turn it off with `sudo swapoff -a` or use zram. A zram with a backing device
  counts as a disk. You need swap off to enter anyway.
- The launcher runs as root of the system itself. It does not work from inside a
  container such as toolbox, because it has to start the window with every mount
  `noatime`.
- Your runtime folder holds a Wayland socket of yours. The window gets no
  `DISPLAY` and no `XAUTHORITY`, so it never falls back to X11.
- The system is not image-based, as Fedora Silverblue and Kinoite are.
- The desktop is exactly one that passed the [trace test](#the-trace-test). The
  whole `XDG_CURRENT_DESKTOP` value, a Wayland session (`XDG_SESSION_TYPE`), the
  os-release `ID` and the whole `VERSION_ID` have to match one of these:

  | Desktop | Distribution |
  | --- | --- |
  | GNOME | Debian 13 |
  | GNOME | Fedora 44 |
  | GNOME | NixOS 26.11 |
  | GNOME, Ubuntu's own session | Ubuntu 26.04 |
  | KDE Plasma | Fedora 44 |
  | KDE Plasma | NixOS 26.11 |

If something is missing, the launcher names every reason and the command that
works instead.

The launcher reads the desktop from `XDG_CURRENT_DESKTOP` and
`XDG_SESSION_TYPE`. Some sudo setups drop one of them. Then it reads both from
the environment your shell started with, which it finds as the first process
above sudo that runs as you alone. If it finds no readable value, it says that
the variable is not set. Where logind knows the session at the seat, logind's
type counts and a session of another desktop is refused. This catches an old
tmux that still names an earlier login's desktop. You can set the variables to
another desktop's names yourself, but then the check no longer protects you.

**Click the window before you type.** The window opens without the keyboard
focus, and until you click it your keys go to the desktop. GNOME's overview
search and KRunner take such keys. Their search providers read and write caches
on the decoy's disk. The launcher prints a reminder when it opens the window.

**There is no clipboard.** On the decoy the window makes no clipboard connection
at all. Copy, cut and paste do nothing, and selected text does not reach the
PRIMARY selection. A clipboard manager such as Klipper therefore gets nothing of
what you type or select. The same holds wherever the window cannot tell where it
runs. In a hidden session paste works, but the window never writes a clipboard.

**Close the window before you unplug a stick or another disk** that was mounted
when the window started. The window has a private copy of the mounts, and the
stick stays mounted in that copy until the window closes. Pulled out earlier, it
is left unclean. The volume itself is not in that copy, so you can unmount and
close it while the window is open.

**Verify and Scan an Image keep every mounted disk in use** until they are done.
Wait for the result before you unmount the volume or a stick. On the decoy you can
also close the window, which ends the scan.

**Plasma shows the window as Konsole.** At a logout, restart or power-off Plasma
saves the name of every program with an open window, to start it again at the
next login. So on Plasma the window carries Konsole's name (`org.kde.konsole`),
in the taskbar too. If no Konsole was open, the next login opens one. Fedora ships
with this turned off.

Plasma looks that name up when the window opens. This reads Konsole's entry in
the list of programs and its entry in the list of shortcuts. On Fedora these are
`/usr/share/applications/org.kde.konsole.desktop` and
`/usr/share/kglobalaccel/org.kde.konsole.desktop`. Plasma also reads Konsole's
icon where its cache does not hold it. The access times of these files on the
decoy can then show that a Konsole window was opened. A real Konsole would have
dated many more files, about 800 on Fedora 44, because it also starts a shell. It
would have added a line to `/var/log/wtmp` there too. Someone who looks closely
can tell the two apart. A decoy whose disk is mounted `noatime` records none of
these reads.

The task bar can also change Plasma's own cache when the window opens
(`~/.cache/plasma_theme_default.kcache`). It does the same for a real Konsole.

### The trace test

The trace test looks for what the window leaves on the decoy. It runs on what
each of these installs by default:

- Debian's GNOME task
- Fedora's Workstation and KDE editions
- Ubuntu Desktop with the installer's default selection and its snaps
- NixOS with the desktop's module and what the installer adds

The test opens the window, types into it and closes it. Before and after, it does
the same with an ordinary command and an ordinary window. Every file read or
changed, every journal line and every bus call that only the window causes has to
be explained. At the end the test logs out with the window open. On Plasma it also
compares the window with a real Konsole. The window may date no file that Konsole
leaves alone.

The test also crashes the window. On Ubuntu the crash reporter apport is on for
that, as Ubuntu ships it. The rest of the test on Ubuntu runs with apport and
kdump-tools off, as the [installation guide](kexec-install.md) asks, and after
the welcome of the first login.

These things are outside the test:

- **Programs you installed yourself.** A clipboard manager, a shell extension, an
  indexer or a program that records windows may keep a trace of the window.
- **Programs that record what runs**, such as process accounting, `atop` or a
  monitoring agent. They record the window as `session` and its helper as
  `nails`, some with its path, as they would any `nails` command. Turn them off
  before you open the window.
- **Programs that run only when you open them**, such as LibreOffice on Debian
  and Fedora. The test leaves them out.
- **Later updates.** The test uses fixed versions of all packages. On Fedora they
  are those of the release day. On Debian and Ubuntu they are from December 2026.
- **Timers, cron jobs and snap updates.** They are off while the test runs. On your
  desktop one can run while the window is open.
- **The other pages.** The test stays on the page the window opens with. What an
  action leaves is what its command leaves, and the entry has tests of its own.
- **The clipboard.** That the window has none on the decoy is held by unit tests.
- **Some changes at the logout.** The test searches what the desktop wrote then
  for the window's name and the path of `nails`. It does not compare the rest.

When the terminal closes, systemd may log how much memory and CPU time its scope
used. The window's share is in there, but the line names no program.

### In a hidden session

The volume's system has no menu entry for the window yet. Open it from a
terminal with `sudo /nails gui`. The window sees the system's own mounts there,
so you can unmount a stick while the window is open. During Verify or Scan an Image
wait for the result first. Closing the window does not end the scan in a session.

You can also start it as `<window> --engine <root>/nails`, as a menu entry
would. It then asks pkexec to start the helper. Anywhere else this command opens
nothing, prints the `sudo` line to use and exits.

A window started this way is started by your desktop and not by the launcher.
Another program of your account in the hidden session can attach to it from
before it runs. Once you gave pkexec the password, that program can reach
everything the helper offers there: opening a disk you plugged in (`unfence`),
changing the configuration and ending the session. If you do not trust every
program you run in the hidden session, use `sudo <root>/nails gui`. Then no
other program of your account can attach to the window.

### What other programs of yours can still do

However you start it, another program of your account can operate the window
through the accessibility bus. It can press buttons and fill in fields, as a
screen reader does. An input method that learns also keeps what you type into
the window's fields, except the password fields. It keeps that in its own files
on the system you type it on. Fedora Workstation comes with one
(`ibus-typing-booster`), and GNOME uses it while its screen keyboard is open.

## How the window knows where it runs

The window and the helper each check where they run before they offer anything. They read
the mount table themselves.

In a hidden session `/` is ext4, and its device is the device-mapper device named
`nails-root`. `nails-init` makes that device for the volume's top crypt layer. The check
takes the last mount on `/` in `/proc/self/mountinfo`. Anything the window cannot read counts
as "not such a session".

The session's pages show only where both the window and the helper say yes. Where they
disagree, nothing runs. In a session the helper refuses the decoy's operations, which are
Enter by Restart with its Unload, and Copy.

## The pages on the decoy

The main page is **This Computer**. It asks the helper nothing when it opens. Its rows open
Enter by Restart, the two pages that set a volume up and Verify.

The entry's pages run `nails` from the volume through the helper. The helper runs it only
when root owns the file and every folder above it and nobody else can write any of them. It
opens the file without following a link and runs the file it checked. The window cannot name
another program.

Only the exit code says whether a run passed. 0 is a pass and anything else is not. No line
the program prints can turn a refusal into a pass. Each refusal is shown with its
identifier, its text and what to do (see [Refusal lines](#refusal-lines)).

### Verify

This page runs `nails verify`, which looks for known traces on this computer. **Scan an
Image** looks on a decoy's file system that you mounted read-only. No finding means only that
none of the traces it knows was found.

The most serious findings come first. When there are more than the page has room
for, it says how many are missing and names the command that lists them all.

### Install the Volume's System

This step runs in a terminal, and the page names the command:

```bash
sudo /run/data/nails init <flake folder>#<configuration>
```

It builds a NixOS configuration's system into the volume's own Nix store. Do this once before
the first Enter by Restart. The window does not run it because `init` asks for a password for
each account of the new system. The [install guide](kexec-install.md#nixos) has the steps.

### Copy This System onto the Volume

This page runs `nails init --clone`, which copies this Debian, Ubuntu, Fedora or Arch system
onto the volume and gives the copy's accounts a new password. Do this once before the first
Enter by Restart, and [run `check`](kexec-install.md#check-before-you-install) in a terminal
before it. The program checks this computer again before it copies. If it is not ready, the
volume stays as it is.

- **Also copy (optional)** takes any of `/opt`, `/usr/local` and `/var/lib/sss` separated by
  spaces. Each becomes a `--with`.
- **New password of the copy's accounts** is typed twice. The copy keeps none of this system's
  passwords. The fields show dots, and the window sends the password only when both match. The
  helper gives it to the program on its input and never on its command line. Once the copy is
  asked for, the window forgets the password.
- The page runs the swap check before it takes a password. The check fails with swap on a disk,
  a zram backed by a disk or hibernation set up. The page then takes no password, because it
  could end up on this computer's disk. Turn that off and open the page again.
- **Copy…** asks first. Exit code 0 shows **The volume holds a copy of this system**. Anything
  else shows **Not copied** with the refusals.
- A LUKS volume needs the line `accept-visible-header` in its
  [settings file](kexec-install.md#the-settings-file) after the copy. Only a terminal asks
  about the header and adds the line itself.

The copy carries the [session marker](#the-session-marker).

### Enter by Restart

This page runs `nails activate` from the volume. It checks this computer, closes the volume,
shuts this system down and starts the volume's system.

- **Kernel release (optional)** stays empty for the volume's default kernel. Or give a release
  such as `6.12.30`, which is sent as `--kernel`. It must be printable characters. It may not
  contain `/` or start with `-`.
- **Check** runs every check up to the program's question and stops there. Like the command, it
  mutes this system's crash stores and stops a crash reporter (abrt) where one runs. It also
  refreshes crypt layers that open by token. Nothing is closed and nothing shuts down. **Every
  check passed** means the volume is still open.
- **Enter…** runs the same checks. When they pass, the window shows the lines the program
  printed and asks its question, **Shut Down and Enter?** Only **Shut Down and Enter** answers
  yes. Any other answer withdraws the run, and the program stops with the volume open (**Not
  confirmed**).
- After a yes the page shows **Shutting down**. This system shuts down and the volume's system
  starts.
- The shutdown can end the window's connection before the answer came. The page then shows
  **Wait a Moment**, because the window cannot know whether the entry goes on or stopped. If
  that page is still there after five minutes, hold the power button until the computer is off.
- **Last Entry** shows what `nails status` says, which is the last entry from the entry journal
  and whether a kernel is loaded. When the last start did not finish, the page says to enter with
  the release it names or to check the volume's system first. The checks say so too. The window
  never changes the kernel by itself. Type the release into the field.
- On the first start with a kernel and firmware, the page says to wait if the screen stays dark
  after the restart. The computer turns off by itself within about ten minutes. When an update or
  an SELinux relabel is waiting, it turns off after two hours at the latest. Do not hold the power
  button before that.
- **Unload and Power Off…** shows when a kernel that an earlier entry left loaded may still hold
  the volume's keys (refusal `kexec-loaded`, or the status says a kernel is loaded). It asks a
  question and runs `nails activate --cancel`, which unloads the kernel and powers off at once
  with no orderly shutdown. If no kernel was loaded, nothing happens and the page says so.
- **Switch This Computer Off Now** shows if a line says the power-off did not happen or that the
  running kernel may hold the volume's keys. Hold the power button until the computer is off.

If you close the window while a run waits, the program stops the way Ctrl+C stops it on a
terminal, with the volume still open. From the final load on, a cancel is a power-off.

## The hidden session's pages

### Hidden Session (the status)

The main page reads `nails status` and shows each of its lines, with refusals shown as
refusals. It says that the session started from the volume by restart and that every way it
ends powers this computer off. If the status cannot be read, the heading says so. The rows
**End Session**, **Emergency** and **Removable Media** open whatever the status said.

### The Emergency control

The Emergency control shows at the top of every page from the start. Press and hold it until
the bar is full and release it. Or press Enter on it twice. It never asks a question.

Emergency only powers off. There is no button for a restart or a return to the decoy, because a
restart can leave the volume's keys in memory for whoever starts the computer next. Only a
power-off that hangs restarts the computer, after about 30 seconds. Turn it off then.

The helper runs `nails emergency`, which powers off at once with
no orderly shutdown. If the helper cannot act within a short time, the window runs
`systemctl poweroff` itself. A power-off that has begun gets 35 seconds before the window does
that. If the screen is not dark within 3 seconds, hold the power button.

### End Session

This page runs `nails deactivate`. The system shuts down in order and the computer powers off.
Save your work on the volume first.

- **Power Off…** asks **Power Off Now?** first. Work not saved on the volume is
  lost.
- When the shutdown has begun, the page shows **Powering Off**. A shutdown that
  takes longer than 30 seconds is cut short and the computer powers off at once.
  If the screen is not dark after a minute, hold the power button.
- If the shutdown cannot start, or ends with any code but 0, the helper runs
  `nails emergency` and then powers off itself. The window also fires its
  own Emergency, and the page shows **Switch This Computer Off Now**.

### Emergency

This page has one button, **Power Off at Once**. It does what the Emergency control does.

### Removable Media

The session reads and writes no disk but the volume. A USB disk or an SD card that showed up
after the session started can be opened to it, one at a time. No other disk ever can. That
goes for a disk that was there when the session started and for a disk inside the computer that
the system found later.

Open only a disk you plugged in yourself during the session. A USB disk or a card that was in
the computer before can be listed as closed too. This happens when the system you came from did
not show it as a disk with a medium. It may have been ejected but left plugged in, blocked by
USBGuard, handed to a virtual machine or without a driver there. The page shows each disk's name
and size and a mark of its serial number after a `#`, so you can tell your disk from another.

- The page lists what `nails media` prints, in four groups:
  - **Closed to the session**: USB disks and SD cards that showed up since the start. Each one
    offers **Open** with its name and size. For a card put into a reader that was already there,
    the size shown may be the last card's or 0, because the system reads it when the disk is
    opened.
  - **Open to the session**: disks you opened.
  - **Present at the start, never opened**: these stay closed.
  - **Found later, no USB disk or SD card, never opened**: these stay closed
    too.
- **Open…** asks first. The disk becomes readable and writable in this session until it is
  unplugged or its card is changed. Open it only if you plugged it in during this session.
  Whatever you write to it leaves the session with it, and anyone who reads that disk later can
  find it. Unmount it before you take a card out, because what is still mounted or open then goes
  on to the next card. Plug in only a disk you trust and unplug it before the session ends. A yes
  runs `nails unfence <major>:<minor>:<diskseq>`, and the list is read again.
- **Look Again** reads the list again.
- When an opened disk is removed or the card in an opened reader is changed, systemd runs
  `nails refence`. It keeps open only the disks still there with the same identity and size. A new card must be opened again. If
  `refence` cannot change the fence, the computer powers off. There is no
  button for this.

A disk is named by `<major>:<minor>:<diskseq>`. The kernel never gives two disks the same
sequence number in one boot. It gives a reader a new one when it sees that its card changed. So
a new disk on an old number has a new identity. A disk counts as present at the start when its sequence number is
below that of `nails-root`.

## Refusal lines

`nails` prints for a terminal. The window reads three shapes of line
(`gui/nails-gui/src/kexec_lines.rs`):

- **A refusal**, `<text> (<id>)`. The page shows it under **Refusals** with its
  text, its identifier and what to do. An identifier the
  window does not know shows as the raw line, marked **Unknown refusal**.
- **A kept check**, `<name>: refused: <message>` or `<name>: warning:
  <message>`. The line after it, if it has no other shape, is its fix.
- **Anything else** is a note, shown as printed under **What it said**.

A line that says the power-off did not happen, or that the running kernel may
hold the volume's keys, is marked **Switch off**. Hold the power button until the computer is
off. The lines of `init` and `init --clone` carry the builders' own output. There only a refusal
with a known identifier counts as one, and every other line is a note.

A page has room for about 100 short rows. When there are more, refusals and
traces stay first, then warnings, then the newest notes. The page says how many
rows are missing.

A run with no readable refusal that still ended with a code other than 0 shows
as refused, with its code (or that a signal ended it).

The advice is the window's own short version of what
[kexec-refusals.md](kexec-refusals.md) says for the same identifier.

## The session marker

A volume's system that `init` installed or `init --clone` copied shows a marker, so you can tell
at a glance that you are in it. It is a striped image in one dark colour on the desktop and the
lock screen. The desktop's accent colour matches it. On GNOME a small tile of it is the login
screen's logo.

The marker holds no words. It is written only into the volume's system and never onto the decoy.
Its settings are locked, so a wallpaper change cannot remove it. It does not prove where you are,
because anyone can give the decoy a wallpaper of the same colour.

- **Installed NixOS system** (`init`): with GNOME (dconf on) or KDE Plasma 6. Choose the
  colour with the NixOS option `desktop.colour`: `teal` (the default), `green`,
  `blue`, `purple`, `red` or `slate`.
- **Copied system** (`init --clone`): always dark teal (`#0b4f4a`). GNOME gets a locked dconf
  database where the copy has `dconf`. KDE Plasma gets locked Kiosk settings and a wallpaper
  script where the copy has `plasmashell`.

A copy with neither gets no marker yet, and `init --clone` says so. That is so for other desktops
and for a GNOME without the `dconf` program.

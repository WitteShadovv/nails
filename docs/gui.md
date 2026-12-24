# The window

NAILS has a window for people who don't want to type every command. It is in the `gui/`
folder of the 0.4.0 archive, and `nails gui` opens it. For now it opens only in a hidden
session and not on the decoy ([why](#opening-the-window)). The automated tests do not yet
run it through an entry on a desktop image.

Every action goes to a root helper (`nails helper --stdio`), which runs the same code as
the command line. The window only shows what the helper answers.

## Installing the window

The release archive, `nails-<version>-x86_64-unknown-linux-musl.tar.gz`, holds
`nails` and the window's folder `gui/`. Verify the archive as
[verify-release.md](verify-release.md) says. Then unpack `gui/` as root straight onto the
mounted hidden volume, into the folder that holds `nails`. That way nothing of it touches
the decoy's disk:

```bash
sudo tar -xzf /path/to/verified/nails-<version>-x86_64-unknown-linux-musl.tar.gz \
  -C /mnt/data --strip-components=1 nails-<version>-x86_64-unknown-linux-musl/gui
```

`nails gui` looks for the window at `<root>/gui/bin/session`, beside
`nails`. Root must own every file of `gui/` and every folder above it, and
nobody else may be able to write one: the launcher judges each file before it
starts the window, which holds the root helper's pipe, and refuses with
`untrusted_file` otherwise. Your account may run the window's two programs,
`gui/bin/session` and `gui/libexec/session`, but not read them (mode 0711, as
the archive has them): the kernel then lets no other program of yours attach to
the window from the moment it starts, so none can take the root helper's pipe
from it. The window also runs in the group 65534 (`nogroup` on Debian and NixOS,
`nobody` on Fedora and Arch), which none of your programs is in, so the
kernel refuses them as well while the window ends, when some kernels forget the
first rule (CVE-2026-46333). The launcher refuses readable ones and names the
`chmod`, and it refuses where `fs.suid_dumpable` is 1, which undoes this.

`nails` and the window come from one release: at the start they compare
versions, and a window of another release is refused. Built from source, `nix
build .#nails-release` makes the same archive, modes included. `nix build
.#nails-gui-bundle` makes the folder alone, but a Nix store keeps every file
readable, so a copy of that folder has to lose the read bits before the
launcher takes it:

```bash
sudo chmod go-r /mnt/data/gui/bin/session /mnt/data/gui/libexec/session
```

`nails init` and `nails init --clone` neither copy nor change the folder: it
stays on the volume where you unpacked it, and a hidden session runs it from
there.

`nails` and the window must come from one release. They compare versions at the start, and
a window of another release is refused. If you build from source,
`nix build .#nails-release` makes the same archive and `nix build .#nails-gui-bundle` makes
the folder alone.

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

Type `sudo <root>/nails gui` in a terminal, where `<root>` is the folder that
holds `nails` (for example `/mnt/data`). On the decoy, turn the shell's
history off first ([how](operator-guide.md#history-off-on-the-decoy)): the line
names the volume. The launcher:

1. finds your own account (`PKEXEC_UID`, then `SUDO_UID`) and refuses to run
   the window as root, or for an account whose main group is the window's
   (65534);
2. decides whether the window may open here (see below);
3. makes the window a folder of its own in your runtime folder in RAM, for its
   home and every XDG folder;
4. starts the helper as root and the window (`<root>/gui/bin/session`) as you,
   on the two ends of one socket pair. On the decoy both run from copies in
   RAM, so that Enter by Restart can close the volume while they run.

The prompt comes back at once. The window and the helper start sessions of
their own, so you can close the terminal. (Enter by Restart
refuses with `unit` where systemd could stop it halfway, as from a terminal that
the desktop runs as a service. A terminal in a scope of its own passes.
Otherwise start the launcher with `sudo systemd-run --scope <root>/nails gui`,
or from a console or ssh login.) At the
start they compare versions, and a window of another release is refused.

Where the window opens:

- **In a hidden session** it always opens: whatever it writes lands on the
  hidden volume.
- **On the decoy** it opens only when all of these hold:
  - the decoy keeps no persistent record (a volatile journal, no syslog or
    audit daemon);
  - no swap on a disk is on: the window's memory is not locked, so it could be
    written there. Turn swap off (`sudo swapoff -a`) or use zram; a zram with a
    backing device counts as a disk. Activation needs swap off anyway, and
    hibernation with it;
  - the launcher can start the window with every mount `noatime` (it runs as
    root of the system's own user namespace, not inside a container such as
    toolbox);
  - your runtime folder holds a Wayland socket of yours. The window gets no
    `DISPLAY` and no `XAUTHORITY` on the decoy, so it never falls back to X11;
  - the system is not an image-based one (Fedora Silverblue, Kinoite and the
    like), which no trace test has run on;
  - the desktop runs exactly as its trace test saw it: the whole
    `XDG_CURRENT_DESKTOP` value, a Wayland session (`XDG_SESSION_TYPE`), the
    os-release `ID` and the whole `VERSION_ID` (`26.11`, not every NixOS of
    that year). No desktop has
    passed yet, so today the window does not open on the decoy.

  The refusal names every reason, what differs from what was tested, and the
  command that works instead.

The desktop and session type are the ones `XDG_CURRENT_DESKTOP` and
`XDG_SESSION_TYPE` name. Where logind knows the session at the seat, its type
counts instead, and a session of another desktop refuses, as a shell in an old
tmux may name an earlier login's. Where sudo drops either, as Fedora's sudoers drops
the first and Debian's the second, the launcher reads both from the
environment your own shell started with: the first process above sudo that
runs as you alone. It reads procfs only, once, and checks that the process did
not change in between. When it finds no such process, or no readable value,
the refusal says the variable is not set. The values are yours, in the shell
as in sudo's environment: setting them to another desktop's names only changes
what the gate decides for you, so a wrong value can only mislead yourself.

**Click the window before you type.** The window opens without the keyboard
focus: no desktop gives it to a window that a command typed in a terminal
started, and a token that would (`XDG_ACTIVATION_TOKEN`) does not reach it
from a terminal. Until you click it, your keys go to the desktop. The trace
test types into such an unfocused start on purpose: GNOME's overview search
and KRunner take the keys, and their search providers (the web browser, the
contacts, the file index) read and write their caches on the decoy's disk.
`sudo <root>/nails gui` says so when it opens the window, and no page the
window opens with holds a field that takes the focus by itself.

**No clipboard beside the decoy.** The window keeps a clipboard only where its
own reading at the start says it runs in a hidden session. Everywhere else, on
the decoy and wherever it cannot tell (a mount table it cannot read), its
toolkit makes no clipboard connection at all:
copy, cut and paste do nothing, and a selection never reaches the PRIMARY
selection, so no clipboard manager (Klipper, a GNOME extension) can keep what
you typed or selected. In no session does the window ever write a clipboard:
where it keeps one, paste alone works.

What the trace test does not cover, and what follows from how the window runs:

- The trace test opens the window, leaves it on the page it opens with, types
  into it and closes it, beside an ordinary window that every phase opens and
  the controls type into. It opens no other page: what a page's action leaves is
  what the command it runs leaves, and the entry's own tests cover that.
- The trace test runs what a default installation of the desktop runs: Debian's
  GNOME task, Fedora's KDE edition, and NixOS with the desktop's module and what
  the installer adds. Software you installed yourself is not covered: a
  clipboard manager, a program that logs or records windows, a shell extension
  or an indexer may keep a trace of the window that the test never saw.
- When the terminal's scope that started the window ends, systemd may log how
  much memory and CPU time it used, the window's share included. The line names
  no program, and the test compares it with the line an ordinary command of the
  same use leaves.
- systemd's timers and cron are masked on Debian and Fedora while the test runs,
  and the software centre's daily refresh runs before it, as each would fall
  into one phase alone. On your desktop such a job can run while the window is
  open. One that records which programs run (process accounting, `atop`, a
  monitoring agent) then records the window as `session` and its helper with the
  path of `nails`, as it would record any `nails` command. Turn such a recorder
  off before you open the window.
- At the end the test logs out with the window open and searches what the desktop
  wrote then for the window's name and for the path of `nails`; on the
  distributions other than NixOS also for the text the test typed. Other changes
  at a logout are not compared.
- Plasma saves the name of every program with an open window at a logout,
  restart or power-off, to start it again at the next login (read in 6.7 and
  6.8). Beside a
  decoy's Plasma the window therefore carries Konsole's name (`org.kde.konsole`),
  and the taskbar shows it as one. If no Konsole was open, the next login opens
  one.
- Both controls are the desktop at rest around a `sudo` command, so whatever
  the desktop also does by itself in a control is not counted as the window's.
- The page the test types into has no text field. That the window has no
  clipboard beside the decoy rests on its code and unit tests, not on this test.
- The trace test reads the decoy image for the launcher's text only on NixOS.
  On the other distributions it walks the decoy disk for every entry read or
  changed, but does not scan the image's bytes.
- On the decoy the window runs in a mount namespace of its own: a private copy of
  every mount there was when it started, each `noatime`. In it the volume is
  taken away, and a copy of the window's files in RAM stands in its place, which
  no other program sees and which goes away with the window. The volume can
  therefore be unmounted and closed while the window is open. A stick or another
  disk cannot: it stays mounted in that copy until the window closes, and one
  pulled out before is left unclean. Close the window first.
- In a hidden session the window sees the system's own mounts, so a stick or a
  card can be unmounted and taken away while the window is open.

The volume's system gets no menu entry for the window yet: open it from a
terminal of the session with `sudo /nails gui`.
In a hidden session the window can also be started as `<window> --engine
<root>/nails`, as a menu entry would start it; it then asks pkexec to start the
helper. Started by hand anywhere else, the
window opens nothing, prints the `sudo` line to use, and exits.

**The limit of that start.** Started so, the window is started by your desktop,
not by the root launcher. A program of your account inside the hidden session
can trace it from before it runs, which no file mode prevents, and so reach
everything the window's helper offers in that session once you gave pkexec the
password: opening a disk plugged in (`unfence`), changing the configuration,
ending the session. If you do not trust every program you run in the hidden
session, open the window with `sudo <root>/nails gui`: from that start no other
program of your account can attach to it.

**What no start prevents.** Another program of your account can still operate
the window without attaching to it: through the accessibility bus it can press
the window's buttons and fill in its fields, as a screen reader does. And an
input method that learns keeps what you type into the window's fields, the
password fields aside, in its own files on whichever system you type it.

## How the window knows where it runs

The window and the helper each check where they run before they offer anything. They read
the mount table themselves.

In a hidden session `/` is ext4, and its device is the device-mapper device named
`nails-root`. `nails-init` makes that device for the volume's top crypt layer. The check
takes the last mount on `/` in `/proc/self/mountinfo`. Anything the window cannot read counts
as "not such a session".

The session's pages show only where both the window and the helper say yes. Where they
disagree, nothing runs. In a session the helper refuses the decoy's operations, which are
Enter by Restart with its Unload, Install and Copy.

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

### Install the Volume's System

This page runs `nails init <flake folder>#<configuration>`, which builds a NixOS
configuration's system into the volume's own Nix store. Do this once before the first Enter by
Restart. The [install guide](kexec-install.md#nixos) has the steps.

- **NixOS configuration** is the flake's absolute folder, `#` and the configuration's name,
  for example `/mnt/data/nixos#laptop`. Keep the configuration on the volume. The folder may
  hold letters, digits and `/ . _ + -`. The name may hold letters, digits and `. _ -`.
- **Install…** asks first. Each run adds a generation and can take a long while. The program's
  lines show as they come.
- Exit code 0 shows **The system is installed**. Anything else shows **Not installed** with the
  refusals.

### Copy This System onto the Volume

This page runs `nails init --clone`, which copies this Debian, Ubuntu, Fedora or Arch system
onto the volume and gives the copy's accounts a new password. Do this once before the first
Enter by Restart.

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
- **Last Entry** shows what `nails status` says, which is the last entry from the entry journal
  and whether a kernel is loaded. When the last start did not finish, the page says to enter with
  the release it names or to check the volume's system first.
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

Emergency only powers off. There is no restart and no return to the decoy, because a restart can
leave the volume's keys in memory for whoever starts the computer next. The helper runs `nails emergency`, which powers off at once with
no orderly shutdown. If the helper cannot act within a short time, the window runs
`systemctl poweroff` itself. If the screen is not dark within 3 seconds, hold the power
button.

### End Session

This page runs `nails deactivate`. The system shuts down in order and the computer powers off.
Save your work on the volume first.

- **Power Off…** asks **Power Off Now?** first. Work not saved on the volume is
  lost.
- When the shutdown has begun, the page shows **Powering Off**. If the screen is
  not dark within a minute, the computer powers off at once. If it still is
  not, hold the power button.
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

- **Installed NixOS system** (`init`): where dconf is on (GNOME). Choose the
  colour with the NixOS option `desktop.colour`: `teal` (the default), `green`,
  `blue`, `purple`, `red` or `slate`.
- **Copied system** (`init --clone`): always dark teal (`#0b4f4a`). GNOME gets a locked dconf
  database where the copy has `dconf`. KDE Plasma gets locked Kiosk settings and a wallpaper
  script where the copy has `plasmashell`.

Other desktops get no marker yet.

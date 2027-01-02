# For the person who set up the laptop

Most of this our program looks at too. It says what does not fit and changes nothing. What stands under "What to switch off before the first session" it does not see.

## What to switch off before the first session

- The log of a VPN or proxy program. Many write every address into a log on the disk, and then `nails.run` stands there too. [LOSSES.md](LOSSES.md) says how to switch some of them off. If you don't know how, expect that the name is kept.
- A keyboard helper that learns words. It keeps every word of the lines.
- Unlimited scrolling in Konsole or QTerminal, because then they write what is typed to the disk. The ordinary terminals of the other desktops are fine. VS Code, Warp and a tmux that saves its windows are not.
- Programs that keep a list of all that runs, see "With a keyboard that learns, or programs that write down what you do" in [LOSSES.md](LOSSES.md).
- The times when each program was last read. They show when somebody last began a session. The word `noatime` in the line of `/` in `/etc/fstab` switches that off. NixOS keeps no such times for its programs.

Some laptops keep a list of every start outside of the disk, ThinkPads for example. No program can stop that, see [LOSSES.md](LOSSES.md).

## With a VPN

A VPN of the normal system works in the hidden session too, until the last save is done. It has to be on every day. If it only runs on the days of a session it shows exactly those days.

If the VPN was on when the lines were typed, our page waits for it before it sends anything. If it does not come the page says "Your VPN is not there". There you can look again or take "Go on without it".

The VPN company then sees what the internet provider saw before. For a website that must not know you, use Tor, see [TOR.md](TOR.md). [LOSSES.md](LOSSES.md) has what a VPN can't do and where it is a danger.

## What the laptop needs

- One of these Linuxes on a PC with a 64 bit processor and 2.6 GB of memory: NixOS 26.05 or newer, Arch Linux, Fedora 44 or 45, Debian 13 or sid, Ubuntu 26.04 or 27.04, Linux Mint 27 or LMDE 7. Other Linuxes are refused, also relatives like EndeavourOS.
- `curl`, and a new Ubuntu or Debian has none. `sudo apt install curl` brings it.
- `kdump` and `boot.crashDump` can stay on. They write the memory to a disk when Linux crashes, so our program takes them out of the memory until the next start.
- A person who may use `sudo`. A Debian that was set up with a password for root does not allow it. There type `su -`, then `apt install sudo` and `adduser NAME sudo` with the login name, and log in again. Nobody else can type the lines for you, because the hidden home belongs to whoever types `sudo -i`.
- Linux 6.12 or newer, `uname -r` shows it. Only on NixOS can it be older, when `boot.kernelPackages` says so.
- OpenSSH 10.6 or newer (`ssh -V` shows it), or OpenSSH 10.0 to 10.5 with `openssl` 3.5 or newer (`openssl version`). A Fedora that was not installed from its live stick can miss `openssl`, and `sudo dnf install openssl` brings it. NetworkManager and `tar` have to be there too.
- Disks with ext4 or btrfs, which may be locked with LUKS. RAID, ZFS, thin volumes and one btrfs on two disks do not work.
- No other locked disk open. An ordinary second disk is fine when it stands in `/etc/fstab`, and a stick has to be out. When the home has a locked disk of its own, its line in `/etc/crypttab` may need the word `x-initrd.attach`.
- A home below `/home`. A login from the server of a company or a university is fine when its home is there too. We tried that in an emulator with Debian and `sssd`.
- A login that needs no file in the home. A security key or a code as the second step often keeps one there (`~/.config/Yubico/u2f_keys`, `~/.google_authenticator`). The hidden home does not have it, so you can't log in. Let PAM look for it in `/etc` first.
- A firewall that lets a program through when nobody answers its question. OpenSnitch does so as it comes. With `deny` at its `DefaultAction` our page reaches nothing.
- A keyboard that is built in or on a cable. Our page comes before the login, and there we never tried one with Bluetooth. A tablet without a keyboard does not work.
- Somebody who can read our page on the screen. It has no voice, and no screen reader runs there. A dock with DisplayLink does not show it, so open the lid of the laptop.

## Where it ran

On a real computer only NixOS ran so far, all others in an emulator. There we tried Fedora 45, Debian and Ubuntu with GNOME, Arch with KDE and Linux Mint 27, each with its whole desktop, and Fedora 44 and LMDE 7 with a text login.

Ubuntu 27.04 comes out on 22 April 2027, and we tried a version from before that day. Ubuntu 26.10 and Fedora 43 are not refused, but nobody tried whole sessions there. Ubuntu 24.04, Linux Mint 22 and older ones are refused.

# For the person who set up the laptop

The program looks at most of this too, says what does not fit and changes nothing. It never looks at the logs of a VPN or a proxy.

The laptop needs

- NixOS 26.05 or newer, Arch Linux, Fedora 45, Debian sid or Ubuntu 27.04, on a PC with a 64 bit processor and 2.6 GB of memory. Every Linux that is not named here is refused, also their relatives like EndeavourOS or Linux Mint. On all but NixOS it ran so far only in an emulator, never on a real computer. There we tried Fedora and Ubuntu with their whole desktop, the others with a text login
- OpenSSH 10.6 or newer (`ssh -V` shows it), NetworkManager, `curl` and `tar`
- disks with ext4 or btrfs, which may be locked with LUKS. RAID, ZFS, thin volumes and one btrfs on two disks do not work
- a home below `/home`
- a keyboard that is built in or on a cable. Our page comes before the login, and there we never tried one with Bluetooth. A tablet without a keyboard does not work
- no other locked disk open. An ordinary second disk is fine when it stands in `/etc/fstab`, and a stick has to be out
- `boot.crashDump` or `kdump` switched off, because it writes the memory to a disk when Linux crashes. On most laptops with Ubuntu it is on by itself, and `sudo systemctl disable --now kdump-tools` switches it off for good

When the home has a locked disk of its own, its line in `/etc/crypttab` may need the word `x-initrd.attach`. Big files wait online from Linux 6.5 on, with an older one all files come before the login.

Ubuntu 27.04 comes out on 22 April 2027, and we tried a version from before that day. Ubuntu 26.10 and older ones are refused. On 26.10 the text gives a wrong reason, the internet or the signatures, but it is OpenSSH, which is too old there.

## What to switch off before the first session

- **The log of a VPN or proxy program.** Many write every address into a log on the disk, and then `nails.run` stands there too. [LOSSES.md](LOSSES.md) says how for some of them. If you don't know how, expect that the name is kept.
- **A keyboard helper that learns words.** It keeps every word of the lines.
- **Unlimited scrolling in Konsole or QTerminal,** because then they write what is typed to the disk. The ordinary terminals of the other desktops are fine. VS Code, Warp and a tmux that saves its windows are not.
- Programs that keep a list of all that runs, see "What stays on this laptop" in [LOSSES.md](LOSSES.md).

Some laptops keep a list of every start outside of the disk, ThinkPads for example. No program can stop that, see [LOSSES.md](LOSSES.md).

## With a VPN

A VPN of the normal system works in the hidden session too, until the last save is done. It has to be on every day. If it only runs on the days of a session it shows exactly those days.

If the VPN was on when the lines were typed, our page waits for it before it sends anything. If it does not come the page says "Your VPN is not there". There you can look again or take "Go on without it".

The VPN company then sees what the internet provider saw before. For a website that must not know you, use Tor, see [TOR.md](TOR.md). [LOSSES.md](LOSSES.md) has what a VPN can't do and where it is a danger.

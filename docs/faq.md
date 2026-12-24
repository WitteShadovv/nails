# Frequently asked questions

Short answers, with links to the documents that hold the details. The
[threat model](threat-model.md) is the only place the threat model is written
down. Where this page and the threat model differ, the threat model is right.

This page describes the development branch, `next`, which 0.4.0 is planned to
ship. No release has this design yet.

**Start here**

- [What does NAILS do?](#what-does-nails-do)
- [Is it ready to rely on?](#is-it-ready-to-rely-on)
- [Is NAILS for me?](#is-nails-for-me)
- [How do I try it?](#how-do-i-try-it)

**Protection**

- [What does it protect against?](#what-does-it-protect-against)
- [What does it not protect against?](#what-does-it-not-protect-against)
- [Does NAILS encrypt my data?](#does-nails-encrypt-my-data)
- [My laptop was taken and given back. What now?](#my-laptop-was-taken-and-given-back-what-now)

**Compatibility**

- [Does it work with Secure Boot?](#does-it-work-with-secure-boot)
- [Which distributions does it run on?](#which-distributions-does-it-run-on)
- [Has it been tested on real hardware?](#has-it-been-tested-on-real-hardware)

**Other tools**

- [How does its approach differ from Tails, Qubes OS, Whonix and VeraCrypt?](#how-does-its-approach-differ-from-tails-qubes-os-whonix-and-veracrypt)
- [Can I use NAILS together with those tools?](#can-i-use-nails-together-with-those-tools)

## What does NAILS do?

Your normal installed system, called the decoy, stays as it is. An encrypted
volume holds a second, complete Linux system. `nails activate` shuts the decoy
down and restarts the computer straight into that system, without going through
the firmware. The hidden system runs entirely from the volume and mounts none
of the decoy's disks. Ending the session powers the computer off, and the next
power-on starts the decoy as usual.

NAILS itself, its settings and all your hidden files live on the volume, not on
the decoy. The [architecture overview](architecture.md) explains why it works
this way.

## Is it ready to rely on?

No. NAILS is alpha software, its automated tests run in virtual machines, and the
threat model lists [open findings](threat-model.md#open-findings) and
[what has not been validated](threat-model.md#what-has-not-been-validated).
Commands and files can still change. Try it on a computer you can lose.

## Is NAILS for me?

NAILS may fit if all of these are true:

- You run Linux on a laptop or desktop that you control.
- Your worry is someone who takes the powered-off machine, copies its disks
  and looks for signs that you used a hidden environment. They may also make
  you unlock the decoy once.
- You can keep the decoy amnesic, which means it keeps no record of its own
  use on disk: its journal in RAM, no syslog or audit daemon and no disk swap,
  among other things. [Decoy requirements](decoy-requirements.md) has the full
  list and says how, per distribution.
- You can put the hidden volume on storage of its own, prepared on another
  computer or from a live system such as Tails.
- Your computer fits: a working IOMMU, graphics that can restart without a
  power cycle ([requirements](using-nails.md#requirements)).
- You are willing to test the whole routine before you rely on it.

These are the main points, not all of them. The threat model's
[assumptions](threat-model.md#assumptions) are the full list, and full-disk
encryption of the decoy's disk is one of them.

NAILS is probably not for you if:

- you need anonymity on the network. The session uses the decoy's line and
  network hardware. There is an optional Tor mode for NixOS, with
  [limits](kexec-preview.md#the-tor-mode);
- your risk is someone who reaches the running machine, or who can make you
  reveal the hidden volume's passphrase;
- you want to use it on a phone or a cloud server. Both are
  [non-goals](../README.md#non-goals);
- you want software that is past alpha (see
  [Is it ready to rely on?](#is-it-ready-to-rely-on)).

## How do I try it?

In a virtual machine first: [Try NAILS in a virtual machine](try-it.md). On a
real computer, one you can lose:

1. Check the [requirements](using-nails.md#requirements).
2. Follow [Installing NAILS](kexec-install.md) for your distribution. Until
   0.4.0 is released you have to build the programs yourself.
3. Read the [operator guide](operator-guide.md) before the first entry.

## What does it protect against?

One adversary: someone with offline access to the disks after the fact, who may
also make you unlock the decoy once. If the
[assumptions](threat-model.md#assumptions) hold:

- the session's files, logs and shell history are on the volume, not on the
  decoy's disk;
- nothing on the decoy starts the hidden system or names it (the
  [invariant](threat-model.md#invariant));
- the session's programs can write to no disk but the volume and a USB disk or
  SD card you open yourself (the
  [write fence](threat-model.md#the-write-fence)). Root in the session can take
  that fence down on purpose.

What stays behind in spite of that is in the
[residue catalog](residue-catalog.md).

## What does it not protect against?

The full list is under [Out of scope](threat-model.md#out-of-scope). In short:

- anyone with access to the running computer, memory forensics and cold-boot
  attacks. Leave the computer off for a few minutes before you hand it over;
- network observers and online services;
- being forced to reveal the volume's passphrase, and pressure that goes on;
- an adversary who images the disk more than once and compares the images;
- the drive's own counters, which show hours the decoy cannot explain;
- firmware or hardware tampering, keyloggers and side channels;
- an examiner's suspicion. NAILS is public, and the decoy still shows
  encryption tools and encrypted space.

## Does NAILS encrypt my data?

No. The hidden volume and its deniability come from the storage backend you
choose, for example a VeraCrypt hidden volume or a LUKS2 volume. NAILS adds
nothing to the backend's own claim. A LUKS volume is visibly an encrypted
volume. VeraCrypt's own documentation says its
[hidden volume](https://veracrypt.jp/en/Hidden%20Volume.html) should be
impossible to prove only if its
[requirements](https://veracrypt.jp/en/Security%20Requirements%20for%20Hidden%20Volumes.html)
are followed. See [storage backends](backends.md).

## My laptop was taken and given back. What now?

This also covers a border check, a repair, or a laptop left where someone could
work on it. The operator guide has the full advice under
[A laptop that was out of your control](operator-guide.md#a-laptop-that-was-out-of-your-control).
The short version:

- Assume it was changed and its disks were copied. You cannot prove otherwise.
- Do not type the hidden volume's passphrase on it, do not attach the hidden
  volume to it and do not run `nails` from it.
- NAILS does not detect tampering. Changed firmware, a changed boot partition
  or a hardware keylogger can capture what you type later. Reinstalling the
  decoy does not remove changed firmware or added hardware.
- If the hidden volume was on a disk they had, stop writing to that disk. Two
  copies taken at different times can show that space which looked unused has
  changed.
- To get your data back, unlock the volume read-only on a computer you trust,
  for example one started from Tails, and copy the files out. Do not run
  programs from that volume. Then move to new storage with a new passphrase.

## Does it work with Secure Boot?

Yes, with a condition. Under Secure Boot the decoy may only load a kernel that
its distribution signed, so the session runs the decoy's own running kernel,
and the hidden system needs the modules for exactly that kernel. After a kernel
update on the decoy you have to install the same kernel in the hidden system,
or `activate` refuses (`kernel-modules`). One VM test covers this, on Ubuntu
26.04.

NAILS itself changes no boot entry, no file on the EFI system partition and no
EFI variable. The computer's firmware keeps records of its own.

## Which distributions does it run on?

| Distribution | How the hidden system is made |
|---|---|
| NixOS | from a NixOS configuration of yours |
| Debian 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45, Arch | as a copy of the running decoy |
| Image-based systems (Silverblue, Kinoite, CoreOS, bootc) | not supported |

Each of them is tested in virtual machines, the distributions other than NixOS
with their cloud images, which have no desktop, but for one Fedora KDE Plasma test.

## Has it been tested on real hardware?

There is no published record of runs on real computers. The automated tests run
in virtual machines. See
[what has not been validated](threat-model.md#what-has-not-been-validated).

## How does its approach differ from Tails, Qubes OS, Whonix and VeraCrypt?

They solve different problems, and each is described here from its own
documentation. This is a comparison of approaches, not of quality.

| Tool | How you start it | Main goal |
|---|---|---|
| Tails | A live system from a USB stick | Leave no trace on the computer, and send internet traffic through Tor |
| Qubes OS | An installed operating system | Isolate parts of the running system in virtual machines |
| Whonix | Two virtual machines | Anonymity on the network, through Tor |
| VeraCrypt hidden operating system | A password at VeraCrypt's boot loader | A hidden Windows system next to a decoy system |
| NAILS | A command on the running decoy | Keep the hidden session's traces off the decoy's disk |

**Tails** is a live system you start from a USB stick instead of the installed
system. Its [about page](https://tails.net/about/) says it "always starts
empty and leaves no trace when you leave". The same page says that what you do
on the internet from Tails goes through the Tor network, and that you can keep
some files in an encrypted Persistent Storage on the stick. Its
[warnings](https://tails.net/doc/about/warnings/index.en.html) say it "makes it
clear that you are using Tor and probably Tails".
NAILS starts from the installed system instead of a stick, and its hidden system
keeps everything on the volume from one session to the next. It gives no network
anonymity by default.

**Qubes OS** is, in its
[introduction](https://doc.qubes-os.org/en/latest/introduction/intro.html), "a
free and open-source, security-oriented operating system for single-user
desktop computing" that uses Xen virtual machines, called qubes, to
"compartmentalize your digital life". Its focus is isolating parts of a
running system from each other. NAILS has one hidden session, no virtual
machines, and puts attacks on the running system out of scope. Its target is
what an offline examiner finds on the decoy disk afterwards.

**Whonix**, in its [about page](https://www.whonix.org/wiki/About), consists
of two virtual machines, a Gateway that runs Tor and a Workstation, where "all
connections are forced through Tor or otherwise blocked". Its goal is
anonymity on the network. NAILS does not address that goal: the hidden session
uses the decoy's connection and network card. A NixOS session shows its own host
name, DHCP identity and IPv6 address there
([open finding](threat-model.md#open-findings)).

**A VeraCrypt hidden operating system** is, in VeraCrypt's
[documentation](https://veracrypt.jp/en/VeraCrypt%20Hidden%20Operating%20System.html),
"a system (for example, Windows 7 or Windows XP) that is installed in a hidden
VeraCrypt volume", next to a decoy operating system. You choose between them by
the password you type at the VeraCrypt boot loader. While the hidden system
runs, VeraCrypt makes local unencrypted filesystems and non-hidden VeraCrypt
volumes read-only. Its goal is the closest to NAILS. The differences in
approach:

- NAILS is for Linux.
- NAILS adds no boot loader and no boot entry. The decoy boots as it always
  does, and you enter the hidden system from the running decoy.
- NAILS uses a VeraCrypt hidden volume (or another encrypted volume) as its
  storage, so VeraCrypt's own requirements for hidden volumes still apply.
- During a session the write fence keeps the session's programs off the decoy's
  disks, which is a similar idea to VeraCrypt's read-only rule.

## Can I use NAILS together with those tools?

Yes, in some ways:

- The first install of NAILS is meant to happen outside the decoy, and Tails is
  one way to do it: see [First install from Tails](install-from-tails.md).
- A VeraCrypt hidden volume is a supported backend: see
  [storage backends](backends.md).
- You can run Tor Browser inside the hidden session. Tor use is visible to your
  provider: if the decoy never uses Tor, it dates your sessions. See
  [Network anonymity and Tor](operator-guide.md#network-anonymity-and-tor).

If something does not work as these docs say, see [SUPPORT.md](../SUPPORT.md).
Report security problems as [SECURITY.md](../SECURITY.md) describes.

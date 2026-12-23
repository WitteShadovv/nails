# Frequently asked questions

Short answers, with links to the documents that hold the details. The
[threat model](threat-model.md) is the only place the threat model is written
down. Where this page and the threat model differ, the threat model is right.

- [Is NAILS for me?](#is-nails-for-me)
- [What does NAILS do, in one paragraph?](#what-does-nails-do-in-one-paragraph)
- [What does it protect against?](#what-does-it-protect-against)
- [What does it not protect against?](#what-does-it-not-protect-against)
- [Does NAILS encrypt my data?](#does-nails-encrypt-my-data)
- [My laptop was taken and given back. What now?](#my-laptop-was-taken-and-given-back-what-now)
- [Does it work with Secure Boot?](#does-it-work-with-secure-boot)
- [Which distributions does it run on?](#which-distributions-does-it-run-on)
- [Has it been tested on real hardware?](#has-it-been-tested-on-real-hardware)
- [How does its approach differ from Tails, Qubes OS, Whonix and VeraCrypt?](#how-does-its-approach-differ-from-tails-qubes-os-whonix-and-veracrypt)
- [Can I use NAILS together with those tools?](#can-i-use-nails-together-with-those-tools)
- [What is the kexec preview?](#what-is-the-kexec-preview)
- [Is it ready to rely on?](#is-it-ready-to-rely-on)

## Is NAILS for me?

NAILS may fit if all of these are true:

- You run Linux on a laptop or desktop that you control.
- Your worry is someone who takes the powered-off machine, copies its disks
  and looks for signs that you used a hidden environment. They may also make
  you unlock the normal system (the decoy) once.
- You can keep the decoy amnesic: its journal in RAM, no syslog or audit
  daemon, no disk swap. [Decoy requirements](decoy-requirements.md) says how,
  per distribution.
- You can put the hidden volume on storage of its own, prepared on another
  computer or from a live system such as Tails.
- You are willing to rehearse the setup on your own machine before you rely
  on it.

NAILS is probably not for you if:

- you need anonymity on the network. NAILS routes nothing through Tor, and the
  hidden session uses the decoy's IP address, hostname and MAC addresses;
- your risk is someone who reaches the running machine, or who can make you
  reveal the hidden volume's passphrase;
- you want to use it on a phone or a cloud server. Both are
  [non-goals](../README.md#non-goals);
- you want a tool with a stable release behind it. NAILS is alpha software
  (see [Is it ready to rely on?](#is-it-ready-to-rely-on)).

## What does NAILS do, in one paragraph?

There are two environments on one machine: the decoy, which is your normal
installed system, and a hidden session. `nails activate` starts the same system
again with `systemctl soft-reboot`, inside an overlay whose writable layer sits
on a hidden volume that you unlocked yourself. Everything the hidden session
writes through the decoy's filesystems lands on the hidden volume. The session
always ends in a power-off, and the next power-on boots the decoy as usual.
NAILS itself, its configuration and its data live on the hidden volume, not on
the decoy. The [architecture overview](architecture.md) explains why it works
this way and what that costs.

## What does it protect against?

One adversary: someone with offline access to the disks after the fact, who may
also make you unlock the decoy once. For that case, after a clean session on a
correctly prepared decoy:

- the files, logs, shell history and package builds of the hidden session are
  on the hidden volume, not on the decoy disk;
- nothing on the decoy starts the hidden session: no boot entry, initrd change,
  unit or binary (the [invariant](threat-model.md#invariant));
- the decoy's disks are read-only in the kernel for the whole session (the
  [write fence](threat-model.md#the-write-fence)), so a program NAILS does not
  know of gets an error instead of writing to them.

A short list of [residual channels](threat-model.md#residual-channels) goes
around the overlay. Each one is bounded by an assumption or documented as a
gap. You can check your own setup with `nails check` before entry,
`nails verify` for known artifacts and `nails rehearse`, which plants a canary
and searches the raw decoy disk for it. See the
[operator guide](operator-guide.md#rehearsing-before-you-rely-on-it).

## What does it not protect against?

The full list is in the threat model's
[out of scope](threat-model.md#out-of-scope) section. In short:

- anyone with access to the running machine, memory forensics and cold-boot
  attacks. RAM keeps data for a while after the power-off, so leave the machine
  off for a few minutes before you hand it over;
- network observers, your internet provider, VPN providers and online services.
  They see what the hidden session does, as they see the decoy;
- being forced to reveal the hidden volume's passphrase, physical coercion, or
  repeated coercion;
- an adversary who images the disk more than once and compares the images;
- firmware or hardware tampering, keyloggers and side channels;
- whether the hidden volume can be told apart from random data. That depends
  on the storage backend, not on NAILS (see
  [Does NAILS encrypt my data?](#does-nails-encrypt-my-data));
- an examiner's suspicion. NAILS is public. The decoy will still show
  encryption tools and encrypted space. `verify --offline --examiner` lists
  these setup traces on a decoy image so you can remove or explain them, but
  explaining them is up to you.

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
  for example one started from Tails, and copy the files out. Then move to new
  storage with a new passphrase.

## Does it work with Secure Boot?

For the released tool, yes. The session is entered with a soft-reboot, which
restarts userspace on the kernel that is already running and loads no new
kernel. Secure Boot does not affect it (see
[What has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware)).
NAILS does not change boot entries, ESP files or EFI variables; VM tests compare
them before and after a session (the [invariant](threat-model.md#invariant)).

The [kexec preview](#what-is-the-kexec-preview) does load a kernel. Under
Secure Boot or kernel lockdown a cloned system runs the decoy's own running
kernel, so after a kernel update on the decoy `activate` can refuse until the
copy has modules for it. CI runs an Ubuntu 26.04 clone with Secure Boot on in a
virtual machine. See
[Setting up the kexec entry](kexec-setup.md#what-the-hidden-session-looks-like).

## Which distributions does it run on?

The released tool, per the [platform matrix](../README.md#requirements):

| Distribution | Status |
|---|---|
| NixOS | Supported, with a hidden NixOS configuration if you want one |
| Debian 13 | Supported |
| Ubuntu 24.04 and 26.04 | Supported |
| Fedora 44 and 45, Cloud edition | Provisional, until a run on real hardware has passed |
| Later Debian, Ubuntu or Fedora releases, other Fedora editions | Run with a warning that NAILS has not been tested on them |
| Arch and other distributions | Refused for now; see the [roadmap](../ROADMAP.md) |
| Image-based systems (ostree) and hosts without systemd | Refused |

Every host needs systemd 254 or newer and Linux 6.1 or newer. The decoy root
must be on a block device (ext4, xfs, btrfs or f2fs), not on tmpfs, ZFS or an
overlay.

The kexec preview has its own table in
[Setting up the kexec entry](kexec-setup.md). Today only its NixOS path is on
the `next` branch. The Debian, Ubuntu, Fedora and Arch paths wait for pull
requests that are not merged yet.

## Has it been tested on real hardware?

Not yet in a way the docs can claim. The session is validated in virtual
machines: NixOS VM tests, Debian 13, Ubuntu 24.04 and 26.04 smoke runs, Fedora
44 and 45 runs with SELinux enforcing, and a nightly forensic oracle that
images the decoy disk and scans it. The threat model's
[evaluation scope](threat-model.md#evaluation-scope) lists what those cover.
The operator guide lists
[what has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware),
such as GPU and Wi-Fi after the switch, docks, TPM-sealed decoy roots and GRUB.
Rehearse on your own machine before you rely on it.

## How does its approach differ from Tails, Qubes OS, Whonix and VeraCrypt?

They solve different problems, and each is described here from its own
documentation. This is a comparison of approaches, not of quality.

**Tails** is a live system you start from a USB stick instead of the installed
system. Its [about page](https://tails.net/about/) says it "always starts
empty and leaves no trace when you leave", that "all connections to the
Internet go through the Tor network", and that you can keep some files in an
encrypted Persistent Storage on the stick. Its
[warnings](https://tails.net/doc/about/warnings/index.en.html) say it "makes it
clear that you are using Tor and probably Tails".
NAILS works the other way round: the hidden session is your installed system,
started again on an overlay, and it keeps its changes on the hidden volume from
one session to the next. NAILS gives no network anonymity.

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
uses the decoy's own connection and network identity.

**A VeraCrypt hidden operating system** is, in VeraCrypt's
[documentation](https://veracrypt.jp/en/VeraCrypt%20Hidden%20Operating%20System.html),
"a system (for example, Windows 7 or Windows XP) that is installed in a hidden
VeraCrypt volume", next to a decoy operating system. You choose between them by
the password you type at the VeraCrypt boot loader. While the hidden system
runs, VeraCrypt makes local unencrypted filesystems and non-hidden VeraCrypt
volumes read-only. NAILS is the closest in goal. The differences in approach:

- NAILS is for Linux. The hidden session is the decoy's own system started
  again on an overlay, not a second installed system.
- NAILS adds no boot loader and no boot entry. The decoy boots as it always
  does, and you enter the hidden session from the running decoy.
- NAILS uses a VeraCrypt hidden volume (or LUKS2) as its storage, so
  VeraCrypt's own requirements for hidden volumes still apply.
- The decoy's disks are made read-only in the kernel during the session (the
  [write fence](threat-model.md#the-write-fence)), which is a similar idea to
  VeraCrypt's read-only rule.

## Can I use NAILS together with those tools?

Yes, in some ways:

- The first install of NAILS is meant to happen outside the decoy, and Tails is
  one way to do it: see [First install from Tails](install-from-tails.md).
- A VeraCrypt hidden volume is a supported backend: see
  [storage backends](backends.md).
- You can run Tor Browser, or route the session through a Whonix gateway, from
  inside the hidden session. There is a caveat that matters: Tor use is visible
  to your internet provider. If the decoy never uses Tor, Tor use only during
  hidden sessions dates them. See
  [Network anonymity and Tor](operator-guide.md#network-anonymity-and-tor).

## What is the kexec preview?

`nails-kexec` is a second way to enter a hidden session: it boots a separate
system from the hidden volume by kexec, instead of an overlay on the decoy. It
is an unreleased preview. No release contains it, and it makes no safety
claim; the threat model describes the released tool only. Read
[the kexec preview](kexec-preview.md) for how it works and what it does not
cover, and [Setting up the kexec entry](kexec-setup.md) for the steps per
distribution.

## Is it ready to rely on?

NAILS is released as alpha software. Interfaces and workflows can still change
between releases. The forensic claims hold only on the
[evaluated configuration](threat-model.md#evaluation-scope) and under the
threat model's [assumptions](threat-model.md#assumptions). Before you rely on
it, test your exact hardware, storage backend, activation path and recovery
steps, and run `nails rehearse` on the real machine. The
[operator guide](operator-guide.md) walks through all of it, and the
[CLI reference](cli.md) lists every command.

If something does not work as these docs say, see [SUPPORT.md](../SUPPORT.md).
Report security problems as [SECURITY.md](../SECURITY.md) describes.

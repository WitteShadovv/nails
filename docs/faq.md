# Frequently asked questions

Short answers, with links to the documents that hold the details. The
[threat model](threat-model.md) is the only place the threat model is written
down. Where this page and the threat model differ, the threat model is right.

This page describes the current development branch, `next`, which is ahead of
every release. The newest release when this was written, v0.3.0-rc.3, is a
pre-release. Among other things it differs in three ways that matter here:
`deactivate` soft-reboots back to the decoy instead of powering off, there is
no write fence, and Fedora is refused. [CHANGELOG.md](../CHANGELOG.md) lists
the changes since that release.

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

**Status**

- [What is the kexec preview?](#what-is-the-kexec-preview)

## What does NAILS do?

Your normal installed system, called the decoy, stays as it is. When you want
to, you start a second, hidden session from it. What the hidden session
writes to its files is saved to a separate encrypted volume that you unlock
yourself, not to the decoy's disk. Ending the hidden session powers the
machine off, and the next power-on boots the decoy as usual.

In more detail: `nails activate` starts the same system again with
`systemctl soft-reboot`, which restarts all programs but keeps the running
kernel. The new session runs inside an overlay, a layered filesystem whose
writable layer sits on the hidden volume. Everything the hidden session writes
through the decoy's filesystems lands there. The few writes that go around
the overlay are listed under
[residual channels](threat-model.md#residual-channels). NAILS itself, its
configuration and its data also live on the hidden volume, not on the decoy. The
[architecture overview](architecture.md) explains why it works this way and
what that costs.

## Is it ready to rely on?

Not without your own testing. NAILS is alpha software. Interfaces and workflows
can still change between releases. The forensic claims hold only on the
[evaluated configuration](threat-model.md#evaluation-scope) and under the
threat model's [assumptions](threat-model.md#assumptions). Before you rely on
it, test your exact hardware, storage backend, activation path and recovery
steps, and run `nails rehearse` on the real machine.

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
- You are willing to rehearse the setup on your own machine before you rely
  on it.

These are the main points, not all of them. The threat model's
[assumptions](threat-model.md#assumptions) are the full list, and full-disk
encryption of the decoy's disk is one of them.

NAILS is probably not for you if:

- you need anonymity on the network. NAILS routes nothing through Tor. The
  hidden session uses the decoy's IP address, hostname, MAC addresses,
  machine-id and network profiles, and by default the decoy's user accounts
  and homes;
- your risk is someone who reaches the running machine, or who can make you
  reveal the hidden volume's passphrase;
- you want to use it on a phone or a cloud server. Both are
  [non-goals](../README.md#non-goals);
- you want software that is past alpha (see
  [Is it ready to rely on?](#is-it-ready-to-rely-on)).

## How do I try it?

1. Check the [requirements](../README.md#requirements) for your distribution,
   decoy and storage.
2. Download a release and check it as
   [Verifying a release](verify-release.md) describes. Pick it with care: the
   release GitHub marks *Latest*, 0.2.0, is an earlier design that these docs
   do not describe, and a pre-release can be behind `next`.
   [Installation](../README.md#installation) in the README says which release
   is which.
3. Prepare the hidden volume and install NAILS on it from outside the decoy,
   for example with [First install from Tails](install-from-tails.md).
4. Follow the [operator guide](operator-guide.md) for the decoy setup and the
   first session.
5. Run `nails check` on the decoy before the first entry, and
   `nails rehearse` to test the setup on your own machine
   ([Rehearsing before you rely on it](operator-guide.md#rehearsing-before-you-rely-on-it)).

The [CLI reference](cli.md) lists every command.

## What does it protect against?

One adversary: someone with offline access to the disks after the fact, who may
also make you unlock the decoy once. For that case, after a clean session on a
correctly prepared decoy:

- the files, logs, shell history and package builds of the hidden session are
  on the hidden volume, not on the decoy disk;
- nothing on the decoy starts the hidden session: no boot entry, initrd change,
  unit or binary (the [invariant](threat-model.md#invariant));
- on `next`, newer than v0.3.0-rc.3: the disks the decoy has mounted at entry,
  their partitions and the devices stacked on them are read-only in the kernel
  for the whole session (the [write fence](threat-model.md#the-write-fence)).
  A program NAILS does not know of gets an error instead of writing to them.
  The same section lists what the fence does not cover, such as disks the
  decoy does not mount at entry and a root user who sets out to undo it.

These claims are evaluated on one configuration (see
[evaluation scope](threat-model.md#evaluation-scope)): a NixOS decoy with an
ext4 root, no swap, volatile journald and a VeraCrypt hidden volume. Other
setups are covered by smoke and gate runs, and claims outside that scope are
unverified.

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
  for example one started from Tails, and copy the files out. Do not run
  programs from that volume. Then move to new storage with a new passphrase.

## Does it work with Secure Boot?

It should not matter for the soft-reboot entry. A soft-reboot restarts
programs on the kernel that is already running and loads no new kernel, so
Secure Boot does not affect it (see
[What has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware)).
No VM test of the soft-reboot entry boots with Secure Boot switched on, so
this rests on how a soft-reboot works, not on a test of its own.

NAILS itself does not change boot entries, the files on the EFI system
partition or the firmware's EFI variables. VM tests compare the list of files
on the EFI system partition and the list of EFI variables before and after a
session (the [invariant](threat-model.md#invariant)). Other programs in the
session can still try to write EFI variables, which is one of the
[residual channels](threat-model.md#residual-channels).

The [kexec preview](#what-is-the-kexec-preview) does load a kernel, so Secure
Boot matters there. [Its page](kexec-preview.md) says what it does on a decoy
in kernel lockdown.

## Which distributions does it run on?

On `next`, per the [platform matrix](../README.md#requirements). The
pre-release v0.3.0-rc.3 refuses Fedora.

| Distribution | Status |
|---|---|
| NixOS | Supported. A hidden NixOS configuration is built and entered in the same step |
| Debian 13 | Supported, with the merged-`/usr` layout |
| Ubuntu 24.04 and 26.04 | Supported. On 26.04, chrony and CUPS fail inside the hidden session |
| Fedora 44 and 45, Cloud edition | Provisional, until a run on real hardware has passed |
| Later Debian, Ubuntu or Fedora releases, other Fedora editions | Run with a warning that NAILS has not been tested on them |
| Debian 12, Ubuntu 22.04, Fedora before 44 | Refused: systemd too old, or below the supported release |
| Arch and other distributions | Refused for now; see the [roadmap](../ROADMAP.md) |
| Image-based systems (ostree) and hosts without systemd | Refused |

Derivatives of Debian, Ubuntu and Fedora have rules of their own, in the
platform matrix in the README.

Every host needs systemd 254 or newer and Linux 6.1 or newer. The decoy root
must be on a block device (ext4, xfs, btrfs or f2fs), not on tmpfs, ZFS or an
overlay.

The kexec preview has requirements of its own, which
[its page](kexec-preview.md) describes. On `next` it can make the hidden
system from a NixOS configuration, or clone a Debian, Ubuntu, Fedora or Arch
decoy with `init --clone`. None of that is released, and it is tested only in
virtual machines.

## Has it been tested on real hardware?

No run on real hardware is part of the evidence yet. The session is validated
in virtual machines: NixOS VM tests, Debian 13, Ubuntu 24.04 and 26.04 smoke
runs, Fedora 44 and 45 runs with SELinux enforcing, and a nightly forensic
oracle that images the decoy disk and scans it. The threat model's
[evaluation scope](threat-model.md#evaluation-scope) lists what those cover.
The operator guide lists
[what has not been validated on hardware](operator-guide.md#what-has-not-been-validated-on-hardware),
such as GPU and Wi-Fi after the switch, docks, TPM-sealed decoy roots and GRUB.
Rehearse on your own machine before you rely on it.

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
volumes read-only. Its goal is the closest to NAILS. The differences in
approach:

- NAILS is for Linux. The hidden session is the decoy's own system started
  again on an overlay, not a second installed system.
- NAILS adds no boot loader and no boot entry. The decoy boots as it always
  does, and you enter the hidden session from the running decoy.
- NAILS uses a VeraCrypt hidden volume (or LUKS2) as its storage, so
  VeraCrypt's own requirements for hidden volumes still apply.
- On `next`, newer than v0.3.0-rc.3, the disks the decoy has mounted at entry are
  read-only in the kernel during the session (the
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
system from the hidden volume by kexec (loading a new kernel from the running
one), instead of an overlay on the decoy. It is an unreleased preview. No
release contains it, and it makes no safety claim; the threat model describes
the soft-reboot entry only. Read [the kexec preview](kexec-preview.md) for how
it works, how to set it up and what it does not cover.

If something does not work as these docs say, see [SUPPORT.md](../SUPPORT.md).
Report security problems as [SECURITY.md](../SECURITY.md) describes.

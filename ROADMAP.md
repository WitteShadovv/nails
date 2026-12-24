# Roadmap

NAILS is in **alpha**. This roadmap is a Now / Next / Later view of where the project is going. It
is about direction, not dates.

> [!NOTE]
> Roadmap items describe current priorities, not release commitments. Ordering may change as the
> project and its threat-model validation evolve. Issue links point at open discussions; open a new
> issue if the scenario you care about is not tracked.

## Now

Work in progress for 0.4.0, the first release that enters a session by kexec.

- **Close the open findings.** The threat model lists them under
  [Open findings](docs/threat-model.md#open-findings).
- **Evidence from real computers.** The automated tests run in virtual machines. The entry has to be
  shown on laptops and desktops: graphics, lids, Wi-Fi, docks, firmware logs.
- **A forensic check of real sessions.** Scan a decoy's disk image after an entry with the forensic
  oracle, every night.
- **The window on the decoy.** It opens in a hidden session only, until each desktop has passed a
  test of what the window leaves on the decoy.
- **A complete release bundle**, with every program the entry needs.

## Next

- **Desktop images in the tests.** All distribution cells but one, on Fedora KDE Plasma, use cloud images without a desktop.
- **A rehearsal.** A way to test your own setup: write a marker in a session, then search the
  decoy's raw disk for it.
- **Updating a cloned system's copies of NAILS** with a command instead of by hand.
- **aarch64 support.** Build, test and release for 64-bit ARM.

## Later / Research

- **Memory forensics.** Study what stays in RAM after a session and after the power-off
  ([#5](https://github.com/WitteShadovv/nails/issues/5)).
- **More disk-image work**: other distributions and file systems, and a decoy imaged after a power
  cut ([#6](https://github.com/WitteShadovv/nails/issues/6)).
- **Usability study.** Watch real users set NAILS up and end sessions, and find where they go wrong.

## How to read this roadmap

In general, NAILS prioritizes, in order:

1. Safety, security and correctness
2. Reliability of core system workflows
3. Clear operator experience and recovery paths
4. Maintainability and testability
5. Documentation that matches shipped behavior

## Feedback

If there is a capability, hardening effort or workflow improvement you would like prioritized, open
an issue with the operating scenario and the risk you are trying to address. Issues are public, so
describe the scenario in general terms rather than your actual setup.

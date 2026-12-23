# NAILS documentation

Start with the [project README](../README.md). It says what NAILS is, where it
stands and what it does not do. [Using NAILS](using-nails.md) then gives the
requirements, the quick start and the commands. The documents below go deeper.
They are grouped by who they are for: people who use NAILS, people who want the
details of a single setting or command, and people who work on the code.

New here? The [FAQ](faq.md) answers the first questions in short: who NAILS is
for, what it does and does not protect against, Secure Boot, which
distributions it runs on, and how its approach differs from Tails, Qubes OS,
Whonix and a VeraCrypt hidden operating system.

To see NAILS work without risking a real machine, start with
[Try NAILS in a virtual machine](try-it.md).

These documents describe 0.4.0, which is still in release-candidate testing.
The supported stable line, 0.2.x, works differently: see
[SECURITY.md](../SECURITY.md#supported-versions).

File names stay flat under `docs/` because the CLI's own messages and the
release bundle refer to them by path.

## If you use NAILS

### Read these first

Read them in this order before you rely on NAILS for anything that matters.

| Document | What it covers |
|---|---|
| [Using NAILS](using-nails.md) | The requirements and the platform matrix, installing the binary, the quick start, the session lifecycle, the safety notes, troubleshooting, the commands, exit codes and JSON output, and upgrading from an earlier release. |
| [Threat model](threat-model.md) | Who NAILS defends against, what it assumes, what is out of scope and what it leaves behind. The threat model is written down here and nowhere else. |
| [Operator guide](operator-guide.md) | The whole workflow by where each step runs, how a session ends (deactivate, emergency, recover), the panic switch, the recovery runbook, the known limits and [advice](operator-guide.md#advice-for-you) on returned laptops, passphrases and backups. |
| [Decoy requirements](decoy-requirements.md) | What the decoy must and must not keep (journal in RAM, no syslog or swap, lid switch, shell history), how to set it up on each platform, and the full list of residue. |
| [Storage backends](backends.md) | Which hidden-volume backends work, how to open each, and what can give each away (discards, timestamps, copy-on-write). |

### Installing and updating

| Document | What it covers |
|---|---|
| [Verify a release](verify-release.md) | How to check a downloaded release (checksum and provenance) without leaving a trace on the decoy. |
| [First install from Tails](install-from-tails.md) | Installing NAILS for the first time from Tails, a live system that keeps nothing, and why its VeraCrypt volume must use PBKDF2. |
| [Distribution channels](distribution.md) | Why the only way to install NAILS is a verified binary on the hidden volume. |
| [Shell history forensics](bash-history-forensics.md) | Where a shell can record commands, and how NAILS and the decoy setup keep them off the decoy disk. |

### Looking something up

| Document | What it covers |
|---|---|
| [CLI reference](cli.md) | Every command, flag and exit code. It is generated from the code and also ships as the `nails.1` man page. |
| [Configuration reference](configuration.md) | Every `nails.toml` key with its default, what the session covers (the fstab policy), persona modes, the backend watcher and the sleep policy. Its key table is checked against the code. |
| [JSON schemas](schemas/) | The schemas of the `--json` output (contract version 2), one per command. |

### Previews (no safety claim)

These parts are on the `next` branch and in no release. They make no safety
claim: the threat model describes the soft-reboot session only.

| Document | What it covers |
|---|---|
| [The kexec preview](kexec-preview.md) | How the kexec entry works, its Tor mode, how a session ends, what it does not cover and the tests it has. |
| [Installing the kexec entry](kexec-install.md) | The preview's install steps per distribution (NixOS, Debian, Ubuntu, Fedora, Arch), what the decoy needs, the settings file and the first entry. |
| [What the kexec entry refuses](kexec-refusals.md) | What a stock install of each distribution must change, and every identifier the preview prints, with what to do. |
| [The window](gui.md) | The GUI's pages, the decoy's kexec pages and a kexec session's, what each refusal line means, and the session marker. `nails gui` is built only with the `gui` cargo feature. |

## If you work on NAILS

| Document | What it covers |
|---|---|
| [Contributing](../CONTRIBUTING.md) | Setup, the test tiers in brief, conventions and sign-off. |
| [Architecture overview](architecture.md) | Why the session is one overlay over the whole root, entered with a soft-reboot, and what that costs. Also the crates and how they depend on each other, the platform layer and the runtime layers of a session. |
| [Development guide](development-guide.md) | The crate layering, the test tiers in detail, tests and the process environment, and the tests that need root. |
| [Testing strategy](testing-strategy.md) | Which test tier covers what, and the mock policy. |
| [Try NAILS in a virtual machine](try-it.md) | Running a whole session in the project's own VM tests, and what a VM run does and does not show. |
| [NixOS VM tests](../nix/e2e-tests/README.md) | Running, writing and sharding the NixOS VM tests, and the Debian, Ubuntu, Fedora and Arch tests. |
| [Kexec harness](../nix/kexec-tests/README.md) | The VM cells that test the kexec preview. |
| [Claims register](claims.toml) | Each security claim in the scanned docs and the test or other proof that backs it. `just claims-check` holds the two together. |
| [CI and release automation](ci.md) | Every workflow and job, the gate, the caches and the release workflow. |
| [Security validation](security-validation.md) | SBOMs, the dependency policy and release verification in automation. |
| [Release artifact reproducibility](release-artifact-reproducibility.md) | What the reproducible-build claim covers and how to rebuild a release. |
| [Releasing](../RELEASING.md) | The maintainer's release checklist. |
| [Documentation assets](assets/README.md) | The logo, the banner and the terminal screenshots, and how to make them again. |
| [Brand files](media/brand/README.md) | The square tile, the wordmarks and the social preview image, for places outside the docs. |

## Project

[Changelog](../CHANGELOG.md) · [Roadmap](../ROADMAP.md) ·
[Security policy](../SECURITY.md) · [Support](../SUPPORT.md) ·
[Code of conduct](../CODE_OF_CONDUCT.md)

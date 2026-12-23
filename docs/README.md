# NAILS documentation

Start with the [project README](../README.md) for what NAILS is, its status
and its limits, then [Using NAILS](using-nails.md) for the requirements, the
quick start and the commands. The documents below go deeper, grouped by who
they are for. File names stay flat under `docs/` because the CLI's own messages
and the release bundle refer to them by path.

New here? The [FAQ](faq.md) answers the first questions in short: who NAILS is
for, what it does and does not protect against, Secure Boot, which
distributions it runs on, and how its approach differs from Tails, Qubes OS,
Whonix and a VeraCrypt hidden operating system.

To see NAILS work without risking a real machine, start with
[Try NAILS in a virtual machine](try-it.md).

## Operators

Read these before relying on NAILS, in roughly this order.

| Document | What it covers |
|---|---|
| [Using NAILS](using-nails.md) | The requirements and the platform matrix, installing the binary, the quick start, the session lifecycle, the safety notes, troubleshooting, the commands, exit codes and JSON output, and upgrading from an earlier release. |
| [Threat model](threat-model.md) | The adversary, the assumptions, what is out of scope, the residual channels and what was evaluated. The only place the threat model is written down. |
| [Decoy requirements](decoy-requirements.md) | What the decoy must and must not keep (amnesic journal, no syslog or swap, lid switch, shell history), how to set it up per platform, and the full residue catalog. |
| [Storage backends](backends.md) | Which hidden-volume backends work, how to open each, and their deniability hazards (discards, timestamps, copy-on-write). |
| [Operator guide](operator-guide.md) | The whole workflow by where each step runs, ending a session (deactivate, emergency, recover), the panic switch, the recovery runbook, the honest limits and [advice](operator-guide.md#advice-for-you) on returned laptops, passphrases and backups. |
| [Verify a release](verify-release.md) | Checking a downloaded release (checksum and provenance) without leaving a trace on the decoy. |
| [First install from Tails](install-from-tails.md) | Installing NAILS for the first time from Tails, a live system that keeps nothing, and why its VeraCrypt volume must use PBKDF2. |
| [Distribution channels](distribution.md) | Why the only install path is a verified binary on the hidden volume. |
| [Shell history forensics](bash-history-forensics.md) | Where a shell can record commands, and how NAILS and the decoy setup keep them off the decoy disk. |

## Reference

| Document | What it covers |
|---|---|
| [CLI reference](cli.md) | Every command, flag and exit code. Generated from the code; regenerate with `REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference`. Also shipped as the `nails.1` man page. |
| [Configuration reference](configuration.md) | Every `nails.toml` key with its default, what the session covers (the fstab policy), persona modes, the backend watcher, the sleep policy. Its key table is checked against the code. |
| [JSON schemas](schemas/) | The schemas of the `--json` output (contract version 2), one per command. |

## Design

| Document | What it covers |
|---|---|
| [Architecture overview](architecture.md) | Why the session is one overlay over the whole root, entered with a soft-reboot, and what that costs; the crates and how they depend on each other, the platform seam, and the runtime layers of a session. |
| [Threat model](threat-model.md) | Listed under operators as well; it is also the design's yardstick. |

## Development

| Document | What it covers |
|---|---|
| [Contributing](../CONTRIBUTING.md) | Setup, the test tiers in brief, conventions, sign-off. |
| [Development guide](development-guide.md) | The crate layering, the test tiers in detail, tests and the process environment, the root-only tests. |
| [Testing strategy](testing-strategy.md) | Which test tier covers what, and the mock policy. |
| [Try NAILS in a virtual machine](try-it.md) | Running a whole session in the project's own VM tests, and what a VM run does and does not show. |
| [VM test suite](../nix/e2e-tests/README.md) | The NixOS VM tests: running, writing and sharding them, and the Debian and Ubuntu tests. |
| [The kexec preview](kexec-preview.md) | An unreleased preview with no safety claim, and the tests it has. |
| [Installing the kexec entry](kexec-install.md) | The preview's install steps per distribution (NixOS, Debian, Ubuntu, Fedora, Arch), what the decoy needs, the settings file and the first entry. |
| [What the kexec entry refuses](kexec-refusals.md) | What a stock install of each distribution must change, and every identifier the preview prints, with what to do. |
| [The window](gui.md) | The GUI's pages, the decoy's kexec pages and a kexec session's, what each refusal line means, and the session marker. A preview. |
| [CI and release automation](ci.md) | Every workflow and job, the gate, the caches, the release workflow. |
| [Security validation](security-validation.md) | SBOMs, the dependency policy, release verification in automation. |
| [Release artifact reproducibility](release-artifact-reproducibility.md) | What the reproducible-build claim covers and how to rebuild a release. |
| [Releasing](../RELEASING.md) | The maintainer's release checklist. |
| [Documentation assets](assets/README.md) | The logo, the banner and the terminal screenshots, and how to regenerate them. |

## Project

[Changelog](../CHANGELOG.md) · [Roadmap](../ROADMAP.md) ·
[Security policy](../SECURITY.md) · [Support](../SUPPORT.md) ·
[Code of conduct](../CODE_OF_CONDUCT.md)

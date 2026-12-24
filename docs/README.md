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

In roughly this order.

| Document | What it covers |
|---|---|
| [Using NAILS](using-nails.md) | The requirements, the quick start, the commands, exit codes and JSON output. |
| [Threat model](threat-model.md) | What NAILS defends against, what it enforces, the open findings and what has not been tested. The only place the threat model is written down. |
| [Installing NAILS](kexec-install.md) | Every step for NixOS, Debian, Ubuntu, Fedora and Arch, from an empty disk to the first session. |
| [What NAILS refuses](kexec-refusals.md) | What a stock install of each distribution must change, and every identifier the program prints, with what to do. |
| [Operator guide](operator-guide.md) | The routine: setup, entry, session, endings, when something goes wrong, and advice on passphrases, backups and a laptop that was out of your hands. |
| [Decoy requirements](decoy-requirements.md) | What the decoy must not keep, and why. |
| [Storage backends](backends.md) | Which volumes the entry takes, how to open each, and what each shows. |
| [Residue catalog](residue-catalog.md) | Every trace NAILS cannot keep off the decoy or other records. |
| [Migration guide](migration.md) | Moving a volume from a release before 0.4.0. |
| [Verify a release](verify-release.md) | Checking a download without leaving a trace on the decoy. |
| [First install from Tails](install-from-tails.md) | Copying NAILS onto the volume from a live system that keeps nothing. |
| [Distribution channels](distribution.md) | Why there is no package. |
| [Shell history forensics](bash-history-forensics.md) | Where a shell records commands, and how to keep them off the decoy. |

## Reference

| Document | What it covers |
|---|---|
| [CLI reference](cli.md) | Every command, flag and exit code. Generated from the code; regenerate with `REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference`. Also shipped as the `nails.1` man page. |
| [Configuration reference](configuration.md) | The volume's settings file, and what is left of `nails.toml`. |
| [The window](gui.md) | The graphical front end: its pages and where it opens. |
| [JSON schemas](schemas/) | The schemas of the `--json` output. |

## Design and development

| Document | What it covers |
|---|---|
| [Architecture overview](architecture.md) | Why the session is a system of its own, entered by kexec; the crates and how they depend on each other. |
| [How the entry works](kexec-preview.md) | `init`, `check`, `activate` and the session in detail, with the tests that cover them. |
| [Contributing](../CONTRIBUTING.md) | Setup, the test tiers in brief, conventions, sign-off. |
| [Development guide](development-guide.md) | The crate layering, the test tiers in detail, the root-only tests. |
| [Testing strategy](testing-strategy.md) | Which test tier covers what, and the mock policy. |
| [The VM tests](../nix/kexec-tests/README.md) | The entry's VM cells: what each one shows and how to run it. |
| [CI and release automation](ci.md) | Every workflow and job, the gate, the caches, the release workflow. |
| [Security validation](security-validation.md) | SBOMs, the dependency policy, release verification in automation. |
| [Release artifact reproducibility](release-artifact-reproducibility.md) | What the reproducible-build claim covers and how to rebuild a release. |
| [Releasing](../RELEASING.md) | The maintainer's release checklist. |
| [Documentation assets](assets/README.md) | The logo, the banner and the terminal screenshot. |

## Project

[Changelog](../CHANGELOG.md) · [Roadmap](../ROADMAP.md) ·
[Security policy](../SECURITY.md) · [Support](../SUPPORT.md) ·
[Code of conduct](../CODE_OF_CONDUCT.md)

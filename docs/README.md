# NAILS documentation

The [project README](../README.md) says what NAILS is. The [FAQ](faq.md) answers the
first questions, and [Try NAILS in a virtual machine](try-it.md) lets you watch a
session before you set it up.

## Operators

Read them in roughly this order.

| Document | What it covers |
|---|---|
| [Using NAILS](using-nails.md) | The requirements, a quick start, the commands and the exit codes. |
| [Threat model](threat-model.md) | What NAILS defends against, the open findings and where the evidence ends. |
| [Installing NAILS](kexec-install.md) | Every step for each distribution, from an empty disk to the first session. |
| [What NAILS refuses](kexec-refusals.md) | What each distribution must change, and what to do about every message the program prints. |
| [Operator guide](operator-guide.md) | The daily routine, what to do when something goes wrong, and advice on passphrases and backups. |
| [Decoy requirements](decoy-requirements.md) | What the decoy must not keep and why. |
| [Storage backends](backends.md) | Which volumes work, how to open each and what each shows. |
| [Residue catalog](residue-catalog.md) | Every trace NAILS cannot keep off the decoy or other records. |
| [Migration guide](migration.md) | Moving a volume from a release before 0.4.0. |
| [Verify a release](verify-release.md) | Checking a download without leaving a trace on the decoy. |
| [First install from Tails](install-from-tails.md) | Copying NAILS onto the volume from a live system that keeps nothing. |
| [Distribution channels](distribution.md) | Why there is no package. |
| [Shell history forensics](bash-history-forensics.md) | Where a shell records commands and how to keep them off the decoy. |

## Reference

| Document | What it covers |
|---|---|
| [CLI reference](cli.md) | Every command, flag and exit code. Also shipped as the `nails.1` man page. Generated from the code with `REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference`. |
| [Configuration reference](configuration.md) | The volume's settings file and what is left of `nails.toml`. |
| [The window](gui.md) | The pages of the graphical front end and where it opens. |
| [JSON schemas](schemas/) | The schemas of the `--json` output. |

## Design and development

| Document | What it covers |
|---|---|
| [Architecture overview](architecture.md) | Why the session is a system of its own, and how the crates fit together. |
| [How the entry works](kexec-preview.md) | `init`, `check`, `activate` and the session in detail with their tests. |
| [Contributing](../CONTRIBUTING.md) | Setup, tests, conventions and sign-off. |
| [Development guide](development-guide.md) | The crates and the tests in detail. |
| [Testing strategy](testing-strategy.md) | Which kind of test covers what. |
| [The VM tests](../nix/kexec-tests/README.md) | What each VM test shows and how to run it. |
| [CI and release automation](ci.md) | Every workflow and job. |
| [Security validation](security-validation.md) | SBOMs, the dependency policy and the release checks. |
| [Release artifact reproducibility](release-artifact-reproducibility.md) | How to rebuild a release and compare it. |
| [Releasing](../RELEASING.md) | The maintainer's release checklist. |
| [Documentation assets](assets/README.md) | The logo, the banner and the terminal screenshot. |

## Project

[Changelog](../CHANGELOG.md) · [Roadmap](../ROADMAP.md) ·
[Security policy](../SECURITY.md) · [Support](../SUPPORT.md) ·
[Code of conduct](../CODE_OF_CONDUCT.md)

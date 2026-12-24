# Contributing to NAILS

Thanks for your interest in NAILS. People use it to protect themselves, so changes should be
clear, tested and within the [threat model](docs/threat-model.md). The maintainer may decline a
change that weakens what the threat model promises or claims more than the code does.

> Do **not** open a public issue for a security vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Ways to Contribute

- try NAILS on your distribution and file a distribution report (a throwaway VM is fine)
- fix bugs
- improve documentation
- propose focused features
- add or strengthen tests
- review open issues and pull requests

## Before You Start

1. Search for an existing issue or pull request.
2. For anything but a small change, open an issue first. That way we can agree on the scope before
   you put in the work.
3. Check that the change belongs here. The installable distribution has its own repository,
   `nails-os`.
4. Read [docs/architecture.md](docs/architecture.md) to see where each crate sits, and
   [docs/threat-model.md](docs/threat-model.md) for what NAILS protects against.

## Development Setup

### Prerequisites

- Nix, with or without NixOS. `nix develop` gives you the pinned Rust toolchain and every tool the
  checks and hooks need.
- `pre-commit`, which comes with the development shell.

### Basic setup

```bash
git clone https://github.com/WitteShadovv/nails.git
cd nails
git switch next   # pull requests branch from next, not main

# Recommended: use the pinned development environment
nix develop

# Install local hooks if you use pre-commit
pre-commit install

# Baseline validation (the justfile is the single source of these commands)
just check        # formatting, clippy, Rust file sizes, the fuzz targets, quick lints, the tests, doctests and a short shuffle sweep
nix flake check   # Nix, shell and workflow linters; builds no VM test
```

`nix develop` is the only supported development shell.

### About the pre-commit hooks

The hooks do more than format code. They catch most of what would fail in CI. If a hook fails
because a command is missing, enter the development shell and run them again:

```bash
nix develop
pre-commit run --all-files
```

## Testing

The tests run in tiers. Run everything inside `nix develop`.
[docs/ci.md](docs/ci.md#test-and-ci-tiers) maps each tier to its workflow.
[docs/development-guide.md](docs/development-guide.md) covers the tests that need root.

| Tier | Command | Runtime | Prerequisites |
|---|---|---|---|
| Format, lint (Rust, Python, workflows), the tests, doctests and a three-seed shuffle sweep (pre-push gate) | `just check` | about 2 min | dev shell |
| CI's `lint`, `rust` (with coverage), `shuffle` (three seeds) and `side-tests` jobs | `just ci-rust` | a few minutes | dev shell |
| One fuzz target (see [docs/testing-strategy.md](docs/testing-strategy.md#fuzzing)) | `just fuzz-run mountinfo` | a minute of fuzzing, after a first build of several minutes | dev shell |
| Kani's proofs (see [docs/testing-strategy.md](docs/testing-strategy.md#model-checking)) | `just kani` | under a minute | Kani and rustup, installed apart from the dev shell |
| Real-kernel tests (rootless) | `just kernel-tests` | seconds | dev shell, unprivileged user namespaces |
| The root-only mount tests | see `docs/development-guide.md` | seconds | root, `mkfs.btrfs`, `/dev/fuse` |
| One VM test of the entry | `just kexec-cells kexec-flow-f1` | minutes, after a long first build. `python3 -m ci.kexec plan all` lists the tests | KVM (`/dev/kvm`), Nix |

- **No root by default.** `just test` and `just check` need no root. Most tests use
  `MockFilesystem` and temporary directories. The real-kernel tests run themselves again in an
  unprivileged user and mount namespace. Where user namespaces are unavailable they skip with a
  message, and `just kernel-tests` fails instead.
- **Ignored tests.** Five mount tests need root. Two are in `nails-core/tests/privileged_mounts.rs`
  and need `mkfs.btrfs` from btrfs-progs. One reads the loop driver's record of the file behind a
  loop device, and the other checks the reads that change no access time. The other three are the
  automount tests in `nails-kexec/tests/boot_mounts.rs`. All five are `#[ignore]`d and run in a
  private mount namespace in the `privileged-mounts` CI job, which is part of `gate`.
  `docs/development-guide.md` has the commands. The other `#[ignore]`d tests regenerate a committed
  file or need a host state they cannot set up. Each says why in its `#[ignore = "..."]` reason.
- **`NAILS_UNSAFE_REAL_OPS`.** CLI integration tests that would perform real host actions do not run
  unless `NAILS_UNSAFE_REAL_OPS=1` is set. A normal `cargo test` skips them. Set it only inside a
  disposable VM or container.
- **Environment variables.** All tests in a binary share one process environment, so never call
  `std::env::set_var` or `remove_var`. Product code reads the environment once in `main` into a
  `RuntimeEnv`. A test builds the `RuntimeEnv` it needs and injects it (see
  `docs/development-guide.md`).
- **Shared fixtures.** Build managers for a test through `nails_core::TestWorld` instead of making a
  `Config` and `NailsManager` by hand. It stages the mock filesystem and roots the config in a
  temporary directory. `.with_nixos`, `.with_state`, `.inactive` and `.with_filesystem` cover the
  special cases. `Config::test_default()` gives a deterministic config on its own. Both are behind the
  `test-support` feature.
- **Test files.** A module keeps its tests in a sibling `tests/` directory with a single `mod tests;`
  declaration. `tests/mod.rs` holds the shared fixtures and the `mod <behaviour>;` declarations. Each
  `tests/<behaviour>.rs` covers one behaviour, such as a check or an ending, and starts with
  `use super::*;`. Keep each file under about 1,500 lines.

## Contribution Guidelines

### Keep changes focused

- Keep pull requests small.
- Separate refactors from behaviour changes where you can.
- Update the docs when behaviour, interfaces or the workflow for contributors change.

### Code

- Add tests for new behaviour.
- Avoid new dependencies you don't need.
- Unsafe code is denied in the whole workspace. Use a safe wrapper such as `nix` or `rustix`. Where a
  raw call is unavoidable, put a scoped `#[allow(unsafe_code)]` on the smallest enclosing item and a
  `// SAFETY:` comment on each block (see the [lint policy](docs/ci.md#lint-policy)).
- Keep the CLI code thin and put the logic in the libraries.
- Do not write your own cryptography.

### Security

- Do not log or store sensitive material.
- Fail safely when a check or a cleanup cannot finish.
- Say in the pull request when a change touches the threat model or a safety assumption.

## Say only what the code does

People decide from the docs whether NAILS fits their situation. A sentence that promises more than
the code does is a bug like a wrong line of code. These rules apply to docs, help text, pull request
descriptions and release notes.

- **Every claim needs evidence.** That can be code on `next`, a test or
  [docs/threat-model.md](docs/threat-model.md). If you cannot point to one of them, leave the sentence
  out. A gap that matters to users goes under
  [Where the evidence ends](docs/threat-model.md#where-the-evidence-ends).
- **Security claims are registered.** `ci/claims.py` scans the documents in its `SCANNED_DOCS`, such
  as the threat model, `SECURITY.md` and `README.md`. It looks for sentences that say the code
  enforces, detects, refuses, prevents or guarantees something. Each one needs a row in
  [docs/claims.toml](docs/claims.toml). The row names what proves the sentence, which is a test, a CI
  job or a documented manual step. Or it marks the sentence as a residual risk with a reason, or as
  not proven yet. The number of unproven rows is pinned in `ci/claims.py`. Run `just claims-check`
  before you push a docs change. CI runs the same check.
- **State a limit once.** Put it where the reader needs it and keep it short. Known problems are listed
  under [Open findings](docs/threat-model.md#open-findings).
- **No marketing words.** Use no superlatives and no invented numbers, users or quotes. Say nothing
  about another project that its own docs do not back.
- **Plain language.** Write short sentences without em-dashes and semicolons.
- **Product text has rules too.** The message catalogue is under `nails-base/src/catalog`. It does not
  hold every message NAILS prints yet. `nails-base/tests/copy_lint.rs` checks it against
  [copy-lint.toml](copy-lint.toml) and runs in `just check`.
- **Links and retired names.** `scripts/docs-check.sh` checks the links of every tracked Markdown file
  offline. It fails when a retired path, flag or key comes back. It runs as a pre-commit hook and in
  CI.

## Pull Request Process

Pull requests go into the integration branch `next` and not into `main`. `next` collects the work for
the coming release and goes to `main` in one pull request
([docs/ci.md](docs/ci.md#the-integration-branch-next)).

1. Branch from `next` and open the pull request against `next`.
2. Keep the change as small as it can be.
3. Run the checks that match your change before you push. That is `just check` for a Rust change, and
   `just claims-check` and `scripts/docs-check.sh` for a docs change. With the hooks installed, the
   pre-push hook runs `just check` for you.
4. Give the pull request a [Conventional Commits](https://www.conventionalcommits.org/)
   title, such as `fix(session): ...`. The `pr-title` check accepts the types
   `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`,
   `chore` and `revert`.
5. Fill in the pull request template.
6. Link related issues.

Five checks must pass before a pull request can merge into `next`:

- `gate`, the main CI check, made of the jobs of `ci.yml`
- `pr-title`
- `e2e-result`, VM tests of the entry from a NixOS decoy
- `distro-result`, VM tests of the entry from the other distributions
- `kexec-result`, VM tests of the write fence and the endings

The last three run their tests when the change touches what they are built from, or when the pull
request carries the `kexec` label. Otherwise they pass without a test. CodeQL (`codeql.yml`) runs on
every pull request, and its results must be in as well.

Other jobs are not required. Mutation testing of the diff runs on every pull request into `next` and
never blocks it. Fuzzing runs when fuzzed code changes. [docs/ci.md](docs/ci.md#workflow-inventory)
lists every workflow. No job of `ci.yml` writes to the pull request, so a pull request from a fork
runs the same gate.

The maintainer merges pull requests and may ask for changes first. NAILS has one maintainer, so
reviews can take a while.

## Commit Messages

Commit messages use [Conventional Commits](https://www.conventionalcommits.org/) too:

- `fix(session): detach a leftover next root on recover`
- `docs(security): clarify public vulnerability reporting`
- `test(state): cover rollback edge case`

## Communication

- Use issues for bugs, feature requests, distribution reports and questions from contributors. Issues
  are public, so read the OPSEC note in [SUPPORT.md](SUPPORT.md) before you post output from your own
  machine.
- Use [SECURITY.md](SECURITY.md) for private vulnerability reports.
- The [Code of Conduct](CODE_OF_CONDUCT.md) applies to everyone in the project.

## Developer Certificate of Origin (sign-off)

Every commit must be signed off. The sign-off certifies that you wrote the patch or otherwise have the
right to submit it under the project's licence. The text is the
[Developer Certificate of Origin](https://developercertificate.org/).

Add the sign-off trailer by committing with `-s`:

```bash
git commit -s -m "fix(session): detach a leftover next root on recover"
```

This appends a line to the commit message:

```
Signed-off-by: Your Name <your.email@example.com>
```

Use the same name and email as your Git `user.name` and `user.email`. If a sign-off is missing, amend
the last commit with `git commit --amend -s`, or use an interactive rebase for several.

New source files carry these two SPDX header lines:

```
// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
```

The whole tree is REUSE-compliant. `reuse lint` runs in the development shell, as a pre-commit hook and
in CI.

The window in `gui/` is licensed GPL-3.0-only, so new files there carry `GPL-3.0-only` in the licence
line instead. It may use the GPL-3.0-or-later crates, but no crate outside `gui/` may depend on it.

A third-party crate you add there must pass `gui/deny.toml` and `just vet gui`. The change that brings
it in also records the licence and the audit or exemption it needs (see
[security-validation.md](docs/security-validation.md#audits)).

## Licensing

By contributing, you agree that your contributions are licensed under the repository's existing
licence terms.

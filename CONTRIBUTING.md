# Contributing to NAILS

Thanks for your interest in contributing to NAILS.

NAILS is security-sensitive alpha software. We value contributions that are clear, testable, and consistent with the project's safety goals.

Maintainers may decline changes that weaken the documented safety posture, broaden security claims beyond the documented threat model, or add public-facing language that is more certain than the implementation supports.

> If you are reporting a security vulnerability, do **not** open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Ways to Contribute

- try NAILS on your distribution and file a distribution report (a throwaway VM is fine)
- fix bugs
- improve documentation
- propose focused features
- add or strengthen tests
- review open issues and pull requests

## Before You Start

Before investing significant work:

1. Search for an existing issue or pull request.
2. For non-trivial changes, open an issue first so maintainers can confirm scope and fit.
3. Keep proposals grounded in the current alpha status of the project.
4. Make sure the change belongs in **NAILS** rather than the separate `nails-os` installable-distribution repository.
5. Read [docs/architecture.md](docs/architecture.md) for where each crate sits,
   and [docs/threat-model.md](docs/threat-model.md) for what NAILS does and does
   not defend against.

## Development Setup

### Prerequisites

| Tool | Notes |
| --- | --- |
| Rust stable | See repository toolchain requirements |
| Nix / NixOS | Recommended for reproducible development and runtime validation |
| `pre-commit` | Recommended for running the repository's local validation hooks |

Additional tools may be required for specific CI-parity or release-parity checks.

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

`nix develop` is the only supported development shell: it pins the toolchain and provides every tool the checks and hooks need. If you are not using it, make sure your local toolchain is compatible with the repository before opening a PR.

### About the pre-commit hooks

This repository's `pre-commit` configuration is intentionally heavier than a formatter-only setup. The hooks are designed to catch the same classes of problems that would otherwise fail later in review or CI.

In practice, that means some hooks may require tools provided by the Nix development shell or other repository-pinned tooling. If a hook fails because a command or dependency is missing, enter the dev shell and rerun the checks:

```bash
nix develop
pre-commit run --all-files
```

Running the full hook set before you open a pull request is the best way to reduce review churn.

## Testing

The suite runs in tiers, each with its own command, runtime and prerequisites. Everything runs inside `nix develop`. [docs/ci.md](docs/ci.md#test-and-ci-tiers) maps each tier to the workflow that enforces it; [docs/development-guide.md](docs/development-guide.md) covers the privileged tier and environment-sensitive tests in depth.

| Tier | Command | Runtime | Prerequisites |
|---|---|---|---|
| Format, lint (Rust, Python, workflows), the tests, doctests and a three-seed shuffle sweep (pre-push gate) | `just check` | about 2 min | dev shell |
| CI's `lint`, `rust` (with coverage), `shuffle` (three seeds) and `side-tests` jobs | `just ci-rust` | a few minutes | dev shell |
| One fuzz target (see [docs/testing-strategy.md](docs/testing-strategy.md#fuzzing)) | `just fuzz-run mountinfo` | a minute of fuzzing, after a first build of several minutes | dev shell |
| Kani's proofs (see [docs/testing-strategy.md](docs/testing-strategy.md#model-checking)) | `just kani` | under a minute | Kani and rustup, installed apart from the dev shell |
| Real-kernel tests (rootless) | `just kernel-tests` | seconds | dev shell, unprivileged user namespaces |
| The one root-only overlay test | see `docs/development-guide.md` | seconds | root, an overlayfs-capable kernel |
| One E2E test | `just e2e session-lifecycle` | minutes | KVM (`/dev/kvm`), Nix |
| E2E smoke group | `just e2e smoke` | minutes | KVM, Nix |
| Full E2E suite | `just e2e all` | long (nightly in CI) | KVM, Nix |

- **Unprivileged by default.** `just test` (and `just check`) need no root. Most tests drive the logic through `MockFilesystem` and temporary directories; the real-kernel tests re-run themselves in an unprivileged user and mount namespace and skip, with a message, where user namespaces are unavailable (`just kernel-tests` fails instead).
- **Ignored tests.** Only five real-kernel tests need root, all in `nails-core/tests/privileged_mounts.rs`: the whiteout and opaque-directory test, the test of the `kernel-modules` check against the kernel's own whiteouts and opaque directories, the test of the whole upper-filesystem probe, and the two tests of the loop driver's record of the file behind a loop device, on a tmpfs and on btrfs (which needs `mkfs.btrfs`, from btrfs-progs). They are `#[ignore]`d and run in a private mount namespace in the `privileged-mounts` CI job (part of `gate`); `docs/development-guide.md` has the exact build-and-run commands. The other `#[ignore]`d tests regenerate a committed file or need a host state they cannot set up; each says why in its `#[ignore = "..."]` reason.
- **`NAILS_UNSAFE_REAL_OPS`.** CLI integration tests that would perform real host actions refuse to run unless `NAILS_UNSAFE_REAL_OPS=1` is set, so a normal `cargo test` skips them rather than touching the host. Set it only inside a disposable VM or container.
- **Environment-sensitive tests.** All tests in a binary share one process environment, so tests never mutate it: product code reads the environment once, in `main`, into a `RuntimeEnv`, and a test builds the `RuntimeEnv` it needs and injects it (see `docs/development-guide.md`). Never call `std::env::set_var`/`remove_var`.
- **Shared fixtures.** Build managers for a test through `nails_core::TestWorld` rather than re-deriving a `Config` and `NailsManager` by hand; it stages the mock filesystem, roots the config in a temporary directory and (via `.with_nixos`, `.with_state`/`.inactive`, `.with_filesystem`) covers the specialised cases. `Config::test_default()` gives a deterministic config on its own. Both live behind the `test-support` feature, so `nails-cli` and the integration tests share them.
- **Test-file layout.** A module keeps its tests in a sibling `tests/` directory wired with a single `mod tests;` declaration, not one giant `tests.rs`. `tests/mod.rs` holds the shared fixtures and the `mod <behaviour>;` declarations; each `tests/<behaviour>.rs` groups one behaviour (a pre-flight check, the entry, the way back, …) and starts with `use super::*;`. Keep each file under about 1,500 lines and split by behaviour when it grows past that.

## Contribution Guidelines

### Keep changes focused

- Prefer small, reviewable pull requests.
- Separate refactors from behavior changes when practical.
- Update docs when behavior, interfaces, or contributor workflows change.

### Code expectations

- New behavior should include tests when feasible.
- Avoid unnecessary dependencies.
- Unsafe code is denied workspace-wide. Prefer a safe wrapper (`nix`, `rustix`); where a raw call is unavoidable, put a scoped `#[allow(unsafe_code)]` on the smallest enclosing item and a `// SAFETY:` comment on each block (see the [lint policy](docs/ci.md#lint-policy)).
- Keep CLI code thin and business logic in library code where possible.
- Do not introduce custom cryptography or weak secret-handling patterns.

### Security expectations

Because NAILS is security-sensitive:

- avoid logging or persisting sensitive material
- fail safely when validation or cleanup cannot complete
- document tradeoffs clearly when a change affects safety assumptions
- call out threat-model implications in your PR description when relevant

## Say only what the code does

People decide whether NAILS fits their situation from what its docs say. A
sentence that promises more than the code does is a bug, the same as a wrong
line of code.
These rules apply to docs, help text, PR descriptions and release notes.

- **Every claim needs evidence.** A statement about what NAILS does must be backed
  by code on `next`, a test, or [docs/threat-model.md](docs/threat-model.md). If
  you cannot point to one of them, leave the sentence out or say it is not
  tested yet.
- **Security claims are registered.** `ci/claims.py` scans
  `docs/threat-model.md`, `docs/kexec-preview.md`, `docs/security-validation.md`,
  `SECURITY.md` and `README.md` for sentences that say the code enforces,
  detects, refuses, prevents or guarantees something, and a few phrases like
  them. Each such sentence needs a row in [docs/claims.toml](docs/claims.toml).
  The row names what proves the sentence (a test, a CI job or a documented step
  on real hardware), or marks it as a residual risk with a reason, or marks it
  as not proven yet. Some rows are still marked not proven. Their number is
  pinned in `ci/claims.py`, so a new one is a visible change. Run
  `just claims-check` before you push a docs change; CI runs the same check.
- **State the limits.** If a feature is provisional, untested on real hardware
  or works only on some distributions, say so where you describe it. The kexec
  entry (`nails-kexec`) is an unreleased preview and makes no safety claim (see
  [docs/kexec-preview.md](docs/kexec-preview.md)).
- **No marketing words.** No superlatives, no invented numbers, users or
  quotes, and no claims about other projects that their own docs do not back.
- **Product text has rules too.** The message catalogue under
  `nails-base/src/catalog` holds the messages that have moved into it so far,
  not yet every message NAILS prints. `nails-base/tests/copy_lint.rs` checks
  them against [copy-lint.toml](copy-lint.toml) and runs in `just check`.
- **Links and retired names.** `scripts/docs-check.sh` link-checks every
  tracked Markdown file offline and fails when a retired path, flag or key comes
  back. It runs as a pre-commit hook and in CI.

## Pull Request Process

Pull requests go into the integration branch `next`, not `main`. `next`
collects the work for the coming release and returns to `main` in one release
pull request ([docs/ci.md](docs/ci.md#the-integration-branch-next)).

1. Branch from `next` and open the pull request against `next`.
2. Make the smallest change that solves the problem well.
3. Run the checks that match your change before you push: `just check` for any
   Rust change, `just claims-check` and `scripts/docs-check.sh` for a docs
   change. If you installed the hooks, the pre-push hook runs `just check` for
   you.
4. Give the pull request a [Conventional Commits](https://www.conventionalcommits.org/)
   title, such as `fix(session): ...`. The `pr-title` check accepts the types
   `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`,
   `chore` and `revert`.
5. Fill in the pull request template: the motivation, what changed, how you
   tested it, and whether the change touches the threat model or a claim.
6. Link related issues.

Five checks are required before a pull request can merge into `next`: `gate`
(the main CI check, made of the jobs of `ci.yml`), `e2e-result` (the VM tests
the change affects), `pr-title`, `kexec-result` (the VM tests of the kexec
preview) and `distro-result` (the distribution records and refusal jobs). The
last two run their tests when the change touches what they are built from, or
when the pull request carries the `kexec` or `distro-e2e` label, and pass
without a test otherwise. Code scanning results from CodeQL (`codeql.yml`),
which runs on every pull request, must be in as well. Other jobs are not
required: mutation testing of the diff runs on every pull request into `next`
and never blocks it, fuzzing runs when fuzzed code changes, and the
distribution smoke tests run only with the `distro-e2e` label.
[docs/ci.md](docs/ci.md#workflow-inventory) lists every workflow and when it
runs. No job of `ci.yml` writes to the pull request, so a pull request from a
fork runs the same gate.

If you skipped the Nix development shell during implementation, verify the final
branch inside it before you submit the PR, especially when `pre-commit` reports
missing tools or environment-sensitive failures.

The maintainer merges pull requests and may ask for changes to scope, design,
tests or documentation first. NAILS has one maintainer, so reviews can take a
while.

## Commit Messages

This repository uses [Conventional Commits](https://www.conventionalcommits.org/) for consistency.

Examples:

- `fix(session): detach a leftover next root on recover`
- `docs(security): clarify public vulnerability reporting`
- `test(state): cover rollback edge case`

## Communication

- Use issues for bugs, feature requests, distribution reports and contributor
  questions. Issues are public: read the OPSEC note in [SUPPORT.md](SUPPORT.md)
  before you post output from your own machine.
- Use [SECURITY.md](SECURITY.md) for private vulnerability reports.
- The [Code of Conduct](CODE_OF_CONDUCT.md) applies to everyone in the project.

## Developer Certificate of Origin (sign-off)

Every commit must be signed off. The sign-off certifies that you wrote the
patch, or otherwise have the right to submit it under the project's licence,
per the [Developer Certificate of Origin](https://developercertificate.org/).

Add the sign-off trailer by committing with `-s`:

```bash
git commit -s -m "fix(session): detach a leftover next root on recover"
```

This appends a line to the commit message:

```
Signed-off-by: Your Name <your.email@example.com>
```

Use the same name and email as your Git `user.name` and `user.email`. Pull
requests whose commits are missing the sign-off will be asked to amend them
(`git commit --amend -s` for the last commit, or an interactive rebase for
several).

New source files carry the two SPDX header lines

```
// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
```

and the whole tree is kept REUSE-compliant; `reuse lint` runs in the
development shell, as a pre-commit hook and in CI.

The graphical interface in `gui/` is licensed GPL-3.0-only, so new files there
carry `GPL-3.0-only` in the licence line instead. It may use the
GPL-3.0-or-later crates, but no crate outside `gui/` may depend on it. A
third-party crate added there must pass the workspace's own cargo-deny policy,
`gui/deny.toml`, and its cargo-vet gate, `just vet gui`, so the change that
brings it in also records the licence and the audit or exemption it needs (see
[security-validation.md](docs/security-validation.md#audits)).

## Licensing

By contributing, you agree that your contributions will be licensed under the repository's existing license terms.

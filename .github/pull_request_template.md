<!--
Pull requests go into `next`, not `main`. The title must follow Conventional
Commits, for example `fix(session): ...`. Do not report a vulnerability here:
see SECURITY.md. This pull request is public, so use placeholders for real
paths, hostnames and output from your own machine.
-->

## What and why

<!-- What does this change, and what problem does it solve? Link the issue. -->

## How it was tested

<!-- The commands you ran and what they showed. Say what you could not test. -->

- [ ] `just check`
- [ ] `just claims-check` and `scripts/docs-check.sh` (docs changes)
- [ ] VM tests or a real machine, named here:

## Safety and claims

- [ ] This change does not touch the threat model, a pre-flight check, the
      session's entry or its end. If it does, I explain the effect above.
- [ ] Every new or changed claim in the docs is backed by code, a test or
      [docs/threat-model.md](https://github.com/WitteShadovv/nails/blob/next/docs/threat-model.md), and new security claims
      have a row in [docs/claims.toml](https://github.com/WitteShadovv/nails/blob/next/docs/claims.toml).
- [ ] A known problem this change leaves open is listed in the threat model.

## Checklist

- [ ] Every commit is signed off (`git commit -s`), see
      [CONTRIBUTING.md](https://github.com/WitteShadovv/nails/blob/next/CONTRIBUTING.md#developer-certificate-of-origin-sign-off).
- [ ] New source files carry the SPDX header lines.
- [ ] Docs are updated where behaviour changed.

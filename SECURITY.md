# Security Policy

This page says what counts as a security issue in NAILS, how to report one privately and what happens then.

## Scope

This policy covers this repository and its GitHub releases:

- the `nails` and `nails-init` programs and the workspace crates
- the NixOS integration in this repository
- the window in `gui/`, with its helper and launcher in `nails`
- the release bundles

Reports about unreleased code on `next` are welcome too.

The [threat model](docs/threat-model.md) says what NAILS defends against and what it assumes. It is a vulnerability when NAILS does not hold to that. One example is a trace of a hidden session on the disk of a decoy that meets the assumptions. Please report problems in NixOS, Nixpkgs, VeraCrypt, LUKS or the Linux kernel to those projects.

Two things are usually not vulnerabilities:

- A limit we already state, under [Out of scope](docs/threat-model.md#out-of-scope) or [Open findings](docs/threat-model.md#open-findings) or in the [residue catalog](docs/residue-catalog.md). Tell us if it is worse than the page says.
- A check that stops an entry or warns about the decoy. If you think it stopped a decoy that meets the documented assumptions, open a normal bug report.

If you are not sure, report it anyway.

## Supported Versions

Security fixes go into the newest `0.4.0` release or release candidate. There are no backports. Earlier releases are withdrawn and get no fixes.

| Version | Status | Security support |
| --- | --- | --- |
| `0.4.0` and its release candidates | The current line | Only the newest one |
| `0.3.0` release candidates | Withdrawn, never released as final | Not supported |
| `0.2.x` and earlier | Withdrawn, an earlier design | Not supported |

Run the latest release and [verify it](docs/verify-release.md) before you use it.

## Reporting a Vulnerability

NAILS has one maintainer. Response targets below are best-effort goals, not guaranteed SLAs.

### Private reporting channels

Use one of these two channels, in this order:

1. **GitHub private vulnerability reporting.** Open a report at <https://github.com/WitteShadovv/nails/security/advisories/new>, or use **Report a vulnerability** on the Security tab. Only you and the maintainer can see it. The fix and the advisory are worked out in the same thread.
2. **Email to `security@nails.run`.** Use it if you don't want a GitHub account or don't want GitHub to be able to read the report. There is no PGP key yet, so first ask for a private channel and send no details of the issue.

Please **do not** open a public issue or pull request for a suspected vulnerability.

If you posted something sensitive in a public issue by accident, tell us through one of these channels and we will delete the issue. Editing it is not enough, because the old text stays in the edit history and in emails that were already sent.

### PGP key

The OpenPGP key for `security@nails.run` is not published yet. It will be served by nails.run through Web Key Directory (WKD), and its fingerprint will appear below. You can then fetch it with:

```sh
gpg --auto-key-locate clear,nodefault,wkd --locate-external-keys security@nails.run
```

Compare the fingerprint gpg prints with the one below before you encrypt. Do not use a key for this address with another fingerprint, wherever it came from.

<!-- Replace the next line with the full 40-hex-digit fingerprint of the key served by WKD on
     nails.run, grouped in blocks of four, once that key is published. -->
**Fingerprint:** not yet published.

### OPSEC for reporters

- A pseudonymous or throwaway GitHub account or email address is fine. We do not need your real name.
- Replace real paths, hostnames, usernames and volume labels with placeholders such as `/mnt/usb` or `host1`. We do not need unredacted `nails status` or `nails verify` output either.
- Strip metadata from screenshots and log files.
- Tell us if you do not want to be credited. We then leave your name and account out of the advisory.

### What to include

Send as much of this as you can:

- the version or commit
- your distribution and the kind of volume
- the steps to reproduce it, or a proof of concept
- what you expected and what happened
- how bad you think it is and how it could be fixed
- whether and how you want to be credited

### What to expect from us

We normally:

- confirm that we got the report within **72 hours**
- send a first assessment within **7 days**
- tell you if the fix will take longer

## Coordinated Disclosure

Please do not publish the issue until there is a fix or we have agreed on a date. In return we work on a fix, agree the publication with you and credit you unless you ask us not to.

The usual time limit is **90 days**. It can be shorter when the issue is being exploited, or longer when the fix is hard and you agree.

## Severity Guidelines

| Severity | Typical impact |
| --- | --- |
| Critical | Remote compromise, complete isolation failure, or direct exposure of protected data/workflows |
| High | Significant local compromise, persistent artifacts, privilege escalation, or bypass of important safety guarantees |
| Medium | Limited information disclosure, denial of service, or issues requiring narrow conditions |
| Low | Defense-in-depth gaps, low-impact leaks, or issues with practical mitigations |

These would be high-priority reports:

- a trace of a hidden session on the decoy that the residue catalog does not list
- a way past the write fence or past the power-off that ends a session
- privilege escalation through NAILS-managed operations
- release artifact integrity problems

## Security Advisories and Fix Publication

We announce a security fix in one or more of these places:

- [GitHub Security Advisories](https://github.com/WitteShadovv/nails/security/advisories)
- [GitHub Releases](https://github.com/WitteShadovv/nails/releases), which also has a [feed](https://github.com/WitteShadovv/nails/releases.atom)
- `CHANGELOG.md`

You need no GitHub account to read any of them.

Every fix comes as a new release, so following the feed is enough. A fix can appear in the release notes before its advisory is published. The [operator guide](docs/operator-guide.md#updating-nails) says where to follow the feed without leaving a trace on the decoy.

## Maintainer Handling Process

This is how we handle a report. It is public so that you can see what to expect.
It describes intended practice, not a legal guarantee.

A private report on GitHub opens a draft advisory, and the work stays in that
thread. If a report appears in public, we move it to a private channel and delete
the public issue as soon as we can.

### Triage

1. Confirm that the report arrived.
2. Check that it is in scope.
3. Reproduce the issue if possible.
4. Work out the impact, the affected versions and possible workarounds.
5. Assign a severity from the table above and decide whether the fix has to stay
   private. When in doubt, take the higher severity and correct it later.

### Developing and shipping a fix

A serious issue is fixed in private, in the draft advisory or a private fork, and
the proof of concept stays there until the release.

A security fix should include:

- a fix of the cause
- a test that fails without the fix, where one is possible
- a look at similar code paths
- a text for the release notes or the advisory

When it is ready we agree the timing with the reporter, release it and publish the
advisory or the release note.

### Post-incident follow-up

For a serious issue we write down what failed, how it got in, why no test or review
caught it and what will catch the next one.

### Dependency vulnerabilities

When a dependency has a vulnerability:

1. check whether NAILS can reach the vulnerable code
2. work out what it means for NAILS and do not just copy the upstream severity
3. update, patch or pin the dependency
4. tell users if a released build is affected

### Maintainer review checklist

- [ ] Report is in scope or routed appropriately
- [ ] Sensitive details are not exposed publicly
- [ ] Severity and affected versions are recorded
- [ ] Fix includes tests or a documented reason why it cannot
- [ ] Release/advisory text is prepared
- [ ] Reporter credit preference is respected

## Non-sensitive Security Questions

For a question about hardening or the threat model, look in the documentation first.
If it leaves a gap, open a public issue and keep the OPSEC notes above in mind. Use
the private channels only when the question itself is sensitive.

**Last updated:** 2026-12-24

# Support

Please open a [GitHub issue](https://github.com/WitteShadovv/nails/issues) for a bug, a feature request or a problem in the documentation. A short report that others can reproduce gets an answer fastest.

NAILS has one maintainer and support is best-effort. Run the latest release and [verify it](docs/verify-release.md) before you report a problem.

## Where to get help

| You have | Go to |
| --- | --- |
| A bug you can reproduce | [Issues](https://github.com/WitteShadovv/nails/issues), with the bug report form |
| News on how NAILS ran on your distribution | [Issues](https://github.com/WitteShadovv/nails/issues), with the distribution report form |
| A feature request or a documentation fix | [Issues](https://github.com/WitteShadovv/nails/issues), with the feature request form |
| A security problem | [A private report](https://github.com/WitteShadovv/nails/security/advisories/new), see [SECURITY.md](SECURITY.md) |
| A question about usage or setup | The [documentation](docs/README.md) and existing issues first. If they leave a gap, open an issue. |
| A problem with NAILS OS | The [nails-os](https://github.com/WitteShadovv/nails-os) repository |

## Before you open an issue

Search the existing issues first. The bug report form asks for:

- the output of `nails --version`, or the commit if you built it yourself
- your distribution and its release
- the steps that reproduce the problem, with placeholders for real paths and hostnames

Issues are public and link your GitHub account to NAILS, so consider a throwaway account. Do not post any of these:

- the output of `nails status` or `nails verify`
- real paths, hostnames, usernames or volume labels
- passwords, keys or recovery material

We may ask you for more details. We will never ask for real paths, hostnames or unredacted output in a public issue.

## Security reports

Do **not** report a vulnerability in a public issue or pull request. [SECURITY.md](SECURITY.md) has the private channels and advice on staying anonymous. If you are not sure whether something is a security problem, report it privately.

Please don't use the security contact for general questions.

## What we can't help with

Fixes go into the latest release only. There is no private support for custom setups, forks, unsupported systems or other people's tools.

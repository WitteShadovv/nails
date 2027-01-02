# Working on NAILS

People use this to protect themselves. So a change should be small, tested and honest about what it can't do. Never open a public issue for a security problem, see [SECURITY.md](SECURITY.md).

Ask in an issue before you write anything big. These rules stand:

- **Short.** The program has at most 2,430 lines without comments, and `just check` counts them. Removing a line is worth more than adding one. There is one way to do each thing and there are no settings.
- **`first.sh` never changes.** Another letter in it means other words for everybody.
- **Every loss is told.** When something gets worse for the person, it goes into [LOSSES.md](second-start/LOSSES.md). The first part there is for what everybody meets and for what can put somebody in danger. A big loss goes into the [guide](second-start/README.md) too.
- **Every repair has a test** that fails without it.
- **Plain words** in texts, for people who never used a terminal.

## The tools

You need [Nix](https://nixos.org/download/). `nix develop` brings everything else, and `just` shows all orders.

```sh
nix develop
pre-commit install   # runs "just check" before every commit
just check           # format and lint, some seconds
just fix             # writes all files in the right form
just build           # the files for the net and their hashes
just small           # the small tests, needs root
just test sessions   # two whole sessions in an emulator, needs KVM
just laptop arch     # the same on Arch Linux, Fedora, Debian or Ubuntu of today, needs root and KVM
```

Sign off every commit (`git commit -s`) and begin its title like the others, for example `fix(second-start): ...`.

## What GitHub runs

| File | When | What |
|---|---|---|
| `check.yml` | every pull request and every push to `main` or to a branch that ends with `second-start` | format and lint, the build on two computers with the hashes compared, all tests |
| `laptops.yml` | the same, and every morning | two whole sessions each on Arch Linux, Fedora 44 and 45, Debian 13 and sid, and Ubuntu 26.04 and 27.04 with their packages of the day. No change has to wait for it, because it can be red when a mirror or a Linux that is not finished has a bad day. So read why |
| `nightly.yml` | every night | all tests on the newest NixOS with the newest kernel, the tests that pull the plug 20 times at other moments, the build with the newest tools, the public lines on nine other Linuxes |
| `watch.yml` | three times a day | do all public places still give out the right files? |
| `tests.yml` | only for the first three | the tests beside each other. The pictures of a session that failed can be loaded for five days |

They only read. No key and no password is known to them, and they put nothing on the net. The files are signed and put up by hand, see [CEREMONY.md](second-start/maker/CEREMONY.md).

Once a month Dependabot asks for newer actions and for a newer pin of NixOS in `flake.lock`. With another pin other files come out, so people get it only after a new version was signed.

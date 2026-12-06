# The kexec preview

`nails-kexec` is an unreleased preview of an entry by kexec, built from the
crates `nails-kexec`, `nails-enter`, `nails-fence` and `nails-init`. No release
contains it, and it makes no safety claim: what NAILS claims is in the
[threat model](threat-model.md), which describes the released tool only.

It is built with `nix build .#nails-kexec` (and `.#nails-init`, the program it
boots). [docs/architecture.md](architecture.md) shows where the crates sit.

## Its tests

- The unit tests of the four crates: `cargo test -p nails-kexec -p nails-enter
  -p nails-fence -p nails-init`.
- `nails-core/tests/core_crate_rules.rs`: the rules of the core crates (their
  dependencies, their `unsafe` code, their code-line budgets, the shapes their
  code may not use, the one NVMe command they send), the pinned refusal
  identifiers of `nails-kexec` and `nails-enter`, and a check of their texts
  against a list of denied words. That text check covers the string literals of
  `nails-enter` and `nails-kexec`. The kept checks print the texts of
  `nails-core`, which go to the operator's terminal only on a refusal or a
  warning. `nails-core/tests/crate_graph.rs`: the
  crates' place in the dependency graph.
- `nails-fence/tests/kernel_facts.rs`: kernel facts that need root, run by
  CI's `fence-kernel` job.
- The kexec harness in [`nix/kexec-tests`](../nix/kexec-tests/README.md): the
  fence lane's cells, which boot the hidden kernel into `nails-init`, and the
  flow cells, which run `nails-kexec activate` on a decoy NixOS, each under a
  strict oracle on the host. `python3 -m ci.kexec run <cell>` runs one, and
  `.github/workflows/kexec.yml` runs the lane in CI.

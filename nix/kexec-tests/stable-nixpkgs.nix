# The nixpkgs of NixOS's stable release, for the kernel of one flow decoy
# (default.nix's `stable`): Linux 6.18.70. efi_pstore's pstore_disable became
# read-only in 6.12.123, 6.18.69 and 7.3.10, and the flake's own nixpkgs has
# the release before each of them. Remove this file once flake.lock brings
# 6.18.69 or later, and let the decoy run that nixpkgs' default kernel.
builtins.fetchTarball {
  url = "https://github.com/NixOS/nixpkgs/archive/a70507a5bf7d2cf17e49402ec3da4471a4d2867d.tar.gz";
  sha256 = "sha256-87L3IbZXHiTMm++tTFFuX8MmiGxnsxYRj16TOZ4z6iw="; # pragma: allowlist secret
}

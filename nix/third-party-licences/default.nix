# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later

# THIRD-PARTY-LICENSES.txt, the notices of the code linked into the release's
# programs (generate.py). Built from the same locks, vendored crates and
# toolchain as the programs, so it cannot fall behind them; the build fails on
# a licence the cargo-deny policies do not allow and on a missing text.
{
  pkgs,
  cargo,
  toolchain,
  musl,
  # The musl that gui/bin/session is linked with.
  entryMusl,
  src,
  guiSrc,
  vendor,
}:
let
  inherit (pkgs) lib;
  root = ../..;
  # The policies are not in the programs' sources, which would rebuild them.
  withPolicy =
    name: source: policy: path:
    pkgs.runCommandLocal name { } ''
      cp -r --no-preserve=mode ${source} $out
      cp ${policy} $out/${path}
    '';
in
assert lib.assertMsg (
  entryMusl.version == musl.version
) "gui/bin/session is linked with another musl";
pkgs.runCommand "THIRD-PARTY-LICENSES.txt"
  {
    nativeBuildInputs = [
      cargo
      pkgs.python314
    ];
  }
  ''
    export CARGO_HOME=$TMPDIR/cargo
    mkdir musl
    tar -xzf ${musl.src} -C musl --strip-components=1
    python3 -I -B ${./generate.py} \
      --src ${withPolicy "licence-src" src (root + "/deny.toml") "deny.toml"} \
      --gui-src ${withPolicy "licence-gui-src" guiSrc (root + "/gui/deny.toml") "gui/deny.toml"} \
      --vendor ${vendor} \
      --gui-vendor ${pkgs.rustPlatform.importCargoLock { lockFile = root + "/gui/Cargo.lock"; }} \
      --texts ${./texts} \
      --gpl3 ${root + "/LICENSES/GPL-3.0-only.txt"} \
      --rust-doc ${toolchain}/share/doc/rust \
      --musl-copyright musl/COPYRIGHT \
      --musl-version ${musl.version} \
      --output $out
  ''

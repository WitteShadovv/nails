# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later

# checks.gui-bundle: the window's bundle is self-contained and starts as the
# launcher starts it.
#
# - Its layout: the entry is static, the window's loader is the entry's
#   descriptor, every RUNPATH is $ORIGIN, every DT_NEEDED of every file is a
#   file of gui/lib, no file of gui/lib is a link, no file names /nix/store,
#   glibc's own licence files are there, and libraries.json names the
#   nixpkgs revision.
# - `session --version` from the entry, in an empty environment.
# - The window on X11 (Xvfb) and on Wayland (a headless weston), from the
#   entry on a socket pair, with the loader's log: every library it maps is
#   the bundle's, every library it asks for is found, and its process is
#   `session` with the command line `session` (run-window.py).
{
  pkgs,
  bundle,
  fontsConf,
}:
pkgs.runCommand "gui-bundle-check"
  {
    nativeBuildInputs = [
      pkgs.patchelf
      pkgs.binutils
      pkgs.jq
      pkgs.python3
      pkgs.xvfb
      pkgs.weston
    ];
  }
  ''
    set -euo pipefail
    gui=${bundle}/gui
    fail() { echo "gui-bundle: $*" >&2; exit 1; }

    # The entry needs no loader.
    if readelf -l "$gui/bin/session" | grep -q 'Requesting program interpreter'; then
      fail "the entry names a loader"
    fi
    interp=$(patchelf --print-interpreter "$gui/libexec/session")
    [ "$interp" = /proc/self/fd/${toString bundle.loaderFd} ] || fail "the window's loader is $interp"
    [ "$(patchelf --print-rpath "$gui/libexec/session")" = '$ORIGIN/../lib' ] ||
      fail "the window's RUNPATH is $(patchelf --print-rpath "$gui/libexec/session")"
    for file in "$gui"/lib/*; do
      [ -L "$file" ] && fail "$file is a link"
      [ "$(basename "$file")" = ld-linux-x86-64.so.2 ] && continue
      rpath=$(patchelf --print-rpath "$file")
      case "$rpath" in "" | '$ORIGIN') ;; *) fail "$file has the RUNPATH $rpath" ;; esac
    done
    for file in "$gui/libexec/session" "$gui"/lib/*; do
      [ "$(basename "$file")" = ld-linux-x86-64.so.2 ] && continue
      for needed in $(patchelf --print-needed "$file"); do
        [ -f "$gui/lib/$needed" ] || fail "$file needs $needed, which the bundle lacks"
      done
    done

    # No path into a store is left: where the operator can write one
    # (single-user Nix), a library looked up there would run in the window.
    if stored=$(LC_ALL=C grep -a -r -l /nix/store "$gui"); then
      fail "these files still name /nix/store: $stored"
    fi
    for file in COPYING.LESSERv2 COPYING.LIB LICENSES; do
      [ -f "$gui/share/licenses/glibc/$file" ] || fail "glibc's $file is not in the bundle"
    done
    rev=$(jq -r .nixpkgs.revision "$gui/share/doc/libraries.json")
    [ -n "$rev" ] && [ "$rev" != null ] || fail "libraries.json names no nixpkgs revision"
    # What the bundled glibc reads for locales, for docs/gui.md.
    echo "glibc's locale paths:"
    LC_ALL=C grep -a -o '[[:print:]]*locale[[:print:]]*' "$gui/lib/libc.so.6" | grep / | sort -u

    env -i "$gui/bin/session" --version | tee version
    grep -q '^nails-gui ' version || fail "session --version printed nothing"

    mkdir -p runtime
    chmod 0700 runtime
    export XDG_RUNTIME_DIR=$PWD/runtime
    export FONTCONFIG_FILE=${fontsConf}

    Xvfb :42 -screen 0 1024x768x24 -nolisten tcp > xvfb.log 2>&1 &
    xvfb=$!
    for _ in $(seq 50); do [ -e /tmp/.X11-unix/X42 ] && break; sleep 0.1; done
    DISPLAY=:42 python3 -I ${./run-window.py} ${bundle} "$PWD/out" x11 ${toString bundle.loaderFd}
    kill "$xvfb"

    weston --backend=headless --socket=wayland-check --idle-time=0 > weston.log 2>&1 &
    weston=$!
    for _ in $(seq 100); do [ -S "$XDG_RUNTIME_DIR/wayland-check" ] && break; sleep 0.1; done
    [ -S "$XDG_RUNTIME_DIR/wayland-check" ] || { cat weston.log >&2; fail "weston did not start"; }
    WAYLAND_DISPLAY=wayland-check python3 -I ${./run-window.py} ${bundle} "$PWD/out" wayland ${toString bundle.loaderFd}
    kill "$weston"

    echo "bundle: $(jq .bytes "$gui/share/doc/libraries.json") bytes, $(du -sb "$gui" | cut -f1) on disk"
    touch "$out"
  ''

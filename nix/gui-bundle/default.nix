# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later

# The window's bundle: the window with its own glibc loader and every library
# it loads, laid out as the hidden volume holds it beside the engine:
#
#   gui/bin/session        the entry, a static program (entry.c)
#   gui/libexec/session    the window, whose loader is /proc/self/fd/3
#   gui/lib/               the loader and the libraries, each found through
#                          $ORIGIN
#   gui/share/doc/libraries.json
#                          each bundled project: version, licence, source,
#                          files and their sizes
#   gui/share/licenses/    the licence text of each SPDX id they name, and
#                          each project's own licence files
#
# No library of the computer the window runs on is loaded: the program and
# every library find their libraries in gui/lib alone, and every Nix store
# path compiled into them (glibc's default library directories, x11-dl's
# pkg-config directories, the data paths of fontconfig, libX11 and
# libxkbcommon) is made unusable, so a NixOS host with the same paths is no
# exception (allowedReferences = [] proves none is left). Data the libraries
# read from the host (fontconfig's /etc/fonts, a locale archive) are not
# libraries and stay the host's.
#
# checks.gui-bundle runs it: from the entry, on X11 (Xvfb) and on Wayland
# (a headless weston), with the loader's log, and fails on any library that
# was not the bundle's or that a request could not find.
{
  pkgs,
  window,
  # The nixpkgs revision the libraries are built from, with its patches
  # (glibc's, for one): libraries.json names it.
  nixpkgsRev,
}:
let
  inherit (pkgs) lib;

  # The descriptor of the bundle's loader, which the entry opens and the
  # window's program names as its PT_INTERP.
  loaderFd = 3;

  # Every project a bundled library comes from, in the order the libraries
  # are looked for. `license` overrides nixpkgs' meta where the upstream SPDX
  # expression is more precise than nixpkgs records it; `notices = false`
  # skips the licence files of a source whose licence is a standard text.
  projects = [
    {
      name = "glibc";
      package = pkgs.glibc;
      license = "LGPL-2.1-or-later";
    }
    {
      name = "gcc-runtime";
      package = pkgs.gcc.cc.lib;
      license = "GPL-3.0-or-later WITH GCC-exception-3.1";
      notices = false;
    }
    {
      name = "fontconfig";
      package = pkgs.fontconfig;
    }
    {
      name = "freetype";
      package = pkgs.freetype;
      license = "FTL OR GPL-2.0-or-later";
    }
    {
      name = "expat";
      package = pkgs.expat;
    }
    {
      name = "zlib";
      package = pkgs.zlib;
    }
    {
      name = "bzip2";
      package = pkgs.bzip2;
    }
    {
      name = "brotli";
      package = pkgs.brotli;
    }
    {
      name = "libpng";
      package = pkgs.libpng;
    }
    {
      name = "libxkbcommon";
      package = pkgs.libxkbcommon;
    }
    {
      name = "wayland";
      package = pkgs.wayland;
    }
    {
      name = "libffi";
      package = pkgs.libffi;
    }
    {
      name = "libX11";
      package = pkgs.libx11;
    }
    {
      name = "libxcb";
      package = pkgs.libxcb;
    }
    {
      name = "libXau";
      package = pkgs.libxau;
    }
    {
      name = "libXdmcp";
      package = pkgs.libxdmcp;
    }
    {
      name = "libXext";
      package = pkgs.libxext;
    }
    {
      name = "libXrender";
      package = pkgs.libxrender;
    }
    {
      name = "libXfixes";
      package = pkgs.libxfixes;
    }
    {
      name = "libXcursor";
      package = pkgs.libxcursor;
    }
    {
      name = "libXi";
      package = pkgs.libxi;
    }
    {
      name = "libXrandr";
      package = pkgs.libxrandr;
    }
  ];

  # The libraries the toolkit opens with dlopen(3) at run time and no
  # DT_NEEDED names: fontique's fontconfig, winit's Wayland and X11 clients
  # (wayland-sys, x11-dl) and the xkbcommon loader. Their own DT_NEEDED come
  # along. checks.gui-bundle fails on one the window asks for that is not
  # here.
  opened = [
    "libfontconfig.so.1"
    "libwayland-client.so.0"
    "libxkbcommon.so.0"
    "libxkbcommon-x11.so.0"
    "libX11.so.6"
    "libX11-xcb.so.1"
    "libxcb.so.1"
    "libXcursor.so.1"
    "libXext.so.6"
    "libXfixes.so.3"
    "libXi.so.6"
    "libXrandr.so.2"
    "libXrender.so.1"
  ];

  licenseIds = license: map (l: l.spdxId or "LicenseRef-${l.shortName}") (lib.toList license);
  # The source a project's library was built from, as a URL anyone can
  # fetch: nixpkgs' mirror:// names resolve to their first mirror.
  mirrors = import "${pkgs.path}/pkgs/build-support/fetchurl/mirrors.nix";
  resolve =
    url:
    let
      parts = builtins.match "mirror://([^/]+)/(.*)" url;
    in
    if url == null || parts == null then
      url
    else
      lib.head mirrors.${lib.elemAt parts 0} + lib.elemAt parts 1;
  sourceUrl =
    package:
    let
      src = package.src or { };
    in
    resolve (src.url or (lib.head (src.urls or [ null ])));

  # What the SBOM and the manifest record of each project.
  libraries = map (project: {
    inherit (project) name;
    inherit (project.package) version;
    license =
      project.license
        or (lib.concatStringsSep " AND " (licenseIds (project.package.meta.license or [ ])));
    homepage = project.package.meta.homepage or null;
    source = sourceUrl project.package;
  }) projects;

  # The SPDX ids an expression names, for the licence texts.
  idsOf =
    expression:
    lib.filter (
      word:
      !(lib.elem word [
        "AND"
        "OR"
        "WITH"
      ])
    ) (lib.splitString " " (lib.replaceStrings [ "(" ")" ] [ "" "" ] expression));
  allIds = lib.unique (lib.concatMap (l: idsOf l.license) libraries);

  libraryDirs = map (project: "${lib.getLib project.package}/lib") projects;
  projectOfDir = lib.concatMapStringsSep "\n" (
    project: "${lib.getLib project.package}/lib ${project.name}"
  ) projects;

  entry = pkgs.pkgsStatic.stdenv.mkDerivation {
    pname = "nails-gui-entry";
    inherit (window) version;
    src = ./entry.c;
    dontUnpack = true;
    buildPhase = ''
      runHook preBuild
      $CC -std=c11 -O2 -Wall -Wextra -Werror -static -DLOADER_FD=${toString loaderFd} \
        -o session $src
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 session $out/bin/session
      runHook postInstall
    '';
    allowedReferences = [ ];
  };

  manifest = pkgs.writeText "libraries.json" (builtins.toJSON libraries);
in
pkgs.runCommand "nails-gui-bundle-${window.version}"
  {
    nativeBuildInputs = [
      pkgs.patchelf
      pkgs.jq
      pkgs.nukeReferences
      pkgs.perl
    ];
    # Neither the toolchain nor any library's store path is left in the
    # bundle: it runs from the hidden volume, not from a store.
    allowedReferences = [ ];
    passthru = {
      inherit libraries entry loaderFd;
    };
    meta = {
      description = "The window of nails with its own loader and libraries, as the hidden volume holds it";
      inherit (window.meta) homepage license platforms;
    };
  }
  ''
    set -euo pipefail
    gui=$out/gui
    mkdir -p "$gui/bin" "$gui/libexec" "$gui/lib" "$gui/share/doc" "$gui/share/licenses"
    dirs=(${lib.concatStringsSep " " libraryDirs})
    declare -A project_of
    while read -r dir name; do project_of[$dir]=$name; done <<'EOF'
    ${projectOfDir}
    EOF

    install -m0755 ${entry}/bin/session "$gui/bin/session"
    install -m0755 ${window}/bin/session "$gui/libexec/session"
    chmod u+w "$gui/libexec/session"

    # Copy a library by its soname, then the libraries it needs.
    : > "$TMPDIR/files"
    bundle() {
      local soname=$1 dir found=
      [ -e "$gui/lib/$soname" ] && return 0
      for dir in "''${dirs[@]}"; do
        if [ -e "$dir/$soname" ]; then found=$dir; break; fi
      done
      if [ -z "$found" ]; then
        echo "no bundled project holds $soname" >&2
        exit 1
      fi
      install -m0755 "$(readlink -f "$found/$soname")" "$gui/lib/$soname"
      printf '%s %s\n' "$soname" "''${project_of[$found]}" >> "$TMPDIR/files"
      local needed
      for needed in $(patchelf --print-needed "$gui/lib/$soname"); do
        bundle "$needed"
      done
    }
    bundle ld-linux-x86-64.so.2
    for needed in $(patchelf --print-needed "$gui/libexec/session") ${lib.concatStringsSep " " opened}; do
      bundle "$needed"
    done

    # The window finds its loader through the entry and its libraries beside
    # it; each library finds the others in its own directory.
    patchelf --set-interpreter /proc/self/fd/${toString loaderFd} \
      --set-rpath '$ORIGIN/../lib' "$gui/libexec/session"
    for file in "$gui"/lib/*; do
      case "$(basename "$file")" in
        ld-linux-x86-64.so.2) continue ;;
      esac
      if [ -n "$(patchelf --print-rpath "$file")" ]; then
        patchelf --set-rpath '$ORIGIN' "$file"
      fi
    done

    # Every store path compiled in, made unusable: nothing outside the
    # bundle is ever looked for there. nuke-refs only replaces the hash, and
    # a store the operator can write (single-user Nix) could hold that
    # path, so every /nix/store/ becomes /dev/null//, which no lookup can
    # pass: the loader's default directories and its ld.so.cache, glibc's
    # gconv modules, x11-dl's directories and the libraries' data paths.
    # checks.gui-bundle fails on any /nix/store left.
    find "$gui" -type f -exec nuke-refs {} +
    find "$gui" -type f -exec perl -0777 -pi -e 's|/nix/store/|/dev/null//|g' {} +

    ${lib.concatMapStringsSep "\n" (id: ''
      text=${pkgs.spdx-license-list-data.text}/text/${id}.txt
      if [ ! -e "$text" ]; then
        echo "no licence text for ${id}" >&2
        exit 1
      fi
      install -m0644 "$text" "$gui/share/licenses/${id}.txt"
    '') allIds}

    # Each project's own licence files from its source, with the copyright
    # notices its licence asks to keep (glibc's COPYING.LESSERv2, COPYING.LIB
    # and LICENSES among them). The GCC runtime's are the standard texts above.
    ${lib.concatMapStringsSep "\n" (
      project:
      lib.optionalString (project.notices or true) ''
        notices=$gui/share/licenses/${project.name}
        mkdir -p "$notices"
        src=${project.package.src}
        if [ -d "$src" ]; then
          find "$src" -maxdepth 1 -type f \( -iname 'COPYING*' -o -iname 'LICEN[CS]E*' \
            -o -iname 'COPYRIGHT*' -o -iname 'NOTICE*' \) -exec install -m0644 {} "$notices/" \;
        else
          unpacked=$TMPDIR/src-${project.name}
          mkdir -p "$unpacked"
          tar -xf "$src" -C "$unpacked" --wildcards --no-wildcards-match-slash \
            '*/COPYING*' '*/LICENSE*' '*/LICENCE*' '*/COPYRIGHT*' '*/NOTICE*' 2> /dev/null || true
          # A licence file may be a link to another (glibc's COPYING.LIB).
          find "$unpacked" -mindepth 2 -maxdepth 2 \( -type f -o -type l \) \
            -exec install -m0644 {} "$notices/" \;
        fi
        if [ -z "$(ls -A "$notices")" ]; then
          echo "no licence file in the source of ${project.name}" >&2
          exit 1
        fi
      ''
    ) projects}

    # The manifest: each project with its files and their sizes.
    files=$(while read -r soname name; do
      printf '{"file":"lib/%s","project":"%s","bytes":%s}\n' \
        "$soname" "$name" "$(stat -c %s "$gui/lib/$soname")"
    done < "$TMPDIR/files" | jq -s .)
    jq --argjson files "$files" --arg nixpkgs ${lib.escapeShellArg nixpkgsRev} \
      --arg entry "$(stat -c %s "$gui/bin/session")" \
      --arg window "$(stat -c %s "$gui/libexec/session")" \
      '{
        nixpkgs: {revision: $nixpkgs, note: "each library is built as this nixpkgs revision builds it, with its patches"},
        entry: {file: "bin/session", bytes: ($entry | tonumber)},
        window: {file: "libexec/session", bytes: ($window | tonumber)},
        libraries: map(. as $p | $p + {files: [$files[] | select(.project == $p.name) | {file, bytes}]})
          | map(select(.files != [])),
        bytes: (($entry | tonumber) + ($window | tonumber) + ([$files[].bytes] | add))
      }' ${manifest} > "$gui/share/doc/libraries.json"
    # A project listed but never bundled is a stale entry.
    unused=$(jq -r '.[].name' ${manifest} | while read -r name; do
      grep -q " $name\$" "$TMPDIR/files" || echo "$name"
    done)
    if [ -n "$unused" ]; then
      echo "projects listed but not bundled: $unused" >&2
      exit 1
    fi
    chmod -R u-w,go-w "$gui"
  ''

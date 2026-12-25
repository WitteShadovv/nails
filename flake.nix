{
  description = "NAILS: run a hidden session on a decoy Linux system";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The current stable NixOS release, which the NixOS cells of the window's
    # trace test boot (nix/window-tests); nothing else is built from it.
    nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-26.11";
    # Boots the desktop test images on the NixOS test driver, for the window's
    # trace test (nix/window-tests). It keeps its own nixpkgs: it drives the
    # test driver with a command line that newer drivers reject.
    nix-vm-test.url = "github:numtide/nix-vm-test";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      nix-vm-test,
      nixpkgs-stable,
      ...
    }:
    let
      # The release binary targets x86_64-unknown-linux-musl and the VM tests
      # boot x86_64-linux guests, so no other system is exposed.
      system = "x86_64-linux";
      overlays = [ (import rust-overlay) ];
      pkgs = import nixpkgs { inherit system overlays; };
      inherit (pkgs) lib;
      targetTriple = "x86_64-unknown-linux-musl";
      # Only the release archive records the commit time, as its file mtimes.
      releaseSourceDateEpoch = toString (self.lastModified or 1);

      # rust-toolchain.toml is the single source of truth for the pinned
      # version; rustup reads it in CI and the flake reads it here.
      rustChannel = (lib.importTOML ./rust-toolchain.toml).toolchain.channel;

      # Native Rust toolchain pinned for local development.
      rustToolchain = pkgs.rust-bin.stable.${rustChannel}.default.override {
        extensions = [
          "rust-src"
          "rust-analyzer"
          "llvm-tools-preview"
        ];
        targets = [ targetTriple ];
      };

      # Dedicated musl cross toolchain for the canonical release build. It has
      # no rust-src: with the sources installed, rustc writes their store path
      # into std's panic locations, and the binary then keeps this whole
      # toolchain alive at run time. Without them the locations keep rustc's
      # own /rustc/<commit> prefix.
      pkgsMusl = pkgs.pkgsCross.musl64;
      rustToolchainMusl = pkgsMusl.buildPackages.rust-bin.stable.${rustChannel}.default.override {
        targets = [ targetTriple ];
      };
      rustPlatformMusl = pkgsMusl.makeRustPlatform {
        cargo = rustToolchainMusl;
        rustc = rustToolchainMusl;
      };

      # Only what cargo reads. Every VM test embeds the binary, so any other
      # file in here would rebuild the binary, and rerun every test, whenever
      # it changed. checks.nails-source keeps it that way.
      sourceFiles = lib.fileset.toSource {
        root = ./.;
        fileset = sourceFileset;
      };
      sourceFileset = lib.fileset.unions [
        ./Cargo.toml
        ./Cargo.lock
        (lib.fileset.maybeMissing ./.cargo)
        (lib.fileset.maybeMissing ./nails-api)
        ./nails-base
        ./nails-cli
        ./nails-core
        # The binary is the kexec entry: it links nails-kexec and the crates
        # below it. nails-init is the hidden system's PID 1, built on its own
        # (below), and nails-oracle is a leaf CI tool: cargo reads their
        # manifests to resolve the workspace. Only the manifests are here, so
        # editing their sources never rebuilds the binary.
        ./nails-enter
        ./nails-fence
        ./nails-forensics
        ./nails-init/Cargo.toml
        ./nails-kexec
        ./nails-oracle/Cargo.toml
        ./nails-platform
        ./nails-sys
        ./nails-tripwire
        (lib.fileset.maybeMissing ./rust-toolchain.toml)
      ];

      # rustc links a +crt-static musl binary against the musl that ships with
      # the Rust toolchain (1.2.5 in Rust 1.99), not the C toolchain's, unless
      # self-contained linking is off. With it off, libc.a and musl's crt files
      # (crt1/rcrt1/Scrt1.o, crti.o, crtn.o) come from pkgsMusl's musl: the one
      # nixpkgs patches and the one the release SBOM names (nails.libc). The
      # crtbegin/crtend files come from the GCC of pkgsMusl's C toolchain. The
      # link still needs the Rust toolchain's libunwind.a; this directory holds
      # it alone, so the bundled libc.a cannot come along.
      rustLibunwind = pkgs.linkFarm "rust-libunwind-${rustChannel}" [
        {
          name = "libunwind.a";
          path = "${rustToolchainMusl}/lib/rustlib/${targetTriple}/lib/self-contained/libunwind.a";
        }
      ];

      reproducibleRustFlags = lib.concatStringsSep " " [
        "-C target-feature=+crt-static"
        "-C link-self-contained=no"
        "-L native=${rustLibunwind}"
        "-C link-arg=-Wl,--build-id=none"
        "--remap-path-prefix=/build/source=."
      ];

      workspaceManifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      workspaceVersion = workspaceManifest.workspace.package.version;
      # The tag already names the commit; the asset is named after the version.
      releaseName = "nails-${workspaceVersion}-${targetTriple}";
      releaseArchiveName = "${releaseName}.tar.gz";

      # Vendored crate dependencies, downloaded from crates.io's static CDN
      # (static.crates.io), which importCargoLock uses by default.
      cratesVendor = pkgs.rustPlatform.importCargoLock {
        lockFile = ./Cargo.lock;
      };

      # Canonical release binary: static x86_64-unknown-linux-musl.
      nails = rustPlatformMusl.buildRustPackage rec {
        pname = "nails";
        version = workspaceVersion;

        src = sourceFiles;

        cargoDeps = cratesVendor;
        cargoDepsName = pname;

        inherit (pkgsMusl) stdenv;
        strictDeps = true;

        # A Cargo.lock that does not match the manifests fails the build
        # instead of being rewritten silently, as it was for v0.2.0. The
        # release carries the window (nails-gui-bundle), so its engine has the
        # window's launcher and root helper (`gui`); the launcher's gate still
        # keeps the window off every decoy desktop whose trace test has not
        # passed.
        cargoBuildFlags = [
          "--locked"
          "--package"
          "nails-cli"
          "--bin"
          "nails"
          "--features"
          "gui"
        ];

        CARGO_BUILD_TARGET = targetTriple;
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "${pkgsMusl.stdenv.cc}/bin/${pkgsMusl.stdenv.cc.targetPrefix}cc";

        CARGO_INCREMENTAL = "0";
        # Nothing in the build reads it. A constant (stdenv's own fallback,
        # 1980-01-01) keeps the derivation, and every VM test built on it,
        # the same from one commit to the next.
        SOURCE_DATE_EPOCH = "315532800";
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = reproducibleRustFlags;

        # The C library linked into the binary; release.yml puts its version
        # into the SBOM.
        passthru.libc = pkgsMusl.stdenv.cc.libc;

        # The linker map lists every file the link loaded. The build fails
        # unless libc.a and musl's crt files (crt1/rcrt1/Scrt1.o, crti.o,
        # crtn.o) all came from passthru.libc. GCC's crtbegin/crtend files are
        # not musl's, so the check leaves them out. Anything else linked fails
        # the build, so a new library cannot ship without its notice.
        preBuild = ''
          export NIX_LDFLAGS_AFTER_${pkgsMusl.stdenv.cc.suffixSalt}+=" -Map=$NIX_BUILD_TOP/nails.map"
        '';
        postBuild = ''
          libc=${passthru.libc}/lib
          # What the link takes from outside the build, beside Rust libraries:
          # each has its notice in nix/third-party-licences or needs none.
          other=$(sed -n 's/^LOAD //p' "$NIX_BUILD_TOP/nails.map" |
            grep -vE "^$NIX_BUILD_TOP/|\.rlib$|/symbols\.o$|/crt(begin|end)[ST]?\.o$|/libunwind\.a$" |
            grep -vxE "$libc/(libc\.a|[rS]?crt1\.o|crt[in]\.o)") || true
          if [ -n "$other" ]; then
            printf 'linked into the program with no licence notice:\n%s\n' "$other" >&2
            exit 1
          fi
          loaded=$(grep -oE '[^ ()]+/(libc\.a|[rS]?crt1\.o|crt[in]\.o)' "$NIX_BUILD_TOP/nails.map" | sort -u) || true
          if ! grep -qxF "$libc/libc.a" <<< "$loaded" || grep -vqF "$libc/" <<< "$loaded"; then
            printf 'nails must take libc.a and the musl crt files (crt1/rcrt1/Scrt1.o, crti.o, crtn.o) from %s only; the link loaded:\n%s\n' "$libc" "$loaded" >&2
            exit 1
          fi
        '';

        # The binary must not name the toolchain that built it.
        disallowedReferences = [ rustToolchainMusl ];

        doCheck = false;

        installPhase = ''
          runHook preInstall
          install -Dm755 target/${targetTriple}/release/nails $out/bin/nails
          runHook postInstall
        '';

        meta = {
          description = "Starts a hidden Linux system from an encrypted volume";
          inherit (workspaceManifest.workspace.package) homepage;
          license = lib.getLicenseFromSpdxId workspaceManifest.workspace.package.license;
          mainProgram = "nails";
          platforms = [ system ];
        };
      };

      # The kexec preview's PID 1, the static build of nails-init, made as the
      # release binary is. It builds from the release's source plus the two
      # crates it links, so a change to their sources rebuilds this binary
      # and never `nails` itself. The release archive holds both.
      nails-init = nails.overrideAttrs (old: {
        pname = "nails-init";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            sourceFileset
            ./nails-fence
            ./nails-init
            ./nails-tripwire
          ];
        };
        cargoBuildFlags = [
          "--locked"
          "--package"
          "nails-init"
          "--bin"
          "nails-init"
        ];
        installPhase = ''
          runHook preInstall
          install -Dm755 target/${targetTriple}/release/nails-init $out/bin/nails-init
          runHook postInstall
        '';
        meta = old.meta // {
          description = "The first program of a hidden session's kernel";
          mainProgram = "nails-init";
        };
      });

      # The gui/ workspace is a Cargo workspace of its own and builds from its
      # own manifest and lock. It links one crate of the main tree, nails-api
      # (the wire contract), which takes its version, edition and lints from
      # the root manifest, so both are in its source too, and the patched copy
      # of a Slint crate in gui/patches. Only what cargo reads is, so a change
      # to its cargo-deny policy, its supply-chain records or its coverage
      # floor rebuilds nothing.
      guiSourceFiles = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./nails-api
          ./gui/Cargo.toml
          ./gui/Cargo.lock
          ./gui/nails-gui
          ./gui/patches
        ];
      };
      guiManifest = builtins.fromTOML (builtins.readFile ./gui/Cargo.toml);

      # A graphical interface loads the desktop's windowing libraries at run
      # time, and a static musl binary cannot load a shared library, so the GUI
      # is built for the host's glibc target. The pinned compiler comes without
      # rust-src, whose store path would end up in std's panic locations.
      rustToolchainGui = pkgs.rust-bin.stable.${rustChannel}.minimal;
      rustPlatformGui = pkgs.makeRustPlatform {
        cargo = rustToolchainGui;
        rustc = rustToolchainGui;
      };

      # The gui/ workspace's binary: the window, which drives the engine
      # through its root helper. Its program is called `session`, the window's
      # neutral app id. The release ships it in nails-gui-bundle, with its
      # own loader and libraries; this one loads them from the store.
      nails-gui = rustPlatformGui.buildRustPackage {
        pname = "nails-gui";
        version = guiManifest.workspace.package.version;

        src = guiSourceFiles;
        cargoLock.lockFile = ./gui/Cargo.lock;
        cargoRoot = "gui";
        buildAndTestSubdir = "gui";

        strictDeps = true;

        # As for nails: a Cargo.lock that does not match the manifests fails
        # the build instead of being rewritten silently.
        cargoBuildFlags = [
          "--locked"
          "--package"
          "nails-gui"
          "--bin"
          "session"
        ];

        # The binary must not name the toolchain that built it.
        disallowedReferences = [ rustToolchainGui ];

        # The tests run in CI's side-tests job, under coverage.
        doCheck = false;

        meta = {
          description = "The window of nails, a front end that drives the engine through its root helper";
          inherit (guiManifest.workspace.package) homepage;
          license = lib.getLicenseFromSpdxId guiManifest.workspace.package.license;
          mainProgram = "session";
          platforms = [ system ];
        };
      };

      # The fonts of the gui/ tests in the dev shell (NAILS_GUI_FONTS there).
      # fontconfig's stock rules, less 50-user.conf and 51-local.conf: those
      # two read the rules of the user's ~/.config/fontconfig and of the
      # host's /etc/fonts/local.conf, which could pick another font or hide
      # DejaVu. A fontconfig that drops or renames one of them fails this
      # build.
      guiTestFontRules = pkgs.runCommand "gui-test-font-rules" { } ''
        mkdir $out
        cp -L ${pkgs.fontconfig.out}/etc/fonts/conf.d/*.conf $out/
        rm $out/50-user.conf $out/51-local.conf
      '';
      # A fonts.conf with those rules that knows DejaVu's fonts alone.
      guiTestFontsConf = pkgs.writeText "fonts.conf" ''
        <?xml version="1.0"?>
        <!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
        <fontconfig>
          <include>${guiTestFontRules}</include>
          <dir>${pkgs.dejavu_fonts}/share/fonts</dir>
          <cachedir prefix="xdg">fontconfig</cachedir>
        </fontconfig>
      '';
      # Run a command with nixpkgs' fontconfig on the loader's path, ahead of
      # what LD_LIBRARY_PATH held, with that fonts.conf, and without the
      # toolkit's own font variables, whose fonts would replace DejaVu as the
      # sans-serif.
      guiTestFonts = pkgs.writeShellScript "gui-test-fonts" ''
        export FONTCONFIG_FILE=${guiTestFontsConf}
        export LD_LIBRARY_PATH=${lib.getLib pkgs.fontconfig}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
        unset SLINT_DEFAULT_FONT SLINT_FONT_PATH
        exec "$@"
      '';

      # The window as the release ships it: with its own glibc loader and
      # every library it loads, so no library of the computer it runs on is
      # loaded (nix/gui-bundle). checks.gui-bundle runs it on X11 and Wayland.
      nails-gui-bundle = import ./nix/gui-bundle {
        inherit pkgs;
        window = nails-gui;
        nixpkgsRev = nixpkgs.rev or "unknown";
      };

      # The notices of the code linked into the release's programs.
      third-party-licences = import ./nix/third-party-licences {
        inherit pkgs;
        cargo = rustToolchainMusl;
        toolchain = rustToolchainMusl;
        musl = nails.libc;
        entryMusl = pkgs.pkgsStatic.stdenv.cc.libc;
        inherit (nails-init) src;
        guiSrc = guiSourceFiles;
        vendor = cratesVendor;
      };

      nails-release =
        pkgs.runCommand "nails-release-${workspaceVersion}"
          {
            nativeBuildInputs = [
              pkgs.coreutils
              pkgs.gnutar
              pkgs.gzip
            ];
            SOURCE_DATE_EPOCH = releaseSourceDateEpoch;
            # Assembled from the binary in seconds; fetching it saves nothing.
            allowSubstitutes = false;
            preferLocalBuild = true;
            meta = {
              description = "Release archive and checksums for the static nails and nails-init binaries and the window";
              inherit (nails.meta) homepage license platforms;
            };
          }
          ''
            set -euo pipefail

            export LC_ALL=C
            export TZ=UTC
            umask 022

            package_dir="${releaseName}"
            stage_dir="$TMPDIR/stage/$package_dir"
            mkdir -p "$stage_dir" "$out"

            install -m 0755 ${nails}/bin/nails "$stage_dir/nails"
            # The PID 1 of the volume's system: init, check and activate read
            # it beside nails, and refuse one of another build (init-version).
            install -m 0755 ${nails-init}/bin/nails-init "$stage_dir/nails-init"
            install -m 0644 ${./LICENSE} "$stage_dir/LICENSE"
            install -m 0644 ${third-party-licences} "$stage_dir/THIRD-PARTY-LICENSES.txt"
            install -m 0644 ${./README.md} "$stage_dir/README.md"
            # Operator-facing documentation and the generated man page travel with
            # the tarball on the hidden root. The completion scripts and man page
            # are never installed into decoy paths; `nails completions` prints to
            # stdout and the man page is read from here, not from /usr/share/man.
            install -m 0644 ${./nails.1} "$stage_dir/nails.1"
            install -Dm 0644 ${./docs/cli.md} "$stage_dir/docs/cli.md"
            install -Dm 0644 ${./docs/operator-guide.md} "$stage_dir/docs/operator-guide.md"
            install -Dm 0644 ${./docs/threat-model.md} "$stage_dir/docs/threat-model.md"
            install -Dm 0644 ${./docs/gui.md} "$stage_dir/docs/gui.md"
            # The setup guide, what the decoy needs, the refusals setup can end
            # in, and the way from an older release, read offline.
            install -Dm 0644 ${./docs/kexec-install.md} "$stage_dir/docs/kexec-install.md"
            install -Dm 0644 ${./docs/kexec-refusals.md} "$stage_dir/docs/kexec-refusals.md"
            install -Dm 0644 ${./docs/decoy-requirements.md} "$stage_dir/docs/decoy-requirements.md"
            install -Dm 0644 ${./docs/migration.md} "$stage_dir/docs/migration.md"
            # The window's bundle beside the engine, where `nails gui` looks
            # for it (<root>/gui/bin/session): libraries 0755, its manifest
            # and licence texts 0644. Its two programs are 0711, root's: the
            # operator runs them and cannot read them, so the kernel lets no
            # other program of theirs attach to the window from its exec on.
            # The launcher refuses them otherwise.
            cp -R ${nails-gui-bundle}/gui "$stage_dir/gui"
            chmod -R u+w "$stage_dir/gui"
            find "$stage_dir/gui" -type d -exec chmod 0755 {} +
            find "$stage_dir/gui/bin" "$stage_dir/gui/libexec" -type f -exec chmod 0711 {} +
            find "$stage_dir/gui/lib" -type f -exec chmod 0755 {} +
            find "$stage_dir/gui/share" -type f -exec chmod 0644 {} +

            tar \
              --sort=name \
              --format=gnu \
              --mtime="@${releaseSourceDateEpoch}" \
              --owner=0 \
              --group=0 \
              --numeric-owner \
              -C "$TMPDIR/stage" \
              -cf - \
              "$package_dir" | gzip -n > "$out/${releaseArchiveName}"

            install -m 0755 ${nails}/bin/nails "$out/nails"
            install -m 0755 ${nails-init}/bin/nails-init "$out/nails-init"
            # The two programs are release files of their own, too.
            install -m 0644 ${third-party-licences} "$out/THIRD-PARTY-LICENSES.txt"

            archive_sha256=$(sha256sum "$out/${releaseArchiveName}" | cut -d' ' -f1)
            binary_sha256=$(sha256sum "$out/nails" | cut -d' ' -f1)
            init_sha256=$(sha256sum "$out/nails-init" | cut -d' ' -f1)

            printf '%s  %s\n' "$archive_sha256" "${releaseArchiveName}" > "$out/checksums.txt"
            printf '%s  %s\n' "$binary_sha256" "nails" >> "$out/checksums.txt"
            printf '%s  %s\n' "$init_sha256" "nails-init" >> "$out/checksums.txt"
            (cd "$out" && sha256sum THIRD-PARTY-LICENSES.txt >> checksums.txt)
          '';

      # The distribution image table (nix/distro-tests/images.nix), plain data
      # the `distro-images` check serialises to force its evaluation.
      distroImages = {
        table = import ./nix/distro-tests/images.nix { inherit pkgs; };
      };

      # What the update cells need beside the release archive: the two programs
      # as a later version, and minisign for the test's own key. The programs
      # differ from the release's in their version alone.
      update-test =
        let
          version = "99.0.0";
          later =
            package:
            package.overrideAttrs {
              postConfigure = ''
                sed -i 's/^version = "${workspaceVersion}"$/version = "${version}"/' Cargo.toml
                sed -i '/^name = "nails-/{n;s/^version = .*/version = "${version}"/}' Cargo.lock
              '';
            };
        in
        pkgs.linkFarm "nails-update-test" {
          nails = "${later nails}/bin/nails";
          nails-init = "${later nails-init}/bin/nails-init";
          minisign = "${pkgs.minisign}/bin/minisign";
          version = pkgs.writeText "version" "${version}\n";
        };

      # The kexec harness, the VM tests of the entry: its cells boot the
      # packaged nails-init, the static build above, and the flow and clone
      # cells run the entry program beside it.
      kexecTests = import ./nix/kexec-tests {
        inherit pkgs nixpkgs;
        init = nails-init;
        kexec = nails;
        inherit update-test;
        # The init and update cells set their volume up from the release archive.
        release = {
          name = releaseName;
          archive = "${nails-release}/${releaseArchiveName}";
        };
      };
    in
    {
      packages.${system} = {
        inherit
          nails
          nails-init
          nails-release
          nails-gui
          nails-gui-bundle
          third-party-licences
          ;
        default = nails;
      };

      # Building every VM test takes hours, so the tests stay out of `checks`.
      # `nix flake check` and `nix flake show` do not descend into
      # legacyPackages, which also holds the plain-data metadata.
      legacyPackages.${system} = {
        kexec = kexecTests;
        # The window's trace test, one host driver per desktop.
        window-trace = import ./nix/window-tests {
          inherit
            pkgs
            nix-vm-test
            nails
            nails-init
            ;
          pkgsStable = import nixpkgs-stable { inherit system; };
          bundle = nails-gui-bundle;
        };
        # The program that builds the archinstall test image, which the
        # test-images workflow runs and publishes (needs KVM and the network).
        arch-install-image-builder = import ./nix/distro-tests/arch-install { inherit pkgs; };
        # The programs that build the desktop test images (GNOME per family
        # and one KDE), one per file of nix/distro-tests/desktop/images.
        desktop-image-builders = import ./nix/distro-tests/desktop { inherit pkgs; };
      };

      checks.${system} = import ./nix/checks.nix {
        inherit
          pkgs
          nails
          nails-init
          nails-release
          nails-gui-bundle
          distroImages
          kexecTests
          ;
        guiFontsConf = guiTestFontsConf;
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          rustToolchain
          pre-commit
          git
          bash
          # Shells the prompt-syntax tests shell out to, so `nix develop`
          # exercises them instead of skipping (bash is above).
          zsh
          fish
          dash # scripts/tests/test_daily_line.py; `sh` is bash here
          # `just host-free` runs the unit tests under bwrap.
          bubblewrap
          coreutils
          gnugrep
          ripgrep
          nixfmt
          deadnix
          statix
          shellcheck
          reuse # SPDX/REUSE licensing lint (`reuse lint`)
          actionlint
          zizmor
          lychee # scripts/docs-check.sh link-checks the Markdown docs
          just
          # The Python that pyproject.toml targets, for ci/, scripts/ and the
          # E2E helpers; nix/checks.nix runs the same one.
          python314
          ruff
          mypy
          jq # the script of ci.yml's gate job, which ci/tests runs
          cargo-deny
          cargo-vet # `just vet`: supply-chain audit of the dependency graph
          cargo-nextest
          cargo-llvm-cov
          cargo-fuzz # `just fuzz-run`: the fuzz targets in fuzz/
        ];

        # The window lays its text out with the fonts fontconfig finds, and
        # its toolkit opens fontconfig at run time, through the loader's
        # search path. A test built in this shell has nixpkgs' loader, which
        # searches no library folder of the host, so on its own it finds no
        # fontconfig and lays its text out with no font at all, and a page
        # that CI's runner wraps over many lines fits its window. The
        # justfile therefore runs the gui/ tests through the wrapper named
        # here (guiTestFonts), which gives them nixpkgs' fontconfig and
        # DejaVu, the font that the fontconfig of CI's runner image gives for
        # sans-serif, and no font setting of the user or the host. The shell
        # itself sets no font or loader variable: what runs in it keeps the
        # host's fonts and LD_LIBRARY_PATH. The golden test hands its child a
        # fonts.conf of its own.
        NAILS_GUI_FONTS = guiTestFonts;

        # A fresh clone has no git hooks. Install them on first shell entry so
        # the pre-commit, pre-push and commit-msg checks run without a manual
        # step. This is the only place that installs them.
        shellHook = ''
          if git rev-parse --git-dir >/dev/null 2>&1; then
            hooks_dir="$(git rev-parse --git-path hooks)"
            if [ ! -x "$hooks_dir/pre-commit" ] \
              || [ ! -x "$hooks_dir/pre-push" ] \
              || [ ! -x "$hooks_dir/commit-msg" ]; then
              pre-commit install --install-hooks \
                --hook-type pre-commit \
                --hook-type pre-push \
                --hook-type commit-msg
            fi
          fi
        '';
      };
    };
}

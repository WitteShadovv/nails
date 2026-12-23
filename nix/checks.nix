# Lint gates for `nix flake check`. Each check reads only source files, so the
# whole gate takes seconds on a warm store. The VM tests are deliberately not
# here (they live under legacyPackages.x86_64-linux.e2e), and the Rust gate
# stays cargo-native in CI.
{
  pkgs,
  nails,
  nails-release,
  nails-gui-bundle,
  guiFontsConf,
  e2eMetadata,
  distroImages,
  kexecTests,
}:
let
  inherit (pkgs) lib;
  fs = lib.fileset;
  root = ../.;

  # The Python that pyproject.toml targets, the same as the dev shell's.
  python = pkgs.python314;

  nixFiles = fs.fileFilter (file: file.hasExt "nix") root;
  shellScripts = fs.fileFilter (file: file.hasExt "sh") root;
  githubDir = root + "/.github";

  # Each linter sees a writable copy of just the files it reads, so editing
  # Rust code does not rerun the Nix lint and vice versa.
  lint =
    name:
    {
      files,
      tools,
      script,
    }:
    let
      src = fs.toSource {
        inherit root;
        fileset = files;
      };
    in
    pkgs.runCommandLocal "lint-${name}" { nativeBuildInputs = tools; } ''
      cp -r --no-preserve=mode ${src} source
      cd source
      ${script}
      touch "$out"
    '';

  e2eMetadataJson = pkgs.writeText "e2e-metadata.json" (builtins.toJSON e2eMetadata);

  # The whole distribution table, and the derivation path of a minimal VM test
  # for every entry, serialised to one file. Writing it forces evaluation of
  # each entry (the schema assertions in images.nix) and of each entry's image
  # seam -- the hash-pinned fetch and nix-vm-test prepare for Fedora and Arch
  # among them -- so a malformed entry or a broken seam fails here, at eval,
  # with no VM built. The Debian and Ubuntu derivations are evaluated but not
  # rebuilt, which is what keeps them byte-identical across this change.
  distroImagesJson = pkgs.writeText "distro-images.json" (builtins.toJSON distroImages);

  # The derivation path of every piece of the kexec harness: the hidden
  # systems and their images, each cell's configuration, initrd and disks,
  # and the driver of each fence-lane test. Writing them forces the
  # evaluation of every piece, of each cell's test and of the smoke test, so
  # a broken expression fails here with nothing built. The paths
  # carry no context: no derivation is a dependency of the check.
  kexecHarness =
    let
      drv = d: builtins.unsafeDiscardStringContext d.drvPath;
      inherit (kexecTests) hidden cells;
    in
    {
      hidden = lib.mapAttrs (_: h: {
        toplevel = drv h.toplevel;
        image = drv h.image;
      }) hidden;
      cells = lib.mapAttrs (_: cell: {
        initrd = drv cell.initrd;
        conf = drv cell.conf;
        images = lib.mapAttrs (_: builtins.unsafeDiscardStringContext) cell.images;
      }) cells;
      fence = lib.mapAttrs (_: test: drv test.driver) kexecTests.fence;
      smoke = drv kexecTests.smoke.driver;
    };
in
{
  distro-images = pkgs.runCommandLocal "distro-images" { } ''
    cp ${distroImagesJson} "$out"
  '';

  kexec-harness = pkgs.writeText "kexec-harness.json" (builtins.toJSON kexecHarness);

  nixfmt = lint "nixfmt" {
    files = nixFiles;
    tools = [ pkgs.nixfmt ];
    script = "find . -type f -name '*.nix' -print0 | xargs -0 nixfmt --check";
  };

  statix = lint "statix" {
    files = nixFiles;
    tools = [ pkgs.statix ];
    script = "statix check .";
  };

  deadnix = lint "deadnix" {
    files = nixFiles;
    tools = [ pkgs.deadnix ];
    script = "deadnix --fail .";
  };

  # Same exclusions as the pre-commit hook, so both gates agree.
  shellcheck = lint "shellcheck" {
    files = shellScripts;
    tools = [ pkgs.shellcheck ];
    script = "find . -type f -name '*.sh' -print0 | xargs -0 shellcheck -e SC1091 -e SC2034";
  };

  # Link-check the Markdown docs and reject retired names. A link can point at
  # any file in the tree, so the whole source is the input rather than a minimal
  # fileset; the check is offline and takes seconds. The script walks the files
  # with `find` here because the build sandbox has no `.git`. lychee builds its
  # HTTP client even with `--offline`, and that needs a CA bundle; the sandbox
  # has none.
  docs-check = lint "docs-check" {
    files = root;
    tools = [
      pkgs.lychee
      pkgs.bash
    ];
    script = "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt bash scripts/docs-check.sh";
  };

  # With shellcheck on PATH, actionlint also lints every `run:` script.
  # actionlint only resolves local actions and reusable workflows inside a
  # repository, which it recognises by a .git directory.
  actionlint = lint "actionlint" {
    files = githubDir;
    tools = [
      pkgs.actionlint
      pkgs.shellcheck
    ];
    script = ''
      mkdir .git
      actionlint
    '';
  };

  # The copy of Slint's winit backend in gui/patches is the crate crates.io
  # publishes plus the project's patch, byte for byte. The crate is a
  # fixed-output fetch by the checksum gui/patches/i-slint-backend-winit.sha256
  # records, so it is either that crate or no build at all, and the check
  # needs no network once the store holds it. `just vet gui` builds this
  # check, so the vet job gates on it.
  gui-patches =
    let
      published = lib.splitString "  " (
        lib.removeSuffix "\n" (builtins.readFile (root + "/gui/patches/i-slint-backend-winit.sha256"))
      );
      crate = pkgs.fetchurl {
        url = "https://static.crates.io/crates/i-slint-backend-winit/${lib.elemAt published 1}";
        sha256 = lib.elemAt published 0;
      };
    in
    lint "gui-patches" {
      files = fs.unions [
        (root + "/gui/patches")
        (root + "/scripts/check-gui-patches.sh")
      ];
      tools = [ ];
      script = "bash scripts/check-gui-patches.sh ${crate}";
    };

  # Offline: the build sandbox has no network, and online audits would make
  # the result depend on the GitHub API. The audit policy and the findings
  # that predate this check live in .github/zizmor.yml.
  zizmor = lint "zizmor" {
    files = githubDir;
    tools = [ pkgs.zizmor ];
    script = "zizmor --offline --no-progress --color never .github";
  };

  # The binary's source must hold only what cargo reads (sourceFiles in
  # flake.nix): any other file would rebuild it, and rerun every VM test, on
  # unrelated edits.
  nails-source = pkgs.runCommandLocal "nails-source" { } ''
    actual=$(cd ${nails.src} && LC_ALL=C ls -A)
    expected=$(printf '%s\n' .cargo Cargo.lock Cargo.toml nails-api nails-base nails-cli nails-core nails-enter nails-fence nails-forensics nails-init nails-kexec nails-oracle nails-platform nails-session nails-sys nails-teardown nails-tripwire rust-toolchain.toml)
    if [ "$actual" != "$expected" ]; then
      printf 'nails source holds:\n%s\nexpected exactly:\n%s\n' "$actual" "$expected" >&2
      exit 1
    fi
    touch "$out"
  '';

  # init's check on real configurations (evaluation only).
  kexec-init-check = import ./kexec-tests/init-check.nix { inherit pkgs; };

  # The hidden module's USBGuard settings against NixOS's own.
  kexec-usbguard-check = import ./kexec-tests/usbguard-check.nix { inherit pkgs; };

  # The session marker the hidden module sets (evaluation only).
  kexec-marker-check = import ./kexec-tests/marker-check.nix { inherit pkgs; };

  # The kexec preview's crates define no cargo feature: the nails-init that a
  # test builds is the one the RAM disk runs, with nothing a feature could
  # switch on in one build and off in the other.
  kexec-hygiene =
    let
      crates = [
        "nails-enter"
        "nails-fence"
        "nails-init"
        "nails-kexec"
        "nails-tripwire"
      ];
      featured = lib.filter (crate: (lib.importTOML (root + "/${crate}/Cargo.toml")) ? features) crates;
    in
    pkgs.runCommandLocal "kexec-hygiene" { } ''
      featured='${lib.concatStringsSep " " featured}'
      if [ -n "$featured" ]; then
        echo "these kexec crates define cargo features: $featured" >&2
        exit 1
      fi
      touch "$out"
    '';

  # The release archive, as it ships: the engine and the window's bundle.
  #
  # Neither may carry a test-only hook string (the test-detection env vars,
  # the reboot/systemctl path overrides, the unsafe-ops opt-in, the
  # build-directory heuristic or the backdoor exemption), which compile only
  # under the non-default `test-hooks` feature; the release build never
  # enables it (the `nails-e2e` package carries the hooks on purpose and is
  # not checked here).
  #
  # The engine carries the window's launcher and root helper (the `gui`
  # feature), since the archive carries the window: both are commands of it,
  # not usage errors (exit 2), and neither waits on a closed standard input.
  # Started unprivileged here, `gui` refuses before it starts anything: it
  # needs root, and as root its gate refuses a decoy desktop whose trace test
  # has not passed (ADMITTED_DESKTOPS in nails-cli/src/cli/gui/gate.rs, whose
  # unit tests hold it), so on a build machine it ends with one of those
  # refusals and never with an open window.
  #
  # The archive's window is the bundle beside the engine, where `nails gui`
  # looks for it: gui/bin/session and the rest of nails-gui-bundle, file for
  # file, and the archive's engine is the one the release publishes.
  nails-release-hygiene =
    pkgs.runCommandLocal "nails-release-hygiene"
      {
        nativeBuildInputs = [
          pkgs.gnutar
          pkgs.gzip
          pkgs.jq
        ];
      }
      ''
        set -euo pipefail
        tar -xzf ${nails-release}/nails-*.tar.gz
        dir=$(echo nails-*/)
        dir=''${dir%/}
        cmp ${nails-release}/nails "$dir/nails"
        cmp ${nails}/bin/nails "$dir/nails"
        diff -r ${nails-gui-bundle}/gui "$dir/gui"
        [ -x "$dir/gui/bin/session" ] || { echo "the archive has no gui/bin/session" >&2; exit 1; }

        forbidden='NAILS_TEST_|NAILS_SYSTEMCTL_PATH|NAILS_REBOOT_PATH|NAILS_SYSTEMD_RUN_PATH|NAILS_UNSAFE_REAL_OPS|/target/debug|/target/release|llvm-cov-target|backdoor'
        for file in "$dir/nails" "$dir/gui/bin/session" "$dir/gui/libexec/session"; do
          if LC_ALL=C grep -a -E -q "$forbidden" "$file"; then
            echo "$file contains test-only hook strings:" >&2
            LC_ALL=C grep -a -E -o "$forbidden" "$file" | sort -u >&2 || true
            exit 1
          fi
        done

        for command in "helper --stdio" "gui"; do
          status=0
          # shellcheck disable=SC2086
          timeout 30 "$dir/nails" --no-log-file $command < /dev/null > /dev/null 2>&1 || status=$?
          case "$status" in
            2) echo "the release binary refused '$command' as unknown (exit 2)" >&2; exit 1 ;;
            124) echo "the release binary's '$command' did not end on a closed standard input" >&2; exit 1 ;;
          esac
        done

        status=0
        XDG_CURRENT_DESKTOP=NAILS-UNTESTED timeout 30 "$dir/nails" --json --no-log-file gui \
          < /dev/null > gui.json 2> /dev/null || status=$?
        code=$(jq -r '.error.code // empty' gui.json)
        case "$code" in
          needs_root | desktop_untested | decoy_persistent | no_operator) ;;
          *)
            echo "the release binary's gui on an untested desktop: exit $status, code '$code'" >&2
            cat gui.json >&2
            exit 1
            ;;
        esac
        echo "gui on an untested desktop, unprivileged: refused ($code)"
        touch "$out"
      '';

  # The window's bundle is self-contained and starts as the launcher starts it
  # (nix/gui-bundle/check.nix).
  gui-bundle = import ./gui-bundle/check.nix {
    inherit pkgs;
    bundle = nails-gui-bundle;
    fontsConf = guiFontsConf;
  };

  # The cheap Python gate: the ci/ package's unittest suite, ruff and a
  # non-strict mypy, exactly what `just ci-python` runs locally. It is seconds,
  # not the VM tests. The stand-alone scripts/ are not covered yet; they join
  # once the forensics runners that still fail ruff are removed.
  #
  # The suite also reads the repository data its tooling validates, so the
  # fileset carries those inputs: deny.toml and gui/deny.toml (the
  # advisory-ignore configs), docs/ci.md plus .github/workflows (the
  # workflow-documentation check), the root Cargo.toml (the workspace members
  # the path filters must cover), the justfile (the in-diff mutation lane's
  # plan must list with the cargo-mutants options its shards test with, its
  # shards take their time box, and the kani recipe must judge what Kani
  # reports as its docs say), and the E2E metadata sources the shard
  # planner's tests scan (default.nix, the tests tree and the checked-in
  # weights) and the helper library and batched scenarios the E2E
  # synchronisation lint scans, the distribution tier, whose Nix files say
  # what the path filter of distro-e2e.yml must cover, and the kexec lane's
  # cells, which ci/kexec.py plans from. git is a tool because
  # changes.py shells out to it and its tests (those of distro-e2e.yml's choice
  # of suites too) build throwaway repositories, e2fsprogs and btrfs-progs
  # because the oracle's free-space planting is tested on ext4 and btrfs images
  # it makes and checks, util-linux, sleuthkit and dosfstools because the
  # oracle's choice of how to compare each partition of a disk is tested on GPT
  # disk images it builds, jq because the tests run the script of ci.yml's
  # gate job, which reads the results of the jobs with it, and the oracle's
  # merge of the controls a producer of images planted, and gawk because
  # the row flip of the distribution tier's test-only build that admits a
  # family (nix/distro-tests/lib/admit-row.awk) is tested on the family table
  # itself, nails-platform's family.rs.
  ci-python = lint "ci-python" {
    files = fs.unions [
      # The claims register's test reads the documents and every test it
      # names as a proof, so the whole tree.
      ../.
      ../ci
      ../pyproject.toml
      ../deny.toml
      ../gui/deny.toml
      ../Cargo.toml
      ../setup/Cargo.toml
      ../gui/Cargo.toml
      ../rust-toolchain.toml
      ../justfile
      ../docs/ci.md
      ../.github/workflows
      ./distro-tests
      ./e2e-tests/default.nix
      ./e2e-tests/lib
      ./e2e-tests/tests
      ./e2e-tests/scenarios
      ./e2e-tests/shard-durations.json
      ./kexec-tests/cells.json
      ../nails-platform/src/platform/family.rs
    ];
    tools = [
      python
      pkgs.ruff
      pkgs.mypy
      pkgs.gawk
      pkgs.git
      pkgs.e2fsprogs
      pkgs.btrfs-progs
      pkgs.util-linux
      pkgs.sleuthkit
      pkgs.dosfstools
      pkgs.jq
    ];
    script = ''
      # ruff and mypy write their caches under HOME; the copied source is the
      # only writable tree in the build sandbox.
      export HOME="$PWD"
      python3 -m unittest discover -s ci/tests -t .
      ruff check ci
      mypy ci
    '';
  };

  # The host-side disk-image forensics parser module and its unit tests. These
  # run in the fast lane (no VM, no root) against tool output captured once under
  # fixtures/forensics, so the parsers the VM forensic tests depend on cannot
  # drift unnoticed.
  e2e-disk-forensics = lint "e2e-disk-forensics" {
    files = fs.unions [
      ./e2e-tests/lib/disk_forensics.py
      ./e2e-tests/lib/records.py
      ./e2e-tests/lib/tests
      ./e2e-tests/fixtures/forensics
      ./e2e-tests/fixtures/indicators.json
      ../pyproject.toml
    ];
    tools = [
      python
      pkgs.ruff
      pkgs.mypy
    ];
    script = ''
      export HOME="$PWD"
      python3 -m unittest discover -s nix/e2e-tests/lib/tests -t nix/e2e-tests/lib
      ruff check nix/e2e-tests/lib
      mypy nix/e2e-tests/lib/disk_forensics.py nix/e2e-tests/lib/records.py \
        nix/e2e-tests/lib/tests/test_disk_forensics.py nix/e2e-tests/lib/tests/test_records.py
    '';
  };

  # The in-VM helper package nails_e2e (nix/e2e-tests/py), lint and unit-tested
  # host-side without a VM, the same fast lane as e2e-disk-forensics. The VM
  # tests import the package through the driver's extraPythonPackages; this
  # proves the helpers themselves stay correct, linted and typed on every
  # `nix flake check`, not only when a VM test is assembled.
  e2e-helpers = lint "e2e-helpers" {
    files = fs.unions [
      ./e2e-tests/py
      ../pyproject.toml
    ];
    tools = [
      python
      pkgs.ruff
      pkgs.mypy
      pkgs.bash
    ];
    script = ''
      export HOME="$PWD"
      python3 -m unittest discover -s nix/e2e-tests/py/tests -t nix/e2e-tests/py
      ruff check nix/e2e-tests/py
      MYPYPATH=nix/e2e-tests/py mypy nix/e2e-tests/py/nails_e2e nix/e2e-tests/py/tests
    '';
  };

  # The kexec harness's host-side package (nix/kexec-tests/py): the strict
  # verdict, the window over a run's drives, the attack table, the sweep's
  # judge, the cells, the network cells' wire judge, the tor mode's pinned
  # packet filter (its diff against Tails' file) and the build-time
  # scripts, unit-tested, linted and typed with no VM. It imports the block-write oracle's core from
  # nix/e2e-tests/py, so that package is an input too, read and never
  # changed, and its configuration writer is checked against nails-fence's
  # golden file and its table of crypt parameters taken and refused.
  kexec-helpers = lint "kexec-helpers" {
    files = fs.unions [
      ./kexec-tests/py
      ./kexec-tests/layout.json
      ./kexec-tests/cells.json
      ./e2e-tests/py
      ../nails-fence/tests/fixtures/nails.conf
      ../nails-fence/tests/fixtures/crypt-params.txt
      ../nails-kexec/tests/fixtures/entry.conf
      ../nails-kexec/tests/fixtures/entry-inputs.txt
      ../nails-kexec/src/tails-ferm.conf
      ../nails-kexec/src/tor-ferm.conf
      ../nails-kexec/src/tails-ferm.NOTICE
      ../pyproject.toml
    ];
    tools = [
      python
      pkgs.ruff
      pkgs.mypy
    ];
    script = ''
      export HOME="$PWD"
      PYTHONPATH=nix/e2e-tests/py python3 -m unittest discover \
        -s nix/kexec-tests/py/tests -t nix/kexec-tests/py
      ruff check nix/kexec-tests/py
      MYPYPATH=nix/e2e-tests/py:nix/kexec-tests/py mypy \
        nix/kexec-tests/py/nails_kexec nix/kexec-tests/py/tests
    '';
  };

  # The distribution scenarios' host-side helpers (nix/distro-tests/py), lint
  # and unit-tested without a VM, the same fast lane as e2e-helpers. The smoke
  # and refusal scenarios load distro_checks on the driver; this proves the pure
  # rules they depend on -- the smoke scenario's mount-aware canary uppers,
  # boot-filesystem read-back and overlay feature-option check, its swap and
  # residue-baseline expectations and the btrfs logical scan
  # (btrfs_scan), and the refusal scenario's listings, change comparison and
  # journal search -- stay correct,
  # linted and typed on every `nix flake check`, not only when a distro VM test
  # runs. The probes load probe_facts the same way, for their queries and for the
  # reading of their output into the fixture record, and the committed probe
  # fixtures are checked against that record. The access-time scenarios load
  # access_times to judge the reads, and run atime_walk in the guest. The
  # scenarios that end a hidden session load power_off to follow its power-off
  # with QEMU paused and to boot the kept disk again.
  distro-checks = lint "distro-checks" {
    files = fs.unions [
      ./distro-tests/py
      ./distro-tests/probe
      ../pyproject.toml
    ];
    tools = [
      python
      pkgs.ruff
      pkgs.mypy
    ];
    script = ''
      export HOME="$PWD"
      python3 -m unittest discover -s nix/distro-tests/py/tests -t nix/distro-tests/py
      ruff check nix/distro-tests/py
      MYPYPATH=nix/distro-tests/py mypy \
        nix/distro-tests/py/access_times.py \
        nix/distro-tests/py/arch_gate.py \
        nix/distro-tests/py/atime_walk.py \
        nix/distro-tests/py/btrfs_controls.py \
        nix/distro-tests/py/btrfs_scan.py \
        nix/distro-tests/py/distro_checks.py \
        nix/distro-tests/py/fedora_gate.py \
        nix/distro-tests/py/fedora_rpms.py \
        nix/distro-tests/py/hook_reboot.py \
        nix/distro-tests/py/power_off.py \
        nix/distro-tests/py/probe_facts.py \
        nix/distro-tests/py/selinux_gate.py \
        nix/distro-tests/py/tests/test_access_times.py \
        nix/distro-tests/py/tests/test_arch_gate.py \
        nix/distro-tests/py/tests/test_btrfs_controls.py \
        nix/distro-tests/py/tests/test_btrfs_scan.py \
        nix/distro-tests/py/tests/test_distro_checks.py \
        nix/distro-tests/py/tests/test_fedora_gate.py \
        nix/distro-tests/py/tests/test_fedora_rpms.py \
        nix/distro-tests/py/tests/test_hook_reboot.py \
        nix/distro-tests/py/tests/test_power_off.py \
        nix/distro-tests/py/tests/test_probe_facts.py \
        nix/distro-tests/py/tests/test_selinux_gate.py
    '';
  };

  # Guards the E2E suite against assertions that can never fail (the soft
  # "Note:" branch). It reads only the test files, so it runs in seconds and
  # never builds a VM. The rule it enforces lives in nix/e2e-tests/README.md.
  e2e-soft-assertions = import ./e2e-tests/lint.nix {
    inherit pkgs;
    tests = ./e2e-tests/tests;
    scenarios = ./e2e-tests/scenarios;
  };

  # Validates the checked-in shard weights against the timeouts the test
  # derivations really use. Evaluating the metadata also runs the assertions
  # in nix/e2e-tests/default.nix without building any VM test.
  e2e-shard-weights = lint "e2e-shard-weights" {
    files = fs.unions [
      ../ci
      ./e2e-tests/shard-durations.json
    ];
    tools = [ python ];
    script = ''
      python3 -m ci.e2e check \
        --weights nix/e2e-tests/shard-durations.json \
        --metadata ${e2eMetadataJson}
    '';
  };
}

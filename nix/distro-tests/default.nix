# The portable distribution suites.
#
# Maps the smoke scenario over the enabled entries of the image table
# (images.nix), so every enabled entry becomes one buildable VM test plus one
# metadata record. An entry with `enabled = false` is still a full entry the
# `distro-images` check evaluates and the next package can boot, but it stays
# out of the smoke set and the CI matrix, so staging a distribution changes
# nothing that runs today; enabling it is a single flip in images.json. Debian
# 13 runs the Nix scenario among its smokes, and Debian 13 and both Ubuntu
# images the unattended-upgrades scenario. Beside the smokes are the host
# drivers: the records scenarios, the access-time scenarios, the refusals of the
# families the family table does not admit, the probes, the drivers of the
# admission gates of Fedora and Arch and the oracle images. An image staged for
# its family's admission also runs its smoke and records scenarios, with a
# test-only build that admits the family, when a run asks for them.
{
  self,
  pkgs,
  nix-vm-test,
}:
let
  inherit (pkgs) lib;

  images = import ./images.nix { inherit pkgs; };
  enabledImages = lib.filterAttrs (_: entry: entry.enabled) images;

  distroVm = import ./lib/distro-vm.nix { inherit pkgs nix-vm-test; };
  makeSmoke = import ./tests/smoke.nix { inherit self pkgs nix-vm-test; };
  admitted = import ./lib/admitted.nix { inherit self; };
  makeNixTrace = import ./tests/nix-trace.nix { inherit self pkgs nix-vm-test; };
  makeAptShutdown = import ./tests/apt-shutdown.nix { inherit self pkgs nix-vm-test; };

  # Distribution boot plus repeated disk-image conversions make a distro VM
  # slower than a single-boot NixOS test; this leaves margin on a shared runner.
  smokeTimeout = 2400;

  # distro name -> its smoke test derivation, keyed "<distro>-smoke".
  scenarioName = name: "${name}-smoke";

  tests = lib.mapAttrs' (
    name: entry: lib.nameValuePair (scenarioName name) (makeSmoke name entry)
  ) enabledImages;

  # The Nix scenario, keyed "<distro>-nix-trace": Nix installed inside a
  # hidden session leaves no trace on the decoy, and Nix installed on the decoy
  # is named by the check and found on its disk (tests/nix-trace.nix). One
  # Debian image runs it, beside its smoke, in the same CI matrix.
  nixTraceDistros = lib.filter (name: enabledImages ? ${name}) [ "debian-13" ];
  nixTraceName = name: "${name}-nix-trace";
  # Three images of the decoy and two installs of Nix next to one session.
  nixTraceTimeout = 2700;
  nixTraces = lib.listToAttrs (
    map (
      name: lib.nameValuePair (nixTraceName name) (makeNixTrace name enabledImages.${name})
    ) nixTraceDistros
  );

  # The unattended-upgrades scenario, keyed "<distro>-apt-shutdown"
  # (tests/apt-shutdown.nix): check and activate refuse during a held daily
  # unattended-upgrade run and while apt-daily.service runs before its
  # download takes the lock, each with a plain soft-reboot as the control;
  # check and activate refuse with InstallOnShutdown on, and check with the
  # line deleted after the helper read it and with a file apt refuses while
  # the helper holds the setting on, each with an activation under the
  # override as the control; and check only warns of a helper stopped but
  # enabled, and of one without python3-gi. The images with
  # unattended-upgrades run it, beside their smokes, in the same CI matrix.
  aptShutdownDistros = lib.filter (name: enabledImages ? ${name}) [
    "debian-13"
    "ubuntu-24.04"
    "ubuntu-26.04"
  ];
  aptShutdownName = name: "${name}-apt-shutdown";
  # One disk, a plain soft-reboot during each held run, then four sessions,
  # each entered by a soft-reboot and ended by a power-off and a cold boot of
  # the same disk, and waits of up to ten minutes for each daily run to reach
  # its hold and five for it to end.
  aptShutdownTimeout = 2700;
  aptShutdowns = lib.listToAttrs (
    map (
      name: lib.nameValuePair (aptShutdownName name) (makeAptShutdown name enabledImages.${name})
    ) aptShutdownDistros
  );

  # The login- and boot-record regression scenarios, keyed "<distro>-records".
  # They are host drivers (nix-vm-test `driver`), which a CI job builds and
  # runs on its runner, so the metadata lists them apart from the smokes, for
  # the records suite of distro-e2e.yml.
  recordsSet = import ./records.nix { inherit self pkgs nix-vm-test; };
  recordsName = name: "${name}-records";
  records = lib.mapAttrs' (name: drv: lib.nameValuePair (recordsName name) drv) recordsSet.drivers;

  # The images staged for their family's admission: the scenarios that
  # admission needs and that run before the commit that admits the family,
  # each with a test-only build of nails that admits it (lib/admitted.nix).
  # An image's smoke is keyed "<image>-staged-smoke" and its login- and
  # boot-record scenario "<image>-staged-records"; both run in the Nix build
  # sandbox, as the smokes do, and only in the staged suite of distro-e2e.yml,
  # which only a dispatch runs: never the nightly, a pull request or the
  # matrix of the admitted families. The commit that admits a family takes its
  # image out of this list, enables it in images.json, which puts its smoke in
  # the smoke suite and makes oracle-images.nix run the release binary on it,
  # and moves its records scenario to records.nix. Each staged image names how
  # its records scenario reads its login records.
  stagedRecords = {
    # Classic wtmp on systemd 262, which resets the start time across a
    # soft-reboot, and lastlog2 through PAM's login stack.
    arch-boxes = {
      assertKind = "classic-wtmp-reset";
      login = true;
    };
  };
  stagedImages = builtins.attrNames stagedRecords;
  stagedScenarios = lib.listToAttrs (
    lib.concatMap (
      name:
      let
        entry = images.${name};
        nails = admitted entry.osId;
      in
      [
        (lib.nameValuePair "${name}-staged-smoke" (
          import ./tests/smoke.nix {
            inherit
              self
              pkgs
              nix-vm-test
              nails
              ;
          } name entry
        ))
        (lib.nameValuePair "${name}-staged-records" (
          import ./tests/session-records.nix { inherit self pkgs nix-vm-test; } (
            {
              inherit entry nails;
              target = "sandboxed";
            }
            // stagedRecords.${name}
          )
        ))
      ]
    ) stagedImages
  );
  # Staged scenario name ("<image>-smoke", "<image>-records") -> its
  # attribute, and the seconds each gets.
  stagedTable = lib.listToAttrs (
    lib.concatMap (name: [
      (lib.nameValuePair "${name}-smoke" "${name}-staged-smoke")
      (lib.nameValuePair "${name}-records" "${name}-staged-records")
    ]) stagedImages
  );
  stagedTimeouts = lib.listToAttrs (
    lib.concatMap (name: [
      (lib.nameValuePair "${name}-staged-smoke" smokeTimeout)
      (lib.nameValuePair "${name}-staged-records" recordsSet.timeout)
    ]) stagedImages
  );
  # The access-time scenarios, keyed "<image>-access-times": host drivers as
  # well, which the records suite runs beside the record scenarios
  # (access-times.nix).
  accessTimesSet = import ./access-times.nix { inherit self pkgs nix-vm-test; };
  accessTimesName = name: "${name}-access-times";
  accessTimes = lib.mapAttrs' (
    name: drv: lib.nameValuePair (accessTimesName name) drv
  ) accessTimesSet.drivers;

  # Fact-capture probes of Arch, which the smoke suite does not run yet, and of
  # Fedora, whose admission rests on them, keyed "<name>-probe".
  # Like the records scenarios they are host drivers. The metadata lists the
  # ones whose image is pinned, for a dispatch of distro-e2e.yml that runs the
  # probes.
  probeSet = import ./probe.nix { inherit pkgs nix-vm-test; };
  probeName = name: "${name}-probe";
  probes = lib.mapAttrs' (name: drv: lib.nameValuePair (probeName name) drv) probeSet.drivers;

  # The refusal of those same families, keyed "<name>-refusal": host drivers
  # too. The metadata lists the ones whose image is pinned, for the refusal
  # suite of distro-e2e.yml.
  refusalSet = import ./refusal.nix { inherit self pkgs nix-vm-test; };
  refusalName = name: "${name}-refusal";
  refusals = lib.mapAttrs' (name: drv: lib.nameValuePair (refusalName name) drv) refusalSet.drivers;

  # The drivers of Fedora's admission gate, keyed by their own names
  # ("fedora-44-rpms"): host drivers too, run by the staged suite of
  # distro-e2e.yml, which only a dispatch selects.
  gateSet = import ./fedora-gate.nix { inherit self pkgs nix-vm-test; };
  # The drivers of Arch's admission gate ("arch-boxes-gate"), the same kind.
  archGateSet = import ./arch-gate.nix { inherit self pkgs nix-vm-test; };
  # The power-off hook's reboot cells ("fedora-45-hook-reboot"): nails-init
  # as the shutdown hook on each stock image, where `systemctl reboot` must
  # power off. Host drivers of the staged suite too.
  hookSet = import ./power-off-hook.nix { inherit self pkgs nix-vm-test; };

  # The real btrfs decoy images of the forensic oracle, keyed
  # "<name>-oracle-images": a host driver too, run by the oracle real-image
  # nightly and kept out of the metadata.
  oracleImages = import ./oracle-images.nix { inherit self pkgs nix-vm-test; };

  distros = builtins.attrNames enabledImages;

  # The timeout of every driver of one driver suite that a run can boot, keyed
  # by the driver's attribute.
  driverTimeouts =
    set: name: lib.listToAttrs (map (driver: lib.nameValuePair (name driver) set.timeout) set.runnable);

  metadata = {
    inherit distros;
    scenarios = lib.listToAttrs (
      map (
        name:
        lib.nameValuePair name (
          [ (scenarioName name) ]
          ++ lib.optional (builtins.elem name nixTraceDistros) (nixTraceName name)
          ++ lib.optional (builtins.elem name aptShutdownDistros) (aptShutdownName name)
        )
      ) distros
    );
    timeouts =
      lib.listToAttrs (map (name: lib.nameValuePair (scenarioName name) smokeTimeout) distros)
      // lib.listToAttrs (
        map (name: lib.nameValuePair (nixTraceName name) nixTraceTimeout) nixTraceDistros
      )
      // lib.listToAttrs (
        map (name: lib.nameValuePair (aptShutdownName name) aptShutdownTimeout) aptShutdownDistros
      )
      // driverTimeouts probeSet probeName
      // driverTimeouts recordsSet recordsName
      // driverTimeouts accessTimesSet accessTimesName
      // driverTimeouts refusalSet refusalName
      // stagedTimeouts
      // gateSet.timeouts
      // archGateSet.timeouts
      // hookSet.timeouts;
    # Probe name -> its attribute, for every probe a run can boot.
    probes = lib.genAttrs probeSet.runnable probeName;
    # Distribution -> its records scenario's attribute, and each access-time
    # scenario's name -> its attribute (the same name).
    records =
      lib.genAttrs recordsSet.runnable recordsName
      // lib.genAttrs (map accessTimesName accessTimesSet.runnable) lib.id;
    # Image name -> its refusal's attribute, for every refusal a run can boot.
    refusals = lib.genAttrs refusalSet.runnable refusalName;
    # Staged scenario name -> its attribute (stagedImages).
    staged = stagedTable;
    # Staged driver name -> its attribute (the same name), for every driver of
    # the admission gates of Fedora and Arch and every hook reboot cell a run
    # can boot: host drivers of the staged suite.
    stagedDrivers = lib.genAttrs (gateSet.runnable ++ archGateSet.runnable ++ hookSet.runnable) lib.id;
  };

  # Every entry reduced to the derivation path of a minimal VM test, so the
  # `distro-images` check can force the whole table -- fetch, prepare and build,
  # for the disabled entries too -- through evaluation without building a VM.
  # A pinned Debian or Ubuntu entry resolves straight to its nix-vm-test
  # derivation; a Fedora or Arch entry resolves through the fetchurl-and-prepare
  # seam; an unpinned entry resolves to the "unavailable" placeholder.
  probeScript = "vm.wait_for_unit('multi-user.target')\n";
  imageProbes = lib.mapAttrs (
    _: entry:
    # The drvPath forces the whole seam (fetch, prepare, build) through
    # evaluation, which is the proof; discarding its string context keeps the
    # VM test from becoming a build dependency, so the check stays eval-only and
    # never tries to build a VM (or fetch a not-yet-pinned image).
    builtins.unsafeDiscardStringContext
      (distroVm.buildVmTest {
        inherit entry;
        testScript = probeScript;
        memorySize = entry.memory;
      }).drvPath
  ) images;
in
tests
// nixTraces
// aptShutdowns
// records
// accessTimes
// probes
// refusals
// stagedScenarios
// gateSet.drivers
// archGateSet.drivers
// hookSet.drivers
// oracleImages
// {
  _metadata = metadata;
  # Plain data the `distro-images` check serialises to force evaluation of the
  # whole table and of every entry's image seam. Not read by the CI planner.
  _images = {
    table = images;
    probes = imageProbes;
  };
}

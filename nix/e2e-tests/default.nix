{
  self,
  pkgs,
  nixpkgs,
}:

let
  inherit (pkgs) lib;
  testsRoot = ./tests;

  # Shared node for specs that need nothing beyond the standard decoy VM and the
  # nails binary. A spec that declares no `nodes` gets this node as `machine`,
  # optionally parameterised through a top-level `baseNode` attribute (for
  # example `baseNode = { python3 = true; }`). A spec with its own `nodes` is
  # left untouched.
  baseNode = import ./lib/base-node.nix { inherit self pkgs; };

  applyBaseNode =
    spec:
    let
      stripped = builtins.removeAttrs spec [
        "baseNode"
        "replaces"
      ];
    in
    if spec ? nodes then
      stripped
    else
      stripped // { nodes.machine = baseNode.mkNode (spec.baseNode or { }); };

  # The in-VM helpers every testScript can import (run_command_capture and
  # install_nixos_rebuild_wrapper), as one importable package instead of the
  # hand-escaped copies that used to live inside each test's Nix strings. It is
  # built against the driver's own Python package set (the `ps` the driver
  # passes to extraPythonPackages below), so the interpreter stays in step.
  nailsE2eHelpers =
    ps:
    ps.buildPythonPackage {
      # The project name in py/pyproject.toml: the build checks that the
      # installed metadata carries this name and version.
      pname = "nails-e2e";
      version = "0";
      src = ./py;
      pyproject = true;
      build-system = [ ps.setuptools ];
      doCheck = false;
    };

  collectTestFiles =
    dir:
    let
      entries = builtins.readDir dir;
    in
    lib.concatMap (
      name:
      let
        path = dir + "/${name}";
        kind = entries.${name};
      in
      if kind == "directory" then
        collectTestFiles path
      else if kind == "regular" && lib.hasSuffix ".nix" name then
        [ path ]
      else
        [ ]
    ) (builtins.attrNames entries);

  # Research spikes (tests/research/, tag `research`) are buildable as
  # `e2e.<name>` and through the `research` link farm, but they are not leaf
  # tests: they stay out of `all`, every tag group, the CI shards and
  # `--affected`, and need no shard weight. The tag and the directory must
  # agree, because the shard planner's host-side tests skip the directory
  # without evaluating any Nix.
  researchTag = "research";
  researchDir = toString testsRoot + "/research/";

  # Soak tests (tests/soak/, tag `soak`) are the same kind of non-leaf target:
  # buildable as `e2e.<name>` and through the `soak` link farm, but out of
  # `all`, the tag groups, the CI shards and `--affected`. They run for hours in
  # their own weekly lane, so the nightly must never pick them up.
  soakTag = "soak";
  soakDir = toString testsRoot + "/soak/";

  # Media tests (tests/media/, tag `media`) make the README's screenshots: the
  # same kind of non-leaf target, out of `all`, the tag groups, the CI shards
  # and `--affected`. They run on demand only (the E2E workflow's `media`
  # input), and their deliverable is the screenshots, not a verdict alone.
  mediaTag = "media";
  mediaDir = toString testsRoot + "/media/";

  rawSpecPairs = map (path: {
    inherit path;
    spec = import path { inherit self pkgs nixpkgs; };
  }) (collectTestFiles testsRoot);
  rawSpecs = map (pair: pair.spec) rawSpecPairs;
  rawNames = map (spec: spec.name) rawSpecs;

  isResearch = spec: lib.elem researchTag (spec.meta.tags or [ ]);
  isSoak = spec: lib.elem soakTag (spec.meta.tags or [ ]);
  isMedia = spec: lib.elem mediaTag (spec.meta.tags or [ ]);

  _assertResearchLayout = lib.all (
    pair:
    let
      inResearchDir = lib.hasPrefix researchDir (toString pair.path);
    in
    lib.assertMsg (inResearchDir == isResearch pair.spec)
      "E2E test ${pair.spec.name}: the `${researchTag}` tag and the tests/research/ directory must go together"
  ) rawSpecPairs;

  _assertSoakLayout = lib.all (
    pair:
    let
      inSoakDir = lib.hasPrefix soakDir (toString pair.path);
    in
    lib.assertMsg (
      inSoakDir == isSoak pair.spec
    ) "E2E test ${pair.spec.name}: the `${soakTag}` tag and the tests/soak/ directory must go together"
  ) rawSpecPairs;

  _assertMediaLayout = lib.all (
    pair:
    let
      inMediaDir = lib.hasPrefix mediaDir (toString pair.path);
    in
    lib.assertMsg (inMediaDir == isMedia pair.spec)
      "E2E test ${pair.spec.name}: the `${mediaTag}` tag and the tests/media/ directory must go together"
  ) rawSpecPairs;

  _assertUniqueNames =
    if builtins.length rawNames == builtins.length (lib.unique rawNames) then
      true
    else
      throw "Duplicate E2E test name detected under nix/e2e-tests/tests";

  # A test that runs several former tests as scenarios of one VM boot (see
  # lib/batch.nix) lists their names in a top-level `replaces`. Each old name
  # stays an alias of the merged test: `e2e.<old>` builds it, the runner and
  # `ci.e2e resolve` accept the old name, and the `ci` group keeps a merged
  # member. An alias never names a live test or group, and belongs to one test.
  aliasPairs = lib.concatMap (
    spec:
    map (old: {
      name = old;
      value = spec.name;
    }) (spec.replaces or [ ])
  ) rawSpecs;
  aliases = builtins.listToAttrs aliasPairs;
  aliasNames = map (pair: pair.name) aliasPairs;

  _assertAliases =
    lib.assertMsg (
      builtins.length aliasNames == builtins.length (lib.unique aliasNames)
    ) "An E2E alias (`replaces`) is claimed by more than one test"
    &&
      lib.assertMsg (lib.intersectLists aliasNames rawNames == [ ])
        "E2E aliases must not name a live test: ${lib.concatStringsSep ", " (lib.intersectLists aliasNames rawNames)}";

  # The driver's default globalTimeout is one hour, so a hung test held its
  # shard for an hour and the hang was then recorded as a shard weight. A test
  # that legitimately needs longer sets a top-level `globalTimeout` next to its
  # `name`, with a comment giving its measured runtime. Shard weights must stay
  # at or below half of the effective timeout; see "Timeouts and shard weights"
  # in README.md.
  defaultGlobalTimeout = 900;

  # A test that never boots a VM used to pass silently: a mis-indented Nix `''`
  # block folds the Python body into the last interpolated helper string, so
  # `machine.start()` ends up inside a string literal and never runs. Wrapping
  # every test's script with a start tracker and a closing assert turns that
  # into a build failure. The tracker monkeypatches each machine's `start()`
  # (so `start()`, `start_all()` and any lazy auto-start all trip it) and the
  # assert runs last even for scripts that end in `crash()` or `shutdown()`,
  # because it only reads a Python global.
  #
  # The same loop makes every machine reuse its erofs Nix store image across
  # restarts (nails_e2e.store_image): a useNixStoreImage VM otherwise packs its
  # whole closure again on every start, which cost the forensic tests about 80 s
  # per power cycle. Machines without a store image are left unchanged.
  #
  # It also installs the block-write oracle on every machine
  # (nails_e2e.blockwrites): QEMU counts the writes to the decoy disk from the
  # trigger of a switch into the hidden root until the session ends, and the
  # closing step reports them with its verdicts (report mode: it fails no
  # test).
  vmStartedPrelude = ''
    from nails_e2e import blockwrites as _nails_blockwrites
    from nails_e2e.store_image import cache_store_image as _nails_cache_store_image

    _NAILS_ORACLE_TOOLS = {
        "qemu_img": "${pkgs.qemu_test}/bin/qemu-img",
        "debugfs": "${pkgs.e2fsprogs}/bin/debugfs",
        "sfdisk": "${pkgs.util-linux}/bin/sfdisk",
    }

    _nails_vm_started = False


    def _nails_track_start(_nails_machine):
        _nails_original_start = _nails_machine.start

        def _nails_wrapped_start(*args, **kwargs):
            global _nails_vm_started
            _nails_vm_started = True
            return _nails_original_start(*args, **kwargs)

        _nails_machine.start = _nails_wrapped_start


    for _nails_machine in machines:
        _nails_track_start(_nails_machine)
        _nails_cache_store_image(_nails_machine)
        _nails_blockwrites.install(_nails_machine, _NAILS_ORACLE_TOOLS)
  '';

  vmStartedAssert = ''
    assert _nails_vm_started, "testScript never started a VM"
    _nails_blockwrites.finish(machines)
  '';

  # The wrapper keeps the original's formal arguments: the test framework
  # passes `nodes` only to a testScript that asks for it.
  wrapTestScript =
    original:
    lib.setFunctionArgs (
      args:
      let
        body = if builtins.isFunction original then original args else original;
      in
      vmStartedPrelude + "\n" + body + "\n" + vmStartedAssert
    ) (if builtins.isFunction original then lib.functionArgs original else { });

  # The assertions live here rather than in the test derivation so that
  # evaluating the metadata (which the shard planner consumes) enforces them.
  effectiveTimeout =
    spec:
    let
      seconds = spec.globalTimeout or defaultGlobalTimeout;
    in
    assert lib.assertMsg (
      !((spec.meta or { }) ? timeout)
    ) "E2E test ${spec.name}: set globalTimeout; meta.timeout is derived from it";
    assert lib.assertMsg (
      builtins.isInt seconds && seconds > 0
    ) "E2E test ${spec.name}: globalTimeout must be a positive integer number of seconds";
    seconds;

  tests = builtins.listToAttrs (
    map (
      rawSpec:
      let
        spec = applyBaseNode rawSpec;
      in
      lib.nameValuePair spec.name (
        pkgs.testers.runNixOSTest (
          spec
          // {
            testScript = wrapTestScript spec.testScript;
            globalTimeout = effectiveTimeout spec;
            # Expose nails_e2e to every test's driver, preserving any packages a
            # test already asks for.
            extraPythonPackages =
              ps:
              (lib.optionals (spec ? extraPythonPackages) (spec.extraPythonPackages ps))
              ++ [ (nailsE2eHelpers ps) ];
            # meta.timeout bounds the whole derivation for an outer builder.
            # Keeping it a minute above the driver's own deadline lets the
            # driver report the timeout and release the VMs itself.
            meta = builtins.removeAttrs (spec.meta or { }) [ "tags" ] // {
              timeout = effectiveTimeout spec + 60;
            };
          }
        )
      )
    ) rawSpecs
  );

  leafSpecs = lib.filter (spec: !isResearch spec && !isSoak spec && !isMedia spec) rawSpecs;
  researchNames = map (spec: spec.name) (lib.filter isResearch rawSpecs);
  soakNames = map (spec: spec.name) (lib.filter isSoak rawSpecs);
  mediaNames = map (spec: spec.name) (lib.filter isMedia rawSpecs);

  metadata = builtins.listToAttrs (
    map (
      spec:
      lib.nameValuePair spec.name {
        tags = if spec ? meta && spec.meta ? tags then spec.meta.tags else [ ];
        timeout = effectiveTimeout spec;
      }
    ) leafSpecs
  );

  testNames = builtins.attrNames (removeAttrs tests (researchNames ++ soakNames ++ mediaNames));

  linkFarmForNames =
    groupName: names:
    pkgs.linkFarm "e2e-${groupName}" (
      map (name: {
        inherit name;
        path = tests.${name};
      }) names
    );

  namesWithTag = tag: lib.filter (name: lib.elem tag (metadata.${name}.tags or [ ])) testNames;

  # Members are resolved through the aliases, so a merged smoke test stays in
  # the PR lane under its new name.
  resolveAlias = name: aliases.${name} or name;

  ciNames = lib.unique (
    lib.filter (name: builtins.elem name testNames) (
      map resolveAlias [
        "session-lifecycle"
        "smoke-verify-config" # verify, config-handling
        "session-emergency"
        "forensic-clean"
        "preflight-checks" # preflight-nixos-build-target and three more
        "session-interrupted-entry"
        "session-fstab-policy"
        "session-decoy-mount-table" # a session and its power-off with a store on the root disk
      ]
    )
  );

  groupMembers = {
    smoke = namesWithTag "smoke";
    config = namesWithTag "config";
    forensic = namesWithTag "forensic";
    lifecycle = namesWithTag "lifecycle";
    init = namesWithTag "init";
    security = namesWithTag "security";
    performance = namesWithTag "performance";
    # Tests that record what software outside NAILS does. They are leaf
    # tests like any other, in `all`, but the affected selection of a pull
    # request leaves them out (see e2e.yml): they run on pushes, nightly and
    # with the `full-e2e` label.
    heavy = namesWithTag "heavy";
    preflight = namesWithTag "preflight";
    nixos = namesWithTag "nixos";
    session = namesWithTag "session";
    shell = namesWithTag "shell";
    notification = namesWithTag "notification";
    overlay = namesWithTag "overlay";
    state = namesWithTag "state";
    contract = namesWithTag "contract";
    faults = namesWithTag "faults";
    ci = ciNames;
    all = testNames;
  };

  groups = lib.mapAttrs linkFarmForNames groupMembers // {
    ${researchTag} = linkFarmForNames researchTag researchNames;
    ${soakTag} = linkFarmForNames soakTag soakNames;
    ${mediaTag} = linkFarmForNames mediaTag mediaNames;
  };

  # Tests and groups share one attribute set, and the runner resolves a name
  # as a test before a group, so a shared name would hide one of them.
  shadowedGroups = lib.intersectLists (rawNames ++ aliasNames) (builtins.attrNames groups);
  _assertNoShadowedGroups =
    lib.assertMsg (shadowedGroups == [ ])
      "E2E test and alias names must differ from group names: ${lib.concatStringsSep ", " shadowedGroups}";

  aliasTests = lib.mapAttrs (_: target: tests.${target}) aliases;
in
builtins.seq _assertUniqueNames (
  builtins.seq _assertResearchLayout (
    builtins.seq _assertSoakLayout (
      builtins.seq _assertMediaLayout (
        builtins.seq _assertAliases (
          builtins.seq _assertNoShadowedGroups (
            tests
            // aliasTests
            // groups
            // {
              _groups = groupMembers;
              _meta = metadata;
              _testNames = testNames;
              _aliases = aliases;
              _researchTargets = researchNames ++ [ researchTag ];
              _soakTargets = soakNames ++ [ soakTag ];
              _mediaTargets = mediaNames ++ [ mediaTag ];
            }
          )
        )
      )
    )
  )
)

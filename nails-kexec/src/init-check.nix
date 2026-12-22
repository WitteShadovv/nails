# The check `nails-kexec init` runs on the evaluated configuration (the
# operator's, extended with hidden-module.nix and init-passwords.nix).
# `optionsOn`: one line per setting that is on or differs from the module's,
# then a last line `end`. Read from the evaluated result, whatever priority
# set it. `accounts`: the accounts that get a password of their own, one per
# line: root, every normal user, and every user with a password set in any
# way, so that no password of the decoy's configuration carries over.
# `jobs` (read on the operator's own configuration): the jobs that would run
# on their own, one per line, `timer <name>`, `user-timer <name>` or
# `daemon <cron|fcron|atd>`; `jobsList` the timers' names for init-jobs.nix.
configuration:
let
  inherit (configuration) config options;
  inherit (configuration.pkgs) lib;
  # Every boot loader the configuration knows, a new one too. A removed
  # loader's option throws when read, and no configuration can turn it on;
  # an `enable` that cannot be read counts as on.
  tried = value: builtins.tryEval value;
  isLoader =
    _: value:
    let
      t = tried (builtins.isAttrs value && value ? enable);
    in
    t.success && t.value;
  isOn =
    value:
    let
      t = tried (value.enable == true);
    in
    !t.success || t.value;
  loaders = lib.filterAttrs isLoader config.boot.loader;
  root = config.fileSystems."/";
  users = config.users.users;
  passwordSet =
    user:
    user.hashedPassword != null
    || user.password != null
    || user.hashedPasswordFile != null
    || user.initialPassword != null
    || user.initialHashedPassword != null;
  accounts = builtins.filter (
    name: name == "root" || users.${name}.isNormalUser || passwordSet users.${name}
  ) (builtins.attrNames users);
  enabled = attrs: builtins.attrNames (lib.filterAttrs (_: unit: unit.enable) attrs);
  jobsList = {
    timers = enabled config.systemd.timers;
    userTimers = enabled config.systemd.user.timers;
  };
  # Every timer unit the system would have, however it came there: one
  # `systemd.timers` names and init turned off, forced back on through its
  # unit, too. Each one enabled refuses, by name.
  timerUnits = units: builtins.filter (lib.hasSuffix ".timer") (enabled units);
  rawTimers =
    map (name: "systemd.units: ${name}") (timerUnits config.systemd.units)
    ++ map (name: "systemd.user.units: ${name}") (timerUnits config.systemd.user.units);
  daemons = builtins.filter (name: config.services.${name}.enable) [
    "cron"
    "fcron"
    "atd"
  ];
  # Each account's password is init's file alone.
  ownPassword =
    name:
    let
      user = users.${name};
    in
    user.hashedPasswordFile == "/etc/nails/passwords/${name}"
    && user.hashedPassword == null
    && user.password == null
    && user.initialPassword == null
    && user.initialHashedPassword == null;
  wrong =
    lib.mapAttrs' (name: value: lib.nameValuePair "boot.loader.${name}.enable" (isOn value)) loaders
    // {
      "boot.initrd.enable" = config.boot.initrd.enable;
      "system.etc.overlay.enable" = config.system.etc.overlay.enable;
      "system.nixos-init.enable" = config.system.nixos-init.enable;
      # The volume's root alone, exactly as the module sets it.
      "fileSystems" =
        builtins.attrNames config.fileSystems != [ "/" ]
        || root.device != "/dev/mapper/nails-root"
        || root.fsType != "ext4"
        # NixOS adds x-initrd.mount to the root's options itself.
        || lib.subtractLists [ "x-initrd.mount" ] root.options != [ "nodiscard" ]
        || root.autoResize
        || root.autoFormat
        || root.depends != [ ]
        || root.encrypted.enable;
      "swapDevices" = config.swapDevices != [ ];
      "specialisation" = config.specialisation != { };
      "system.build.installBootLoader" =
        "${config.system.build.installBootLoader}"
        != "${(options.system.build.type.getSubOptions [ ]).installBootLoader.default}";
      "systemd.shutdown" =
        builtins.attrNames config.systemd.shutdown != [ "nails-power-off" ]
        || "${config.systemd.shutdown.nails-power-off}" != "/usr/local/sbin/nails-init";
      "systemd.user.units.timers.target" = config.systemd.user.units."timers.target".enable;
      "users.users.<name>.hashedPasswordFile" = !(builtins.all ownPassword accounts);
      "services.upower" =
        let
          up = config.services.upower;
        in
        up.enable
        && (
          up.criticalPowerAction != "PowerOff"
          || !up.usePercentageForPolicy
          || up.percentageLow != 20
          || up.percentageCritical != 10
          || up.percentageAction != 5
        );
      "systemd.timers" = jobsList.timers != [ ];
      "systemd.user.timers" = jobsList.userTimers != [ ];
      # The listener of the chord and the lid, started, never stopped by a
      # shutdown, and powering off on any end of its own.
      "systemd.services.nails-endings" =
        let
          unit = config.systemd.services.nails-endings;
        in
        !unit.enable
        || unit.serviceConfig.ExecStart != "/usr/local/sbin/nails-kexec listen"
        || !(builtins.elem "multi-user.target" unit.wantedBy)
        || (unit.unitConfig.FailureAction or null) != "poweroff-force"
        || (unit.unitConfig.SuccessAction or null) != "poweroff-force"
        || (unit.unitConfig.DefaultDependencies or true) != false;
    }
    // lib.genAttrs (map (name: "services.${name}.enable") daemons) (_: true)
    // lib.genAttrs rawTimers (_: true);
in
{
  optionsOn =
    lib.concatMapStrings (name: name + "\n") (builtins.attrNames (lib.filterAttrs (_: on: on) wrong))
    + "end\n";
  accounts = lib.concatMapStrings (name: name + "\n") accounts;
  inherit jobsList;
  jobs = lib.concatMapStrings (line: line + "\n") (
    map (name: "timer ${name}") jobsList.timers
    ++ map (name: "user-timer ${name}") jobsList.userTimers
    ++ map (name: "daemon ${name}") daemons
  );
}

# The check `nails-kexec init` runs on the evaluated configuration (the
# operator's, extended with hidden-module.nix): one line per setting that is
# on or differs from the module's, then a last line `end`. Read from the
# evaluated result, whatever priority set it.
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
    };
in
lib.concatMapStrings (name: name + "\n") (builtins.attrNames (lib.filterAttrs (_: on: on) wrong))
+ "end\n"

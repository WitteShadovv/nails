# The check `nails-kexec init` runs on the evaluated configuration (the
# operator's, extended with hidden-module.nix and tor-module.nix), with the
# volume's `settings` (settings.nix): one line per setting that is on or
# differs from the modules', then a last line `end`. Read from the evaluated
# result, whatever priority set it.
configuration: settings:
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
      # The mode the settings ask for, whatever the configuration sets.
      "nails.network" = config.nails.network != settings.network;
    }
    // lib.optionalAttrs (config.nails.network == "tor") tor;
  # The network mode's rows, read only with the mode on: the packet filter
  # loads Tails' rules before the network, a failed load powers off and
  # nothing unloads them; no other firewall or resolver; no container
  # engine, hypervisor, bridge or forwarding; tor's three ports where the
  # rules send the traffic.
  ferm = config.systemd.services.ferm;
  service = ferm.serviceConfig;
  stops = lib.filterAttrs (
    name: _:
    builtins.elem name [
      "ExecStop"
      "ExecStopPost"
    ]
  ) service;
  # Whether the option at `path` is on; one this NixOS does not have is off,
  # one that cannot be read is on.
  optOn =
    path:
    let
      t = tried (lib.attrByPath path false config == true);
    in
    !t.success || t.value;
  # Forwarding the packet filter does not judge: container engines and
  # hypervisors put their own ACCEPT rows in FORWARD or bridge guests past
  # the tables, so their traffic would leave in clear.
  guests = [
    [
      "virtualisation"
      "docker"
      "enable"
    ]
    [
      "virtualisation"
      "podman"
      "enable"
    ]
    [
      "virtualisation"
      "libvirtd"
      "enable"
    ]
    [
      "virtualisation"
      "incus"
      "enable"
    ]
    [
      "virtualisation"
      "lxd"
      "enable"
    ]
    [
      "virtualisation"
      "lxc"
      "enable"
    ]
    [
      "virtualisation"
      "virtualbox"
      "host"
      "enable"
    ]
    [
      "virtualisation"
      "waydroid"
      "enable"
    ]
  ];
  sysctl = config.boot.kernel.sysctl;
  forwards =
    name:
    let
      t = tried (
        builtins.elem (sysctl.${name} or 0) [
          true
          1
          "1"
        ]
      );
    in
    !t.success || t.value;
  # A port list of one entry, on the loopback address at `port`.
  onlyAt =
    port: list:
    let
      t = tried (
        builtins.length list == 1
        && builtins.isAttrs (builtins.head list)
        && ((builtins.head list).addr or null) == "127.0.0.1"
        && ((builtins.head list).port or null) == port
      );
    in
    t.success && t.value;
  tor = {
    "services.ferm" =
      !config.services.ferm.enable || config.services.ferm.config != builtins.readFile ./tor-ferm.conf;
    "systemd.services.ferm.enable" = !ferm.enable;
    "systemd.services.ferm.serviceConfig.ExecStart" =
      !(lib.hasInfix "/bin/ferm " (toString (service.ExecStart or "")));
    "systemd.services.ferm.serviceConfig.ExecStop" = lib.any (v: v != [ ] && v != "") (
      builtins.attrValues stops
    );
    "systemd.services.ferm.unitConfig.FailureAction" =
      (ferm.unitConfig.FailureAction or null) != "poweroff";
    # Before basic.target without default dependencies, required by it and
    # by network-pre.target: no unit with default dependencies starts
    # before the rules.
    "systemd.services.ferm.unitConfig.DefaultDependencies" =
      (ferm.unitConfig.DefaultDependencies or true) != false;
    "systemd.services.ferm.before" =
      !(lib.all (t: builtins.elem t ferm.before) [
        "basic.target"
        "network-pre.target"
      ]);
    "systemd.services.ferm.requiredBy" =
      !(lib.all (t: builtins.elem t ferm.requiredBy) [
        "basic.target"
        "network-pre.target"
      ]);
    "networking.firewall.enable" = config.networking.firewall.enable;
    "networking.nftables.enable" = config.networking.nftables.enable;
    "virtualisation" = lib.any optOn guests || config.containers != { };
    "networking.bridges" = config.networking.bridges != { };
    "networking.nat.enable" = config.networking.nat.enable;
    "boot.kernel.sysctl.forwarding" = lib.any forwards [
      "net.ipv4.ip_forward"
      "net.ipv4.conf.all.forwarding"
      "net.ipv6.conf.all.forwarding"
    ];
    "services.resolved.enable" = config.services.resolved.enable;
    "environment.etc.resolv.conf" =
      config.environment.etc."resolv.conf".text != "nameserver 127.0.0.1\n";
    "services.tor" = !config.services.tor.enable || !config.services.tor.client.enable;
    "services.tor.settings.SOCKSPort" = !onlyAt 9050 config.services.tor.settings.SOCKSPort;
    "services.tor.settings.TransPort" = !onlyAt 9040 config.services.tor.settings.TransPort;
    "services.tor.settings.DNSPort" = !onlyAt 5353 config.services.tor.settings.DNSPort;
  };
in
lib.concatMapStrings (name: name + "\n") (builtins.attrNames (lib.filterAttrs (_: on: on) wrong))
+ "end\n"

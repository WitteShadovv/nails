# The check `nails-kexec init` runs on the evaluated configuration (the
# operator's, extended with hidden-module.nix, init-passwords.nix and
# tor-module.nix), with the volume's `settings` (settings.nix).
# `optionsOn`: one line per setting that is on or differs from the module's,
# then a last line `end`. Read from the evaluated result, whatever priority
# set it. `accounts`: the accounts that get a password of their own, one per
# line: root, every normal user, and every user with a password set in any
# way, so that no password of the decoy's configuration carries over.
# `jobs` (read on the operator's own configuration): the jobs that would run
# on their own, one per line, `timer <name>`, `user-timer <name>` or
# `daemon <cron|fcron|atd>`; `jobsList` the timers' names for init-jobs.nix.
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
  # gummiboot is systemd-boot's old name, and reading it prints a warning.
  loaders = lib.filterAttrs isLoader (removeAttrs config.boot.loader [ "gummiboot" ]);
  # Avahi's host name, which NixOS 26.11 renamed.
  avahiName =
    if options.services.avahi ? settings then
      "services.avahi.settings.server.host-name"
    else
      "services.avahi.hostName";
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
        || unit.serviceConfig.ExecStart != "/usr/local/sbin/nails listen"
        || !(builtins.elem "multi-user.target" unit.wantedBy)
        || (unit.unitConfig.FailureAction or null) != "poweroff-force"
        || (unit.unitConfig.SuccessAction or null) != "poweroff-force"
        || (unit.unitConfig.DefaultDependencies or true) != false;
      # The mode the settings ask for, whatever the configuration sets.
      "nails.network" = config.nails.network != settings.network;
      "nails.identity" = config.nails.identity != settings.identity;
    }
    // lib.optionalAttrs (settings.identity == "shared") {
      # What would show the network another computer than the decoy: a host
      # name or a machine-id from the configuration, in a file, as the
      # kernel's setting or as Avahi's.
      "environment.etc.hostname" =
        config.environment.etc ? hostname && config.environment.etc.hostname.enable;
      "environment.etc.machine-id" =
        config.environment.etc ? machine-id && config.environment.etc.machine-id.enable;
      "boot.kernel.sysctl.kernel.hostname" =
        (config.boot.kernel.sysctl."kernel.hostname" or null) != null;
      ${avahiName} =
        config.services.avahi.enable
        && !(builtins.elem (lib.getAttrFromPath (lib.splitString "." avahiName) config) [
          null
          ""
        ]);
    }
    // lib.genAttrs (map (name: "services.${name}.enable") daemons) (_: true)
    // lib.genAttrs rawTimers (_: true)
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
  # Whether the option at `path` is on. An option this NixOS does not
  # declare (never added, or removed: a removed option has no `enable`
  # below it) is off; a declared one that cannot be read is on.
  optOn =
    path:
    let
      t = tried (lib.getAttrFromPath path config == true);
    in
    lib.hasAttrByPath path options && (!t.success || t.value);
  # Container engines, cluster runtimes and hypervisors: they put their own
  # ACCEPT rows into the shared FORWARD chain, or bridge guests onto the
  # card past the tables, so their traffic would leave in clear.
  guests = map (lib.splitString ".") [
    "virtualisation.docker.enable"
    "virtualisation.podman.enable"
    "virtualisation.containerd.enable"
    "virtualisation.cri-o.enable"
    "virtualisation.libvirtd.enable"
    "virtualisation.incus.enable"
    "virtualisation.lxc.enable"
    "virtualisation.xen.enable"
    # Removed from the pinned nixpkgs, read where an older one has them.
    "virtualisation.lxd.enable"
    "virtualisation.multipass.enable"
    "virtualisation.virtualbox.host.enable"
    "virtualisation.vmware.host.enable"
    "virtualisation.waydroid.enable"
    "services.k3s.enable"
    "services.rke2.enable"
    "services.kubernetes.kubelet.enable"
  ];
  # Interfaces that put frames on the wire beside the host's stack.
  sideKinds = [
    "bridge"
    "macvlan"
    "macvtap"
    "ipvlan"
    "ipvtap"
  ];
  anyOf = f: attrs: lib.any f (builtins.attrValues attrs);
  readable =
    value:
    let
      t = tried value;
    in
    !t.success || t.value;
  beside = readable (
    config.networking.bridges != { }
    || config.networking.macvlans != { }
    || (config.networking.vswitches or { }) != { }
    || anyOf (
      d: builtins.elem (lib.toLower (d.netdevConfig.Kind or "")) sideKinds
    ) config.systemd.network.netdevs
    || anyOf (
      n:
      # NixOS 26.11 renamed networkConfig too.
      lib.any (k: (if n ? settings then n.settings.Network or { } else n.networkConfig) ? ${k}) [
        "MACVLAN"
        "IPVLAN"
        "Bridge"
        "Interface"
      ]
    ) config.systemd.nspawn
    || anyOf (
      p: builtins.elem (lib.toLower (p.connection.type or "")) (sideKinds ++ [ "ovs-bridge" ])
    ) (config.networking.networkmanager.ensureProfiles.profiles or { })
  );
  # Any forwarding the configuration turns on: a sysctl of any spelling
  # that names forwarding, or networkd's own switches.
  truthy =
    v:
    builtins.elem v [
      true
      1
      "1"
      "yes"
      "true"
      "ipv4"
      "ipv6"
    ];
  forwarding = readable (
    lib.any (
      name:
      (lib.hasInfix "forwarding" name || lib.hasInfix "ip_forward" name)
      && truthy config.boot.kernel.sysctl.${name}
    ) (builtins.attrNames config.boot.kernel.sysctl)
    || anyOf (
      n:
      lib.any (k: truthy (n.networkConfig.${k} or false)) [
        "IPForward"
        "IPv4Forwarding"
        "IPv6Forwarding"
        "IPMasquerade"
      ]
    ) config.systemd.network.networks
  );
  polkitRule = "polkit-1/rules.d/00-nails-tor-network.rules";
  # Where an /etc entry lands, its path cleaned of empty and `.` parts (a
  # path with `..` is refused on its own row).
  targetParts = entry: lib.filter (p: p != "" && p != ".") (lib.splitString "/" (entry.target or ""));
  targetOf = entry: lib.concatStringsSep "/" (targetParts entry);
  # The enabled /etc entries, by name, each with where it lands.
  etcTargets = lib.mapAttrs (_: targetOf) (
    lib.filterAttrs (_: e: e.enable or true) config.environment.etc
  );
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
    "virtualisation" = lib.any optOn guests;
    "containers" = readable (config.containers != { });
    "networking.interfaces.beside" = beside;
    "networking.nat.enable" = config.networking.nat.enable;
    "systemd.services.no-forwarding" =
      let
        unit = config.systemd.services.no-forwarding or { };
      in
      !(unit.enable or false)
      || !(lib.all (t: builtins.elem t (unit.requiredBy or [ ])) [
        "basic.target"
        "network-pre.target"
      ])
      || (unit.unitConfig.FailureAction or null) != "poweroff"
      || (unit.unitConfig.DefaultDependencies or true) != false
      || !(lib.hasInfix "-nails-tor-fence.nft" (unit.script or ""));
    # NetworkManager's rule for the mode: the module's file, at its own
    # path, and no other rule file of the configuration at or before it.
    # Every entry is judged by where it lands (its target), and an entry
    # for the directory itself, which could link in files of its own, is
    # refused.
    "environment.etc.polkit-1/rules.d" = readable (
      let
        rule = config.environment.etc.${polkitRule} or { };
        other = lib.filterAttrs (n: _: n != polkitRule) etcTargets;
        dirs = [
          "polkit-1"
          "polkit-1/rules.d"
        ];
      in
      !(rule.enable or false)
      || targetOf rule != polkitRule
      || "${rule.source}" != "${./tor-polkit.rules}"
      || lib.any (t: builtins.elem t dirs || (lib.hasPrefix "polkit-1/rules.d/" t && t <= polkitRule)) (
        builtins.attrValues other
      )
    );
    "environment.etc.target" = readable (
      lib.any (e: builtins.elem ".." (targetParts e)) (
        builtins.attrValues (lib.filterAttrs (_: e: e.enable or true) config.environment.etc)
      )
    );
    "networking.networkmanager.settings.main.auth-polkit" = readable (
      (config.networking.networkmanager.settings.main.auth-polkit or null) != true
    );
    # A file there could turn polkit off again.
    "environment.etc.NetworkManager/conf.d" = readable (
      lib.any (
        t:
        builtins.elem t [
          "NetworkManager"
          "NetworkManager/conf.d"
        ]
        || lib.hasPrefix "NetworkManager/conf.d/" t
      ) (builtins.attrValues etcTargets)
    );
    "boot.kernel.sysctl.forwarding" = forwarding;
    "services.resolved.enable" = config.services.resolved.enable;
    # The file itself (its source, which a text of higher priority would
    # replace) and its place, with no other entry landing there.
    "environment.etc.resolv.conf" = readable (
      let
        entry = config.environment.etc."resolv.conf";
        text = "nameserver 127.0.0.1\n";
      in
      !entry.enable
      || targetOf entry != "resolv.conf"
      || "${entry.source}" != "${configuration.pkgs.writeText "nails-tor-resolv.conf" text}"
      || lib.any (t: t == "resolv.conf") (
        builtins.attrValues (lib.filterAttrs (n: _: n != "resolv.conf") etcTargets)
      )
    );
    "services.tor" = !config.services.tor.enable || !config.services.tor.client.enable;
    "services.tor.settings.SOCKSPort" = !onlyAt 9050 config.services.tor.settings.SOCKSPort;
    "services.tor.settings.TransPort" = !onlyAt 9040 config.services.tor.settings.TransPort;
    "services.tor.settings.DNSPort" = !onlyAt 5353 config.services.tor.settings.DNSPort;
  };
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

# The check `nails init` runs (nails-kexec/src/init-check.nix), on
# real configurations extended with the modules the way init extends them:
# a plain configuration passes, and one that undoes each setting at every
# priority a configuration can use is named row by row, with the network
# mode off and on. Evaluation only.
{ pkgs }:
let
  inherit (pkgs) lib;
  check = import ../../nails-kexec/src/init-check.nix;
  module = ../../nails-kexec/src/hidden-module.nix;
  passwords = import ../../nails-kexec/src/init-passwords.nix;
  jobsModule = import ../../nails-kexec/src/init-jobs.nix;
  torModule = ../../nails-kexec/src/tor-module.nix;
  # The settings init writes beside the check, with the mode off.
  off = {
    network = "none";
    identity = "shared";
  };
  # The configuration as the operator wrote it, and as init extends it: the
  # jobs it turns off are those the operator's own evaluation lists.
  # Each case's settings join the operator's and init's modules, as one
  # configuration.
  operator = base { };
  eval =
    network: identity: extra:
    operator.extendModules {
      modules = [
        extra
        module
        (passwords [
          "op"
          "root"
          "svc"
        ])
        (jobsModule (check operator off).jobsList)
        torModule
        { nails = { inherit network identity; }; }
      ];
    };
  base =
    extra:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        {
          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.05";
          boot.loader.systemd-boot.enable = true;
          fileSystems."/" = {
            device = "/dev/sda2";
            fsType = "ext4";
          };
          fileSystems."/boot" = {
            device = "/dev/sda1";
            fsType = "vfat";
          };
          swapDevices = [ { device = "/dev/sda3"; } ];
          documentation.enable = false;
          users = {
            users.op = {
              isNormalUser = true;
              hashedPassword = "$y$decoy";
            };
            users.svc = {
              isSystemUser = true;
              group = "svc";
              initialPassword = "decoy";
            };
            groups.svc = { };
          };
          # Jobs that run on their own: a backup's timer, a user's timer, a
          # cron job and at.
          systemd.user.timers.sync = {
            wantedBy = [ "timers.target" ];
            timerConfig.OnCalendar = "hourly";
          };
          services = {
            restic.backups.remote = {
              repository = "sftp:backup@host:/repo";
              passwordFile = "/etc/restic-pass";
              paths = [ "/home" ];
            };
            cron = {
              enable = true;
              systemCronJobs = [ "* * * * * root true" ];
            };
            atd.enable = true;
            # UPower as a laptop has it, with its own critical action.
            upower = {
              enable = true;
              criticalPowerAction = "Hibernate";
              allowRiskyCriticalPowerAction = true;
              percentageAction = 3;
            };
          };
        }
        extra
      ];
    };
  cases = {
    # A host name of the configuration's own reaches no file, and Avahi asks
    # the running system.
    named = {
      config = {
        networking.hostName = "volume";
        services.avahi.enable = true;
      };
      expected = "end\n";
    };
    named-anyway = {
      config = {
        environment.etc.hostname = {
          enable = lib.mkOverride 0 true;
          text = "volume";
        };
        environment.etc.machine-id = {
          enable = lib.mkOverride 0 true;
          text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        };
        boot.kernel.sysctl."kernel.hostname" = "volume";
        services.avahi = {
          enable = true;
          settings.server.host-name = lib.mkOverride 0 "volume";
        };
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "boot.kernel.sysctl.kernel.hostname"
        "environment.etc.hostname"
        "environment.etc.machine-id"
        "services.avahi.settings.server.host-name"
        "end"
      ];
    };
    # With an identity of its own, all of that is the operator's.
    named-own = {
      identity = "own";
      config = {
        networking.hostName = "volume";
        services.avahi.enable = true;
      };
      expected = "end\n";
    };
    identity-other = {
      config.nails.identity = lib.mkOverride 0 "own";
      expected = "environment.etc.hostname\nnails.identity\nend\n";
    };
    # mkForce and mkVMOverride lose to the module.
    plain = {
      config = {
        fileSystems = lib.mkVMOverride {
          "/data" = {
            device = "/dev/sdb";
            fsType = "ext4";
          };
        };
        swapDevices = lib.mkForce [ { device = "/dev/sda3"; } ];
      };
      expected = "end\n";
    };
    undone = {
      config = {
        boot.loader.grub.enable = lib.mkOverride 10 true;
        boot.initrd.enable = lib.mkOverride 10 true;
        fileSystems = lib.mkOverride 0 {
          "/nas" = {
            device = "host:/x";
            fsType = "nfs";
          };
          "/".options = [ "discard" ];
        };
        swapDevices = lib.mkOverride 0 [ { device = "/dev/sda3"; } ];
        specialisation.other.configuration = { };
        system.build.installBootLoader = lib.mkForce "/bin/sh";
        systemd.shutdown.other = "/bin/true";
        systemd.user.units."timers.target".enable = lib.mkOverride 0 true;
        users.users.op.hashedPassword = lib.mkOverride 0 "$y$decoy";
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "boot.initrd.enable"
        "boot.loader.grub.enable"
        "fileSystems"
        "specialisation"
        "swapDevices"
        "system.build.installBootLoader"
        "systemd.shutdown"
        "systemd.user.units.timers.target"
        "users.users.<name>.hashedPasswordFile"
        "end"
      ];
    };
    # Each part of the root's row alone.
    extra-mount = {
      config.fileSystems = lib.mkOverride 0 {
        "/nas" = {
          device = "host:/x";
          fsType = "nfs";
        };
      };
      expected = "fileSystems\nend\n";
    };
    root-device = {
      config.fileSystems = lib.mkOverride 0 { "/".device = lib.mkForce "/dev/sda2"; };
      expected = "fileSystems\nend\n";
    };
    root-type = {
      config.fileSystems = lib.mkOverride 0 { "/".fsType = lib.mkForce "xfs"; };
      expected = "fileSystems\nend\n";
    };
    # An account init did not ask for: a user with a password the list
    # misses.
    unlisted = {
      config.users.users.other = {
        isSystemUser = true;
        group = "svc";
        password = "decoy";
      };
      expected = "users.users.<name>.hashedPasswordFile\nend\n";
    };
    # A job that comes back after init turned it off.
    jobs-back = {
      config = {
        services = {
          cron.enable = lib.mkOverride 0 true;
          atd.enable = lib.mkOverride 0 true;
          fcron.enable = lib.mkOverride 0 true;
        };
        systemd.timers.restic-backups-remote.enable = lib.mkOverride 0 true;
        systemd.user.timers.sync.enable = lib.mkOverride 0 true;
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "services.atd.enable"
        "services.cron.enable"
        "services.fcron.enable"
        "systemd.timers"
        "systemd.units: restic-backups-remote.timer"
        "systemd.user.timers"
        "systemd.user.units: sync.timer"
        "end"
      ];
    };
    # Timer units written as units, which no `systemd.timers` names.
    raw-timers = {
      config.systemd = {
        units."leak.timer" = {
          text = "[Timer]\nOnBootSec=5s\n";
          wantedBy = [ "multi-user.target" ];
        };
        user.units."uleak.timer" = {
          text = "[Timer]\nOnBootSec=5s\n";
          wantedBy = [ "default.target" ];
        };
      };
      expected = "systemd.units: leak.timer\nsystemd.user.units: uleak.timer\nend\n";
    };
    # A timer init turned off, forced back on through its unit.
    unit-force = {
      config.systemd = {
        units."restic-backups-remote.timer".enable = lib.mkForce true;
        user.units."sync.timer".enable = lib.mkForce true;
      };
      expected = "systemd.units: restic-backups-remote.timer\nsystemd.user.units: sync.timer\nend\n";
    };
    # UPower's critical action or levels set back.
    upower-back = {
      config.services.upower = {
        criticalPowerAction = lib.mkOverride 0 "Hibernate";
        percentageAction = lib.mkOverride 0 3;
      };
      expected = "services.upower\nend\n";
    };
    upower-levels = {
      config.services.upower.percentageCritical = lib.mkOverride 0 4;
      expected = "services.upower\nend\n";
    };
    root-options = {
      config.fileSystems = lib.mkOverride 0 { "/".options = [ "discard" ]; };
      expected = "fileSystems\nend\n";
    };
    root-resize = {
      config.fileSystems = lib.mkOverride 0 { "/".autoResize = true; };
      expected = "fileSystems\nend\n";
    };
    endings-off = {
      config.systemd.services.nails-endings.enable = lib.mkOverride 0 false;
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-command = {
      config.systemd.services.nails-endings.serviceConfig.ExecStart = lib.mkOverride 0 "/bin/true";
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-stop = {
      config.systemd.services.nails-endings.unitConfig.SuccessAction = lib.mkOverride 0 "none";
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-dependencies = {
      config.systemd.services.nails-endings.unitConfig.DefaultDependencies = lib.mkOverride 0 true;
      expected = "systemd.services.nails-endings\nend\n";
    };
    hook-target = {
      config.systemd.shutdown.nails-power-off = lib.mkOverride 0 "/bin/true";
      expected = "systemd.shutdown\nend\n";
    };
    # A loader whose switch cannot be read counts as on.
    unreadable-loader = {
      config = {
        options.boot.loader.broken.enable = lib.mkOption { default = throw "unreadable"; };
      };
      expected = "boot.loader.broken.enable\nend\n";
    };
    # The network mode: on, a plain configuration passes; the configuration
    # cannot turn it off or on against the settings.
    tor-plain = {
      network = "tor";
      config = {
        networking.firewall.enable = true;
        services.resolved.enable = true;
      };
      expected = "end\n";
    };
    tor-off = {
      network = "tor";
      config.nails.network = lib.mkOverride 0 "none";
      expected = "nails.network\nend\n";
    };
    tor-on = {
      config.nails.network = lib.mkForce "tor";
      expected = "nails.network\nend\n";
    };
    tor-undone = {
      network = "tor";
      config = {
        networking = {
          firewall.enable = lib.mkOverride 0 true;
          nftables.enable = lib.mkOverride 0 true;
        };
        environment.etc."resolv.conf".text = lib.mkOverride 0 "nameserver 10.0.2.3\n";
        services = {
          resolved.enable = lib.mkOverride 0 true;
          ferm.config = lib.mkOverride 0 "";
          tor.settings = {
            SOCKSPort = lib.mkOverride 0 [ 9050 ];
            TransPort = lib.mkOverride 0 [
              {
                addr = "0.0.0.0";
                port = 9040;
              }
            ];
            DNSPort = lib.mkOverride 0 [ ];
          };
        };
        systemd.services.ferm = {
          serviceConfig = {
            ExecStart = lib.mkOverride 0 "/bin/true";
            ExecStopPost = "/bin/true";
          };
          unitConfig.FailureAction = lib.mkOverride 0 "none";
        };
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "environment.etc.resolv.conf"
        "networking.firewall.enable"
        "networking.nftables.enable"
        "services.ferm"
        "services.resolved.enable"
        "services.tor.settings.DNSPort"
        "services.tor.settings.SOCKSPort"
        "services.tor.settings.TransPort"
        "systemd.services.ferm.serviceConfig.ExecStart"
        "systemd.services.ferm.serviceConfig.ExecStop"
        "systemd.services.ferm.unitConfig.FailureAction"
        "end"
      ];
    };
    tor-order = {
      network = "tor";
      config.systemd.services.ferm = {
        unitConfig.DefaultDependencies = lib.mkOverride 0 true;
        before = lib.mkOverride 0 [ "network-pre.target" ];
        requiredBy = lib.mkOverride 0 [ ];
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "systemd.services.ferm.before"
        "systemd.services.ferm.requiredBy"
        "systemd.services.ferm.unitConfig.DefaultDependencies"
        "end"
      ];
    };
    # Each guest, interface beside the stack or forwarding alone: the filter
    # would not judge their traffic. With the mode off they pass.
    docker-without-the-mode = {
      config.virtualisation.docker.enable = true;
      expected = "end\n";
    };
    tor-docker = {
      network = "tor";
      config = {
        virtualisation.docker.enable = true;
      };
      expected = "boot.kernel.sysctl.forwarding\nvirtualisation\nend\n";
    };
    tor-podman = {
      network = "tor";
      config = {
        virtualisation.podman.enable = true;
      };
      expected = "systemd.timers\nsystemd.units: podman-prune.timer\nvirtualisation\nend\n";
    };
    tor-containerd = {
      network = "tor";
      config = {
        virtualisation.containerd.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-cri-o = {
      network = "tor";
      config = {
        virtualisation.cri-o.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-libvirtd = {
      network = "tor";
      config = {
        virtualisation.libvirtd.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-incus = {
      network = "tor";
      config = {
        virtualisation.incus.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-lxc = {
      network = "tor";
      config = {
        virtualisation.lxc.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-virtualbox = {
      network = "tor";
      config = {
        virtualisation.virtualbox.host.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-vmware = {
      network = "tor";
      config = {
        virtualisation.vmware.host.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-waydroid = {
      network = "tor";
      config = {
        virtualisation.waydroid.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-k3s = {
      network = "tor";
      config = {
        services.k3s.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-rke2 = {
      network = "tor";
      config = {
        services.rke2.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-xen = {
      network = "tor";
      config = {
        virtualisation.xen.enable = true;
      };
      expected = "virtualisation\nend\n";
    };
    tor-container = {
      network = "tor";
      config = {
        containers.c.config = { };
      };
      expected = "containers\nend\n";
    };
    tor-bridge = {
      network = "tor";
      config = {
        networking.bridges.br0.interfaces = [ ];
      };
      expected = "networking.interfaces.beside\nend\n";
    };
    tor-macvlan = {
      network = "tor";
      config = {
        networking.macvlans.mv0.interface = "eth0";
      };
      expected = "networking.interfaces.beside\nend\n";
    };
    tor-netdev = {
      network = "tor";
      config = {
        systemd.network.netdevs.br0.netdevConfig = {
          Kind = "bridge";
          Name = "br0";
        };
      };
      expected = "networking.interfaces.beside\nend\n";
    };
    tor-nspawn = {
      network = "tor";
      config = {
        systemd.nspawn.c.settings.Network.MACVLAN = "eth0";
      };
      expected = "networking.interfaces.beside\nend\n";
    };
    tor-nm-bridge = {
      network = "tor";
      config = {
        networking.networkmanager.ensureProfiles.profiles.br0.connection = {
          id = "br0";
          type = "bridge";
        };
      };
      expected = "networking.interfaces.beside\nend\n";
    };
    tor-nat = {
      network = "tor";
      config = {
        networking.nat.enable = true;
      };
      expected = "boot.kernel.sysctl.forwarding\nnetworking.nat.enable\nend\n";
    };
    tor-ip-forward = {
      network = "tor";
      config = {
        boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      };
      expected = "boot.kernel.sysctl.forwarding\nend\n";
    };
    tor-v4-forwarding = {
      network = "tor";
      config = {
        boot.kernel.sysctl."net.ipv4.conf.all.forwarding" = true;
      };
      expected = "boot.kernel.sysctl.forwarding\nend\n";
    };
    tor-v6-forwarding = {
      network = "tor";
      config = {
        boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = "1";
      };
      expected = "boot.kernel.sysctl.forwarding\nend\n";
    };
    tor-default-forwarding = {
      network = "tor";
      config = {
        boot.kernel.sysctl."net.ipv4.conf.default.forwarding" = 1;
      };
      expected = "boot.kernel.sysctl.forwarding\nend\n";
    };
    tor-networkd-forward = {
      network = "tor";
      config = {
        systemd.network.networks.lan = {
          matchConfig.Name = "eth0";
          networkConfig.IPMasquerade = "ipv4";
        };
      };
      expected = "boot.kernel.sysctl.forwarding\nend\n";
    };
    tor-no-unforward = {
      network = "tor";
      config = {
        systemd.services.no-forwarding.requiredBy = lib.mkOverride 0 [ ];
      };
      expected = "systemd.services.no-forwarding\nend\n";
    };
    tor-no-fence = {
      network = "tor";
      config.systemd.services.no-forwarding.script = lib.mkOverride 0 "true";
      expected = "systemd.services.no-forwarding\nend\n";
    };
    tor-polkit-gone = {
      network = "tor";
      config.environment.etc."polkit-1/rules.d/00-nails-tor-network.rules".enable =
        lib.mkOverride 0 false;
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-polkit-source = {
      network = "tor";
      config.environment.etc."polkit-1/rules.d/00-nails-tor-network.rules".source = lib.mkOverride 0 (
        pkgs.writeText "other.rules" ""
      );
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-polkit-target = {
      network = "tor";
      config.environment.etc."zz-own-rule" = {
        text = "";
        target = "polkit-1/rules.d/00-a.rules";
      };
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-polkit-moved = {
      network = "tor";
      config.environment.etc."polkit-1/rules.d/00-nails-tor-network.rules".target =
        lib.mkOverride 0 "polkit-1/rules.d/99-nails.rules";
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-polkit-dir = {
      network = "tor";
      config.environment.etc."own-rules" = {
        source = pkgs.writeTextDir "00-a.rules" "";
        target = "polkit-1//rules.d/";
      };
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-etc-up = {
      network = "tor";
      config.environment.etc."own".text = "";
      config.environment.etc."own".target = "x/../polkit-1/rules.d/00-a.rules";
      expected = "environment.etc.target\nend\n";
    };
    tor-resolv-source = {
      network = "tor";
      config.environment.etc."resolv.conf".source = lib.mkOverride 0 (
        pkgs.writeText "resolv" "nameserver 10.0.2.3\n"
      );
      expected = "environment.etc.resolv.conf\nend\n";
    };
    tor-resolv-target = {
      network = "tor";
      config.environment.etc."own-resolver" = {
        text = "nameserver 10.0.2.3\n";
        target = "./resolv.conf";
      };
      expected = "environment.etc.resolv.conf\nend\n";
    };
    tor-nm-conf-d-target = {
      network = "tor";
      config.environment.etc."own-nm" = {
        text = "";
        target = "NetworkManager/conf.d/90-own.conf";
      };
      expected = "environment.etc.NetworkManager/conf.d\nend\n";
    };
    tor-unforward-failure = {
      network = "tor";
      config.systemd.services.no-forwarding.unitConfig.FailureAction = lib.mkOverride 0 "none";
      expected = "systemd.services.no-forwarding\nend\n";
    };
    tor-polkit-before = {
      network = "tor";
      config.environment.etc."polkit-1/rules.d/00-a.rules".text = "";
      expected = "environment.etc.polkit-1/rules.d\nend\n";
    };
    tor-nm-no-polkit = {
      network = "tor";
      config.networking.networkmanager.settings.main.auth-polkit = lib.mkOverride 0 false;
      expected = "networking.networkmanager.settings.main.auth-polkit\nend\n";
    };
    tor-nm-conf-d = {
      network = "tor";
      config.environment.etc."NetworkManager/conf.d/90-own.conf".text = "";
      expected = "environment.etc.NetworkManager/conf.d\nend\n";
    };
    tor-stop = {
      network = "tor";
      config.systemd.services.ferm.serviceConfig.ExecStop = lib.mkOverride 0 "/bin/true";
      expected = "systemd.services.ferm.serviceConfig.ExecStop\nend\n";
    };
    tor-gone = {
      network = "tor";
      config = {
        services.ferm.enable = lib.mkOverride 0 false;
        services.tor.enable = lib.mkOverride 0 false;
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "services.ferm"
        "services.tor"
        "systemd.services.ferm.serviceConfig.ExecStart"
        "end"
      ];
    };
  };
  answer =
    case:
    let
      network = case.network or "none";
      identity = case.identity or "shared";
    in
    (check (eval network identity case.config) { inherit network identity; }).optionsOn;
  wrong = lib.filterAttrs (_: case: answer case != case.expected) cases;
  # The accounts the check lists: root, the normal user and the user with a
  # password, not a system user without one.
  listed = (check (eval "none" "shared" { }) off).accounts;
  # The jobs the operator's own configuration runs, as init names them.
  inherit (check operator off) jobs;
  # init's modules set no option by a name this NixOS has replaced.
  inherit ((eval "none" "shared" { services.avahi.enable = true; }).config) warnings;
  jobsNamed =
    lib.hasInfix "timer restic-backups-remote\n" jobs
    && lib.hasInfix "user-timer sync\n" jobs
    && lib.hasInfix "daemon cron\n" jobs
    && lib.hasInfix "daemon atd\n" jobs
    && !(lib.hasInfix "daemon fcron" jobs);
in
pkgs.runCommandLocal "kexec-init-check" { } ''
  wrong='${lib.concatStringsSep " " (builtins.attrNames wrong)}'
  if [ '${lib.boolToString (listed == "op\nroot\nsvc\n")}' != true ]; then
    echo "init's check lists the accounts wrongly" >&2
    exit 1
  fi
  if [ '${lib.boolToString jobsNamed}' != true ]; then
    echo "init's check names the jobs wrongly" >&2
    exit 1
  fi
  if [ '${lib.boolToString (warnings == [ ])}' != true ]; then
    printf 'the configuration warns: %s\n' ${lib.escapeShellArg (lib.concatStringsSep "; " warnings)} >&2
    exit 1
  fi
  if [ -n "$wrong" ]; then
    echo "init's check answers wrongly for: $wrong" >&2
    exit 1
  fi
  touch "$out"
''

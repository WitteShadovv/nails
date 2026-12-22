# The check `nails-kexec init` runs (nails-kexec/src/init-check.nix), on
# real configurations extended with the module the way init extends them:
# a plain configuration passes, and one that undoes each setting at every
# priority a configuration can use is named row by row. Evaluation only.
{ pkgs }:
let
  inherit (pkgs) lib;
  check = import ../../nails-kexec/src/init-check.nix;
  module = ../../nails-kexec/src/hidden-module.nix;
  passwords = import ../../nails-kexec/src/init-passwords.nix;
  jobsModule = import ../../nails-kexec/src/init-jobs.nix;
  # The configuration as the operator wrote it, and as init extends it: the
  # jobs it turns off are those the operator's own evaluation lists.
  # Each case's settings join the operator's and init's modules, as one
  # configuration.
  operator = base { };
  eval =
    extra:
    operator.extendModules {
      modules = [
        extra
        module
        (passwords [
          "op"
          "root"
          "svc"
        ])
        (jobsModule (check operator).jobsList)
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
        services.cron.enable = lib.mkOverride 0 true;
        services.atd.enable = lib.mkOverride 0 true;
        systemd.timers.restic-backups-remote.enable = lib.mkOverride 0 true;
        systemd.user.timers.sync.enable = lib.mkOverride 0 true;
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "services.atd.enable"
        "services.cron.enable"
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
  };
  wrong = lib.filterAttrs (_: case: (check (eval case.config)).optionsOn != case.expected) cases;
  # The accounts the check lists: root, the normal user and the user with a
  # password, not a system user without one.
  listed = (check (eval { })).accounts;
  # The jobs the operator's own configuration runs, as init names them.
  inherit (check operator) jobs;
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
  if [ -n "$wrong" ]; then
    echo "init's check answers wrongly for: $wrong" >&2
    exit 1
  fi
  touch "$out"
''

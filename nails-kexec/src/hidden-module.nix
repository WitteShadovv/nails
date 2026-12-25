# The NixOS module of a hidden system that nails-init boots: nails-init maps
# the hidden volume, mounts it on /sysroot, switches root and executes the
# system's stage 2. So the system has no boot loader, no initrd of its own
# and no file system or swap it would mount by itself (the kernel command
# line also carries fstab=no and luks=no), and its systemd-shutdown runs
# nails-init's power-off hook, which powers off for every verb but poweroff.
#
# nails-init lies at /usr/local/sbin/nails-init on the hidden root, a plain
# file that nails-init compares byte for byte with its own /init before it
# switches root; the hook is a link to it. The user managers' timers.target
# is masked here, where /run cannot reach it.
#
# `nails init` adds this module to the operator's own configuration, so
# every setting that configuration may make otherwise is forced. The file
# systems are replaced as a whole: any other mount of the configuration (a
# /boot or a /home of the decoy's) would be a decoy disk, which the fence
# denies. After the evaluation, `init` reads the result (init-check.nix) and
# refuses unless every boot loader the configuration knows, the initrd, the
# etc overlay and nixos-init are off, the file systems are this root alone,
# there is no swap and no specialisation, the boot loader program is the
# default, and the hook, the timers' mask and UPower's critical action and
# levels are as set here.
#
# The network identity: every entry hands the session the decoy's host name,
# machine-id and network settings (nails-kexec's identity.rs), so this system
# makes no host name of its own, unless `nails.identity` is "own".
#
# The marker: with GNOME (dconf on) or Plasma 6, the desktop and the lock
# screen show a striped pattern in the colour `desktop.colour` names, GNOME's
# login screen a small tile of it (GNOME Shell draws the logo at its own size,
# above the login dialog), and the accent colour follows it. The images lie
# in this system's store on the volume only. Every setting is locked (dconf
# locks, KDE's Kiosk `[$i]`), so a wallpaper change cannot erase the marker. A
# colour names nothing, so the marker holds no words.
{
  config,
  options,
  lib,
  pkgs,
  ...
}:
let
  usbguard = config.services.usbguard;
  shared = config.nails.identity == "shared";
  # The operator's rule file as NixOS's daemon settings name it, and the
  # operator's rule folder where this NixOS has the option (newer ones do).
  ruleFile =
    if usbguard.rules != null then
      pkgs.writeText "usbguard-rules" usbguard.rules
    else
      usbguard.ruleFile;
  ruleFolder = usbguard.ruleFolder or null;
  # The rule USBGuard needs for the volume's disk on USB: at its start it
  # judges every device on the bus, and with the upstream default rule set
  # (none, implicit block) it would block the disk the root lies on. This
  # script runs before the daemon, walks from the root's device down to the
  # disks under it and up to each USB device above them (the disk and any hub
  # between it and the controller), and allows exactly those: by vendor and
  # product id, serial and port. Every other device is judged by the
  # configuration's rules.
  #
  # The daemon reads that rule first (its RuleFile) and then the operator's
  # rules, through links in a folder of its own: the rule file, then each
  # file of the operator's rule folder, in their order. So the operator's
  # last file stays the daemon's last rule set, the one where a rule added
  # over USBGuard's IPC (append-rule, allow-device -p) is kept, and the
  # daemon writes it through the link as before. The volume's rule file
  # lies in USBGuard's state directory, which the daemon may write: it saves
  # every rule set whenever it saves one.
  #
  # It never fails: without it the daemon would not start and judge nothing.
  volumeRule = pkgs.writeShellScript "nails-usbguard-volume" ''
    PATH=${pkgs.coreutils}/bin
    own=/var/lib/usbguard/nails-volume.conf
    dir=/run/nails-usbguard/rules.d
    mkdir -p /var/lib/usbguard "$dir"
    chmod 0700 /run/nails-usbguard "$dir"
    rm -f "$dir"/*
    file=${lib.escapeShellArg "${ruleFile}"}
    [ -e "$file" ] || touch "$file"
    ln -s "$file" "$dir/0-rules.conf"
    folder=${lib.escapeShellArg (if ruleFolder == null then "" else "${ruleFolder}")}
    if [ -n "$folder" ] && [ -d "$folder" ]; then
      for each in "$folder"/*; do
        [ -f "$each" ] && ln -s "$each" "$dir/1-$(basename "$each")"
      done
    fi
    rules=
    # The root's device by its number, from the mount table: udev may have
    # made no /dev/mapper link for it.
    root=
    while read -r _ _ number _ point _; do
      [ "$point" = / ] && root=$number
    done < /proc/self/mountinfo
    queue=
    [ -n "$root" ] && queue=$(basename "$(readlink -f "/sys/dev/block/$root")")
    while [ -n "$queue" ]; do
      # shellcheck disable=SC2086 # block names hold no blanks
      set -- $queue
      block=$1
      shift
      queue="$*"
      under=$(ls "/sys/class/block/$block/slaves" 2>/dev/null)
      if [ -n "$under" ]; then
        queue="$queue $under"
        continue
      fi
      at=$(readlink -f "/sys/class/block/$block")
      while [ "$at" != /sys/devices ] && [ "$at" != / ]; do
        port=$(basename "$at")
        case $port in
        [0-9]*-*:* | *[!0-9.-]*) ;;
        [0-9]*-[0-9]*)
          if [ -f "$at/idVendor" ] && [ -f "$at/idProduct" ]; then
            rule="allow id $(cat "$at/idVendor"):$(cat "$at/idProduct")"
            serial=$(cat "$at/serial" 2>/dev/null)
            case $serial in
            *[!A-Za-z0-9._-]*) ;;
            ?*) rule="$rule serial \"$serial\"" ;;
            esac
            rules="$rules$rule via-port \"$port\"
    "
          fi
          ;;
        esac
        at=$(dirname "$at")
      done
    done
    printf '%s' "$rules" > "$own"
    chmod 0600 "$own"
    echo "nails: USBGuard allows the volume's USB devices (root $root): ''${rules:-none}"
  '';
  # The daemon's settings as the NixOS module writes them, with the two rule
  # sources above. kexec-usbguard-check compares the rest with NixOS's own
  # settings, so a setting a newer NixOS adds fails that check.
  daemonConf = pkgs.writeText "usbguard-daemon-conf" ''
    RuleFile=/var/lib/usbguard/nails-volume.conf
    RuleFolder=/run/nails-usbguard/rules.d/
    ImplicitPolicyTarget=${usbguard.implicitPolicyTarget}
    PresentDevicePolicy=${usbguard.presentDevicePolicy}
    PresentControllerPolicy=${usbguard.presentControllerPolicy}
    InsertedDevicePolicy=${usbguard.insertedDevicePolicy}
    RestoreControllerDeviceState=${lib.boolToString usbguard.restoreControllerDeviceState}
    DeviceManagerBackend=uevent
    IPCAllowedUsers=${lib.concatStringsSep " " usbguard.IPCAllowedUsers}
    IPCAllowedGroups=${lib.concatStringsSep " " usbguard.IPCAllowedGroups}
    IPCAccessControlFiles=/var/lib/usbguard/IPCAccessControl.d/
    DeviceRulesWithPort=${lib.boolToString usbguard.deviceRulesWithPort}
    AuditFilePath=/dev/null
  '';
  # Dark colours, each with GNOME's nearest accent colour (GNOME 47+) and the
  # red, green and blue values KDE takes.
  colours = {
    teal = {
      hex = "#0b4f4a";
      accent = "teal";
      rgb = "11,79,74";
    };
    green = {
      hex = "#1f4d22";
      accent = "green";
      rgb = "31,77,34";
    };
    blue = {
      hex = "#1b3a63";
      accent = "blue";
      rgb = "27,58,99";
    };
    purple = {
      hex = "#3d2459";
      accent = "purple";
      rgb = "61,36,89";
    };
    red = {
      hex = "#5c1d1d";
      accent = "red";
      rgb = "92,29,29";
    };
    slate = {
      hex = "#2e3440";
      accent = "slate";
      rgb = "46,52,64";
    };
  };
  colour = colours.${config.desktop.colour};
  pattern =
    name: width: height:
    pkgs.writeText name ''
      <svg xmlns="http://www.w3.org/2000/svg" width="${toString width}" height="${toString height}">
        <defs>
          <pattern id="p" width="96" height="96" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect width="96" height="96" fill="${colour.hex}"/>
            <rect width="48" height="96" fill="#000000" fill-opacity="0.35"/>
          </pattern>
        </defs>
        <rect width="${toString width}" height="${toString height}" fill="url(#p)"/>
      </svg>
    '';
  image = pattern "marker.svg" 1920 1080;
  logo = pattern "marker-logo.svg" 128 128;
  uri = "file://${image}";
  # KDE Plasma: system-wide files in etc/xdg with KDE's Kiosk lock `[$i]`, so
  # a user's own file cannot change these groups: the accent colour; the
  # desktop held locked (no widget unlock, no "Configure Desktop and
  # Wallpaper"); the lock screen's image; and a script that startplasma
  # sources before it starts the shell, which adds the update script's data
  # dir to XDG_DATA_DIRS (below).
  plasma = pkgs.linkFarm "plasma-marker" [
    {
      name = "etc/xdg/plasma-workspace/env/nails-marker.sh";
      path = pkgs.writeText "nails-marker.sh" ''
        export XDG_DATA_DIRS="''${XDG_DATA_DIRS:+$XDG_DATA_DIRS:}${plasmaUpdate}/share"
      '';
    }
    {
      name = "etc/xdg/kdeglobals";
      path = pkgs.writeText "kdeglobals" ''
        [General][$i]
        AccentColor=${colour.rgb}
        accentColorFromWallpaper=false

        [KDE Action Restrictions][$i]
        plasma/plasmashell/unlockedDesktop=false
        plasma/allow_configure_when_locked=false
      '';
    }
    {
      name = "etc/xdg/kscreenlockerrc";
      path = pkgs.writeText "kscreenlockerrc" ''
        [Greeter][$i]
        WallpaperPlugin=org.kde.image

        [Greeter][Wallpaper][org.kde.image][General][$i]
        Image=${uri}
        PreviewImage=${uri}
      '';
    }
  ];
  # Plasma runs every update script in a `plasma/shells/<shell>/contents/updates`
  # of any XDG data dir once per user, at the first start too: this one sets
  # the image on every desktop. It lies in a data dir of its own, last on the
  # shell's XDG_DATA_DIRS: in the system path it would make the shell's directory a
  # merged one, whose files lead out of it, and the screen locker then refuses
  # the shell's lock screen as a path traversal and falls back to its plain
  # built-in one (seen in the screendump test).
  plasmaUpdate = pkgs.linkFarm "plasma-marker-update" [
    {
      name = "share/plasma/shells/org.kde.plasma.desktop/contents/updates/marker.js";
      path = pkgs.writeText "marker.js" ''
        desktops().forEach(function (d) {
          d.wallpaperPlugin = "org.kde.image";
          d.currentConfigGroup = ["Wallpaper", "org.kde.image", "General"];
          d.writeConfig("Image", "${uri}");
        });
      '';
    }
  ];
  locked = settings: {
    inherit settings;
    locks = lib.flatten (
      lib.mapAttrsToList (dir: keys: map (key: "/${dir}/${key}") (builtins.attrNames keys)) settings
    );
  };
in
{
  options = {
    desktop.colour = lib.mkOption {
      type = lib.types.enum (builtins.attrNames colours);
      default = "teal";
      description = "The colour of the marker the session shows on the desktop, the lock screen and the login screen.";
    };
    nails.identity = lib.mkOption {
      type = lib.types.enum [
        "shared"
        "own"
      ];
      default = "shared";
      description = "Whose host name, machine-id and addresses the session shows the network: the decoy's, which every entry hands over, or its own. `init` sets it from the volume's settings (`identity own`); with \"own\" a router's log shows a second computer on the decoy's network card.";
    };
  };

  config = {
    boot = {
      loader = {
        grub.enable = lib.mkForce false;
        systemd-boot.enable = lib.mkForce false;
        generic-extlinux-compatible.enable = lib.mkForce false;
      };
      initrd.enable = lib.mkForce false;
      resumeDevice = lib.mkForce "";
    };
    system = {
      etc.overlay.enable = lib.mkForce false;
      nixos-init.enable = lib.mkForce false;
    };

    # nails-init mounts it before stage 2 starts; NixOS needs to know of it.
    # The highest priority there is: a configuration's own mkForce or
    # mkVMOverride cannot replace or add to it. `init` also checks the result.
    fileSystems = lib.mkOverride 0 {
      "/" = {
        device = "/dev/mapper/nails-root";
        fsType = "ext4";
        options = [ "nodiscard" ];
      };
    };
    swapDevices = lib.mkOverride 0 [ ];

    systemd = {
      shutdown.nails-power-off = lib.mkForce "/usr/local/sbin/nails-init";

      # No user manager runs a timer in the session. nails-init masks
      # timers.target in /run/systemd/user, but NixOS installs the user unit in
      # /etc/systemd/user, which outranks /run: the system masks it itself.
      user.units."timers.target".enable = lib.mkForce false;

      # A USBGuard the configuration enables also reads the rule that allows
      # the volume's disk (volumeRule above).
      # Only when it is on: no unit at all otherwise.
      services = lib.mkMerge [
        (lib.mkIf usbguard.enable {
          usbguard.serviceConfig = {
            ExecStartPre = [ "+${volumeRule}" ];
            ExecStart = lib.mkForce "${usbguard.package}/bin/usbguard-daemon -P -k -c ${daemonConf}";
          };
        })
        {
          # The session's quick endings: `nails listen` powers off on the
          # chord (Ctrl+Alt+Backspace twice within two seconds) or a lid's
          # close, and on any error of its own, a keyboard or a lid it cannot
          # read among them. It writes no file; a device with neither that it
          # cannot read is left out with a line in the session's journal.
          # nails-init's posture writes the same unit into
          # /run/systemd/system.control for every family, cloned systems
          # included, and that copy outranks this one; this one keeps the
          # configuration's own word. A listener that ends in any way, a failure, a start that
          # did not happen, a `kill` or a `systemctl stop` alike, powers off
          # (FailureAction and SuccessAction). It has no default dependencies,
          # so an orderly shutdown (logind's own power-off on the same lid's
          # close among them) never stops it: its power-off and the sync
          # before it go on to the end, and the chord still works while a
          # shutdown hangs.
          nails-endings = {
            enable = lib.mkForce true;
            description = "Power off on the chord or a lid's close";
            wantedBy = lib.mkForce [ "multi-user.target" ];
            unitConfig = {
              DefaultDependencies = lib.mkForce false;
              FailureAction = lib.mkForce "poweroff-force";
              SuccessAction = lib.mkForce "poweroff-force";
            };
            serviceConfig = {
              ExecStart = lib.mkForce "/usr/local/sbin/nails listen";
              Restart = lib.mkForce "no";
              StandardOutput = lib.mkForce "null";
              StandardError = lib.mkForce "journal";
              # Longer than the limit of a power-off that hangs.
              TimeoutStopSec = lib.mkForce "40s";
            };
          };
        }
      ];
    };

    # A USB disk takes no stop at the power-off unless sd manages its shutdown,
    # and then counts an unsafe shutdown: a disk on USB (usb-storage, its ums-*
    # sub-drivers or uas) gets the stop (SYNCHRONIZE CACHE, then START STOP
    # UNIT). The match is sd disks alone. The fence keeps every other disk
    # read-only, and a stop writes no block.
    services = {
      # Avahi announces the running system's host name, not one of the
      # configuration's. NixOS 26.11 renamed the option.
      avahi =
        let
          name = lib.mkIf shared (lib.mkForce "");
        in
        if options.services.avahi ? settings then
          { settings.server.host-name = name; }
        else
          { hostName = name; };

      udev.extraRules = ''
        ACTION=="add", SUBSYSTEM=="scsi_disk", SUBSYSTEMS=="usb", ATTR{manage_shutdown}="1"
      '';

      # Where the configuration runs UPower: at a critical battery the system
      # powers off, never hibernates or sleeps (which would write the session
      # to a disk or keep it in RAM), and does so at 5 %, early enough to end
      # in order. UPower takes the levels only in descending order (it falls
      # back to its own otherwise), so all three are set. Nothing here turns
      # UPower on.
      upower = {
        criticalPowerAction = lib.mkForce "PowerOff";
        usePercentageForPolicy = lib.mkForce true;
        percentageLow = lib.mkForce 20;
        percentageCritical = lib.mkForce 10;
        percentageAction = lib.mkForce 5;
      };
    };

    programs.dconf.profiles = lib.mkIf config.programs.dconf.enable {
      user.databases = [
        (locked {
          "org/gnome/desktop/background" = {
            picture-uri = uri;
            picture-uri-dark = uri;
            picture-options = "zoom";
            primary-color = colour.hex;
          };
          "org/gnome/desktop/screensaver" = {
            picture-uri = uri;
            picture-options = "zoom";
            primary-color = colour.hex;
          };
          "org/gnome/desktop/interface".accent-color = colour.accent;
        })
      ];
      gdm.databases = [ (locked { "org/gnome/login-screen".logo = "${logo}"; }) ];
    };

    environment = lib.mkMerge [
      (lib.mkIf config.services.desktopManager.plasma6.enable {
        systemPackages = [ plasma ];
        pathsToLink = [ "/etc/xdg" ];
      })
      # The entry writes the decoy's /etc/hostname and /etc/machine-id into
      # this root, plain files which systemd reads at its start: this
      # configuration makes neither. `networking.hostName` keeps its value,
      # which other modules of the configuration may read.
      (lib.mkIf shared {
        etc = {
          hostname.enable = lib.mkForce false;
          machine-id.enable = lib.mkForce false;
        };
      })
    ];
  };
}

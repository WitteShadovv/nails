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
# `nails-kexec init` adds this module to the operator's own configuration, so
# every setting that configuration may make otherwise is forced. The file
# systems are replaced as a whole: any other mount of the configuration (a
# /boot or a /home of the decoy's) would be a decoy disk, which the fence
# denies. After the evaluation, `init` reads the result (init-check.nix) and
# refuses unless every boot loader the configuration knows, the initrd, the
# etc overlay and nixos-init are off, the file systems are this root alone,
# there is no swap and no specialisation, the boot loader program is the
# default, and the hook and the timers' mask are as set here.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  usbguard = config.services.usbguard;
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
    file=${lib.escapeShellArg (toString ruleFile)}
    [ -e "$file" ] || touch "$file"
    ln -s "$file" "$dir/0-rules.conf"
    folder=${lib.escapeShellArg (if ruleFolder == null then "" else toString ruleFolder)}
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
in
{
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
    services = lib.mkIf usbguard.enable {
      usbguard.serviceConfig = {
        ExecStartPre = [ "+${volumeRule}" ];
        ExecStart = lib.mkForce "${usbguard.package}/bin/usbguard-daemon -P -k -c ${daemonConf}";
      };
    };
  };

  # A USB disk takes no stop at the power-off unless sd manages its shutdown,
  # and then counts an unsafe shutdown: a disk on USB (usb-storage, its ums-*
  # sub-drivers or uas) gets the stop (SYNCHRONIZE CACHE, then START STOP
  # UNIT). The match is sd disks alone. The fence keeps every other disk
  # read-only, and a stop writes no block.
  services.udev.extraRules = ''
    ACTION=="add", SUBSYSTEM=="scsi_disk", SUBSYSTEMS=="usb", ATTR{manage_shutdown}="1"
  '';
}

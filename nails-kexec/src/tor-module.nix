# The hidden session's Tor mode: Tails' packet filter (tor-ferm.conf, the
# rules of tails-ferm.conf with the rows of users and interfaces this system
# does not have deleted, nails-kexec/tests/tor_ferm.rs) around a local tor.
# Every system of a volume imports this module; it does nothing unless
# `nails.network` is "tor", which `init` sets from the volume's settings
# (`network tor` in etc/nails/kexec.conf).
#
# The rules do not depend on tor: IPv4 output is dropped but tor's own TCP,
# uid 1000's TCP is redirected to tor's TransPort and its DNS to tor's
# DNSPort, the LAN stays reachable in clear but for DNS and NetBIOS, IPv6 is
# dropped whole. While tor starts, or after it dies, the redirect meets a
# closed port and nothing leaves. Three wiring points are this module's, not
# Tails': the rules load before network-pre.target and a failed load powers
# off (no rules, no session); the unit has no stop action, since NixOS's
# flushes the rules (`ferm -F`); no other firewall, resolver or DHCP hook
# may change the rules or resolv.conf.
{ config, lib, ... }:
let
  # tor's ports as Tails' torrc has them, so the rules need no port edits.
  isolated = port: {
    addr = "127.0.0.1";
    inherit port;
    IsolateDestAddr = true;
    IsolateDestPort = true;
  };
in
{
  options.nails.network = lib.mkOption {
    type = lib.types.enum [
      "none"
      "tor"
    ];
    default = "none";
    description = "The hidden session's network mode: none (the configuration's own) or tor.";
  };

  config = lib.mkIf (config.nails.network == "tor") {
    systemd.services.ferm = {
      unitConfig.FailureAction = "poweroff";
      serviceConfig.ExecStop = lib.mkForce [ ];
    };

    networking = {
      firewall.enable = lib.mkForce false;
      nftables.enable = lib.mkForce false;
      resolvconf.enable = lib.mkForce false;
      nameservers = lib.mkForce [ "127.0.0.1" ];
      dhcpcd.extraConfig = "nohook resolv.conf";
      networkmanager.dns = lib.mkForce "none";
    };
    environment.etc = {
      "resolv.conf".text = lib.mkForce "nameserver 127.0.0.1\n";
      # The marker `activate` looks for in the profile it boots: a volume
      # whose settings ask for the mode boots only a system built with it.
      "nails/network-mode".text = "tor\n";
    };

    services = {
      ferm = {
        enable = true;
        config = builtins.readFile ./tor-ferm.conf;
      };
      resolved.enable = lib.mkForce false;
      tor = {
        enable = true;
        client.enable = true;
        settings = {
          SOCKSPort = lib.mkForce [ (isolated 9050) ];
          TransPort = lib.mkForce [ (isolated 9040) ];
          DNSPort = lib.mkForce [ (isolated 5353) ];
          AutomapHostsOnResolve = true;
          AvoidDiskWrites = true;
          ControlPort = lib.mkForce [ ];
        };
      };
    };
  };
}

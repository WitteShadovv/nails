# The hidden session's Tor mode: Tails' packet filter (tor-ferm.conf, the
# rules of tails-ferm.conf with the rows of users and interfaces this system
# does not have deleted, nix/kexec-tests/py/tests/test_tor_ferm.py) around
# a local tor.
# Every system of a volume imports this module; it does nothing unless
# `nails.network` is "tor", which `init` sets from the volume's settings
# (`network tor` in etc/nails/kexec.conf).
#
# The rules do not depend on tor: IPv4 output is dropped but tor's own TCP,
# uid 1000's TCP is redirected to tor's TransPort and its DNS to tor's
# DNSPort, the LAN stays reachable in clear but for DNS and NetBIOS, IPv6 is
# dropped whole. While tor starts, or after it dies, the redirect meets a
# closed port and nothing leaves. The wiring is this module's, not Tails':
# - the rules load before basic.target, without default dependencies, so
#   every unit with them (dhcpcd, wpa_supplicant) starts after the rules,
#   and before network-pre.target for networkd and NetworkManager; both
#   targets require the unit, and a failed load powers off (no rules, no
#   session);
# - the unit has no stop action, since NixOS's flushes the rules
#   (`ferm -F`);
# - ferm loads through the nftables-backed iptables tools: kernels from
#   6.17 on have no legacy xtables tables, and ferm prefers the legacy
#   tools wherever it finds them;
# - forwarding is switched off at runtime before basic.target, and two
#   nftables tables of their own drop every frame a bridge would forward
#   and every packet the kernel would route, whatever other rows or
#   switches allow it: a bridge's frames meet no iptables rule, of any
#   ethertype (no br_netfilter);
# - no user but root may add, change, apply or activate a NetworkManager
#   profile without the administrator's password (tor-polkit.rules): such
#   a user could bridge the wired card to a tap of its own, redirect frames
#   with a tc action, share a connection or send chosen bytes in the DHCP
#   host name and client id, past the rules;
# - no other firewall, resolver or DHCP hook may change the rules or
#   resolv.conf.
#
# Known limit: NixOS's name service cache daemon (nsncd) runs as its own
# user, which Tails' rules give no DNS, so libc name lookups fail in the
# mode; programs that resolve through tor's SOCKS port (Tor Browser) work.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  # The iptables tools under their plain names, each the nftables-backed
  # one, and no legacy tool beside them.
  iptablesNft = pkgs.runCommand "iptables-nft-only" { } ''
    mkdir -p $out/bin
    for family in iptables ip6tables; do
      for verb in "" -restore -save; do
        ln -s ${pkgs.iptables}/bin/$family-nft$verb $out/bin/$family$verb
      done
    done
  '';

  # init-check.nix builds the same file from the same text.
  resolvText = "nameserver 127.0.0.1\n";

  fenceTables = pkgs.writeText "nails-tor-fence.nft" ''
    table bridge nails-tor {
      chain forward {
        type filter hook forward priority -300; policy drop;
      }
    }
    table inet nails-tor {
      chain forward {
        type filter hook forward priority -300; policy drop;
      }
    }
  '';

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
      unitConfig = {
        DefaultDependencies = false;
        FailureAction = "poweroff";
      };
      before = [
        "basic.target"
        "network-pre.target"
        "shutdown.target"
      ];
      conflicts = [ "shutdown.target" ];
      wantedBy = [ "basic.target" ];
      requiredBy = [
        "basic.target"
        "network-pre.target"
      ];
      serviceConfig.ExecStop = lib.mkForce [ ];
    };
    environment.systemPackages = [ iptablesNft ];
    # No forwarding at runtime, whatever set it: without it a bridged or
    # routed guest cannot route out past the rules. And the fence tables:
    # a drop in any base chain of a hook is final, so no row another tool
    # adds (NetworkManager's for a shared connection) lets a forwarded
    # packet or a bridged frame through. After the sysctl unit, before
    # anything that could start a guest; a failure powers off, a kernel
    # without nftables for bridges too.
    systemd.services.no-forwarding = {
      unitConfig = {
        DefaultDependencies = false;
        FailureAction = "poweroff";
      };
      after = [ "systemd-sysctl.service" ];
      before = [
        "basic.target"
        "network-pre.target"
        "shutdown.target"
      ];
      conflicts = [ "shutdown.target" ];
      wantedBy = [ "basic.target" ];
      requiredBy = [
        "basic.target"
        "network-pre.target"
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        for f in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/*/forwarding \
          /proc/sys/net/ipv6/conf/*/forwarding; do
          echo 0 > "$f"
        done
        ${pkgs.nftables}/bin/nft -f ${fenceTables}
      '';
    };

    networking = {
      firewall.enable = lib.mkForce false;
      nftables.enable = lib.mkForce false;
      resolvconf.enable = lib.mkForce false;
      nameservers = lib.mkForce [ "127.0.0.1" ];
      dhcpcd.extraConfig = "nohook resolv.conf";
      networkmanager.dns = lib.mkForce "none";
      # Without polkit NetworkManager would allow every request.
      networkmanager.settings.main.auth-polkit = lib.mkForce true;
    };
    environment.etc = {
      # By source, which init-check.nix compares: the store path of the
      # file beside this one.
      "polkit-1/rules.d/00-nails-tor-network.rules".source = ./tor-polkit.rules;
      # By source alone: a forced text would force the source NixOS
      # derives from it too, and the two would clash.
      "resolv.conf".source = lib.mkForce (pkgs.writeText "nails-tor-resolv.conf" resolvText);
      # The marker `activate` looks for in the profile it boots: a volume
      # whose settings ask for the mode boots only a system built with it.
      "nails/network-mode".text = "tor\n";
    };

    services = {
      ferm = {
        enable = true;
        package = pkgs.ferm.override { iptables = iptablesNft; };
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

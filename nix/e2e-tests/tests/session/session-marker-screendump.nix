# The volume system's session marker, seen on the screen (hidden-module.nix).
#
# Each desktop boots with the marker part of the hidden module (its options
# and its `programs` and `environment` settings; the rest of that module
# makes a system that boots only through nails-init) and is read from QEMU's
# screendump, pixel by pixel, in the default colour (teal):
#
#   GNOME   the GDM greeter shows the logo as a small tile (GNOME Shell 50
#           draws it 48 px high: 2304 pixels), at least 1000 teal pixels
#           and under a fifth of the screen, so it cannot cover the login
#           dialog; a second boot logs in by itself, and its desktop and
#           then its lock screen are mostly teal
#   Plasma  the desktop (autologin) and the lock screen are mostly teal,
#           and the locker shows the shell's lock screen, not its fallback
#
# Each lock screen is read once logind reports the session locked; GNOME's
# after the blank screen it shows first.
#
# A pixel counts as teal when green and blue both exceed red by 15 and stay
# within 20 of each other: both stripes of the pattern pass, and so do they
# blurred or dimmed (GNOME's overview and lock screen); GNOME's grey and
# Plasma's blue default wallpapers do not. The screenshots are kept in the
# test's output.
{ pkgs, ... }:
let
  module = ../../../../nails-kexec/src/hidden-module.nix;
  # The module system passes a function only the arguments it names.
  markerOnly = pkgs.lib.setFunctionArgs (
    args:
    let
      hidden = import module args;
    in
    {
      inherit (hidden) options;
      config = { inherit (hidden.config) programs environment; };
    }
  ) (pkgs.lib.functionArgs (import module));

  user = {
    users.users.alice = {
      isNormalUser = true;
      password = "marker";
      uid = 1000;
    };
    virtualisation.memorySize = 3072;
    virtualisation.cores = 2;
  };
in
{
  name = "session-marker-screendump";
  meta.tags = [ "session" ];
  # Three boots one after the other.
  globalTimeout = 1800;

  nodes = {
    # The greeter without a login, and then a second boot with autologin:
    # typing a login into the greeter raced with its prompt.
    greeter = {
      imports = [
        markerOnly
        user
      ];
      services = {
        displayManager.gdm.enable = true;
        desktopManager.gnome.enable = true;
      };
    };

    gnome = {
      imports = [
        markerOnly
        user
      ];
      services = {
        displayManager = {
          gdm.enable = true;
          autoLogin = {
            enable = true;
            user = "alice";
          };
        };
        desktopManager.gnome.enable = true;
      };
    };

    plasma = {
      imports = [
        markerOnly
        user
      ];
      services = {
        displayManager = {
          sddm.enable = true;
          sddm.wayland.enable = true;
          defaultSession = "plasma";
          autoLogin = {
            enable = true;
            user = "alice";
          };
        };
        desktopManager.plasma6.enable = true;
      };
      environment.plasma6.excludePackages = [ pkgs.kdePackages.plasma-welcome ];
    };
  };

  testScript = ''
    import os


    def teal_share(machine, name):
        """The share of teal pixels on the screen now; keeps the screen as <name>.ppm."""
        path = os.path.join(machine.out_dir, f"{name}.ppm")
        machine.send_monitor_command(f"screendump {path}")
        with open(path, "rb") as f:
            data = f.read()
        # P6 header: magic, width, height, maximum, each followed by white space.
        fields = []
        pos = 0
        while len(fields) < 4:
            while data[pos : pos + 1].isspace():
                pos += 1
            start = pos
            while not data[pos : pos + 1].isspace():
                pos += 1
            fields.append(data[start:pos])
        pos += 1
        assert fields[0] == b"P6" and fields[3] == b"255", fields
        width, height = int(fields[1]), int(fields[2])
        pixels = data[pos : pos + 3 * width * height]
        teal = 0
        for i in range(0, len(pixels), 3):
            r, g, b = pixels[i], pixels[i + 1], pixels[i + 2]
            if g >= r + 15 and b >= r + 15 and abs(g - b) <= 20:
                teal += 1
        share = teal / (width * height)
        print(f"{name}: {width}x{height}, teal {teal} pixels ({share:.3f})")
        return teal, share


    def wait_locked(machine):
        """Waits until logind reports alice's session locked (the shell's shield is up)."""
        machine.wait_until_succeeds(
            "for s in $(loginctl list-sessions --no-legend | awk '$3 == \"alice\" {print $1}'); do"
            " loginctl show-session $s -p LockedHint --value; done | grep -qx yes",
            timeout=120,
        )


    def wait_for_teal(machine, name, at_least):
        def mostly_teal(_last):
            return teal_share(machine, name)[1] >= at_least

        retry(mostly_teal, 240)
        machine.screenshot(name)


    with subtest("GNOME: a small logo on the greeter"):
        greeter.start()
        greeter.wait_for_unit("display-manager.service")
        # The greeter runs as gdm or, on newer GDM, as gdm-greeter.
        greeter.wait_until_succeeds("pgrep -f gnome-shell", timeout=240)

        def logo_shown(_last):
            teal, share = teal_share(greeter, "gnome-greeter")
            return teal >= 1000 and share <= 0.2

        retry(logo_shown, 240)
        greeter.screenshot("gnome-greeter")
        greeter.shutdown()

    with subtest("GNOME: the desktop after the login"):
        gnome.start()
        gnome.wait_for_unit("display-manager.service")
        gnome.wait_until_succeeds("pgrep -u alice gnome-shell", timeout=300)
        # GNOME starts in the overview; leave it once the shell takes keys.
        def desktop_shown(_last):
            gnome.send_key("esc")
            return teal_share(gnome, "gnome-desktop")[1] >= 0.6

        retry(desktop_shown, 240)
        gnome.screenshot("gnome-desktop")

    with subtest("GNOME: the lock screen"):
        gnome.succeed("loginctl lock-sessions")
        wait_locked(gnome)

        # GNOME blanks the screen once it locks; a key brings the lock screen
        # back. The blank screen shows that the next image is the lock
        # screen's, not the desktop's.
        def blank(_last):
            return teal_share(gnome, "gnome-lock")[0] == 0

        retry(blank, 120)

        def lock_shown(_last):
            gnome.send_key("shift")
            return teal_share(gnome, "gnome-lock")[1] >= 0.6

        retry(lock_shown, 240)
        gnome.screenshot("gnome-lock")
        gnome.shutdown()

    with subtest("Plasma: the desktop"):
        plasma.start()
        plasma.wait_for_unit("display-manager.service")
        plasma.wait_until_succeeds("pgrep -u alice plasmashell", timeout=300)
        try:
            wait_for_teal(plasma, "plasma-desktop", 0.6)
        except Exception:
            # What the shell saw, for the log.
            print(plasma.execute(
                "tr '\\0' '\\n' < /proc/$(pgrep -u alice -x plasmashell | head -1)/environ | grep ^XDG_;"
                " ls /etc/xdg/plasma-workspace/env /run/current-system/sw/etc/xdg/plasma-workspace/env;"
                " grep -A1 Updates /home/alice/.config/plasmashellrc;"
                " grep -A1 org.kde.image /home/alice/.config/plasma-org.kde.plasma.desktop-appletsrc;"
                " journalctl -b | grep -iE 'plasmashell.*(script|js:)' | tail -20"
            )[1])
            raise

    with subtest("Plasma: the lock screen"):
        plasma.succeed("loginctl lock-sessions")
        wait_locked(plasma)
        wait_for_teal(plasma, "plasma-lock", 0.6)
        # The shell's own lock screen, not the plain one the locker falls
        # back to when it cannot load it.
        plasma.fail("journalctl -b | grep -q 'falling back to built-in locker'")
        plasma.shutdown()
  '';
}

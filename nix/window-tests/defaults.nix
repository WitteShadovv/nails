# What a default installation of each image's desktop has and the test image
# lacks, where it runs in the session or as a service: an admission stands for
# that installation, so the trace test has to run with all of it. Each package
# comes by its hash from the snapshot the image itself was installed from, or
# for Fedora's GNOME from that snapshot itself.
#
# How the lists were made, against the image's package manifest:
#
#   debian-13-gnome  every Depends and Recommends below task-gnome-desktop.
#                    The image leaves LibreOffice out, and with it the `gnome`
#                    metapackage. Of what is missing, only these packages have
#                    a unit, a D-Bus service or a search provider (Debian's
#                    Contents index), with what they depend on.
#   fedora-44-gnome  the workstation-product-environment group and the
#                    Workstation edition's recipe (fedora-kiwi-descriptions,
#                    Workstation-Live). The image is the cloud edition with
#                    that group installed: it lacks the edition's identity
#                    package, whose presets decide which services run and which
#                    turns a GNOME Shell extension on, and Boxes, which has a
#                    D-Bus service and a search provider and brings libvirt's
#                    daemons. LibreOffice is missing too and has none of these.
#   fedora-44-kde    the kde-desktop-environment group and the KDE edition's
#                    recipe (fedora-kiwi-descriptions, KDE-Desktop-Live). The
#                    image is the cloud edition with that group installed: it
#                    lacks the edition's own release package, whose presets
#                    decide which services run, the first-run setup and the
#                    welcome page's Fedora part. LibreOffice and Media Writer
#                    are missing too and have no unit, autostart entry or D-Bus
#                    service.
#   ubuntu-26-04-gnome
#                    the installer's default selection (casper/minimal.manifest
#                    of the 26.04.1 disc). The packages the image lacks are for
#                    other languages, another kernel's and some libraries. All
#                    of its snaps are missing, and four of them have a service
#                    in the session.
{ pkgs }:
let
  inherit (pkgs) lib;
  fetch =
    bases:
    map (
      package:
      pkgs.fetchurl {
        name = builtins.replaceStrings [ "+" "~" ] [ "-" "-" ] (baseNameOf package.path);
        urls = map (base: "${base}/${package.path}") bases;
        inherit (package) hash;
      }
    );
  debs =
    fetch
      [ "https://snapshot.debian.org/archive/debian/20261201T000000Z" ]
      [
        {
          path = "pool/main/7/7zip/7zip_25.01+dfsg-1~deb13u2_amd64.deb";
          hash = "sha256-ssshC+475qECMLOLhkXXGEbRk2SxV/RP0I4aVMrhZS8="; # pragma: allowlist secret
        }
        {
          path = "pool/main/f/file-roller/file-roller_44.5-1_amd64.deb";
          hash = "sha256-Bk8Mm4vhB8RwkE2HCh60KULjL9DvsFuKt1rLBPkBsBY="; # pragma: allowlist secret
        }
        {
          path = "pool/main/libg/libgudev/gir1.2-gudev-1.0_238-6_amd64.deb";
          hash = "sha256-Pe6q4HKOBrV0bKsLj2IZhtY1XsCcoRMHGce+GQCxFxs="; # pragma: allowlist secret
        }
        {
          path = "pool/main/g/gnome-tweaks/gnome-tweaks_46.1-1_all.deb";
          hash = "sha256-tCN+LeoX6skAqE0HkQBpiBegBPr1jEd2iqjGM3HFqe8="; # pragma: allowlist secret
        }
        {
          path = "pool/main/s/seahorse/seahorse_47.0.1-2_amd64.deb";
          hash = "sha256-UGUlC6QwPGrlICAqi5clkCDRTkzN0SWdRk6c4ZwIcAs="; # pragma: allowlist secret
        }
        {
          path = "pool/main/u/user-session-migration/user-session-migration_0.4.3+nmu1_amd64.deb";
          hash = "sha256-I8JJ3ba70E8uJXhZzYb7pl6jOlqh0ko0NQVdJJt4eIU="; # pragma: allowlist secret
        }
      ];
  # The second address is where a release moves at its end of life.
  rpms =
    fetch
      [
        "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os"
        "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/44/Everything/x86_64/os"
      ]
      [
        {
          path = "Packages/f/fedora-release-kde-desktop-44-17.noarch.rpm";
          hash = "sha256-xDL/jFtMI243nDk8ZXiH1nBK11a87pa7adO4jGiGJes="; # pragma: allowlist secret
        }
        {
          path = "Packages/f/fedora-release-identity-kde-desktop-44-17.noarch.rpm";
          hash = "sha256-Uy713krKwPZXccH2q5YJ8tO2zdVT7jZAeDicxqmyOaM="; # pragma: allowlist secret
        }
        {
          path = "Packages/p/plasma-setup-6.6.4-6.fc44.x86_64.rpm";
          hash = "sha256-RIsdKSNB+Wwj4iHRiUP/JTxOWvmNjCfWM8g30dROx+4="; # pragma: allowlist secret
        }
        {
          path = "Packages/p/plasma-welcome-fedora-6.3.4-3.fc44.noarch.rpm";
          hash = "sha256-CorcugAUamimJ+hcxRuCS6sUm8plXKlt99VZrb23aQ4="; # pragma: allowlist secret
        }
      ];
  # A revision names a snap's content, which the store signs. These are the ones
  # the channels had on 2026-12-25, with the bases and the shared content first.
  snaps = lib.concatMapStringsSep "\n    " (snap: "from_store ${snap}") [
    "snapd --channel=latest/stable --revision=28332"
    "core24 --channel=latest/stable --revision=2322"
    "bare --channel=latest/stable --revision=5"
    "gtk-common-themes --channel=latest/stable/ubuntu-26.04 --revision=1535"
    "gnome-46-2404 --channel=latest/stable/ubuntu-26.04 --revision=188"
    "mesa-2404 --channel=latest/stable/ubuntu-26.04 --revision=1839"
    "desktop-security-center --channel=1/stable/ubuntu-26.04 --revision=252"
    "firefox --channel=latest/stable/ubuntu-26.04 --revision=9372"
    "firmware-updater --channel=1/stable/ubuntu-26.04 --revision=293"
    "hwctl --channel=latest/stable/ubuntu-26.04 --revision=146"
    "prompting-client --channel=1/stable/ubuntu-26.04 --revision=286"
    "snap-store --channel=2/stable/ubuntu-26.04 --revision=1522"
    "snapd-desktop-integration --channel=latest/stable/ubuntu-26.04 --revision=391"
  ];
in
{
  # Shell that installs what is missing, before the decoy is made amnesic.
  debian-13-gnome = ''
    set -eu
    DEBIAN_FRONTEND=noninteractive dpkg -i ${toString debs}
    test -z "$(dpkg --audit)"
  '';
  # Boxes takes some 150 packages with it. They come from the one repository
  # the image was installed from, the release's own, which never changes after
  # the release, and dnf checks their signatures.
  fedora-44-gnome = ''
    set -eu
    nm-online -q -t 120
    dnf -y -q --repo=fedora-release install --allowerasing \
      fedora-release-identity-workstation gnome-boxes
    grep -qx 'VARIANT_ID=workstation' /etc/os-release
    systemctl preset sshd.socket sshd.service cups.socket cups.path cups.service
  '';
  # The user is there already, so the first-run setup counts as done. The
  # edition's presets then apply as at its installation.
  fedora-44-kde = ''
    set -eu
    touch /etc/plasma-setup-done
    dnf -y --disablerepo='*' --no-gpgchecks install --allowerasing ${toString rpms}
    grep -qx 'VARIANT_ID=kde' /etc/os-release
    systemctl preset sshd.socket sshd.service cups.socket cups.path cups.service
  '';
  # nix-vm-test takes the network from NetworkManager and masks snapd: both are
  # put back. snapd looks for newer snaps at a time of its own, which is a timer
  # like those the test masks. Last, what docs/kexec-install.md tells a user of
  # Ubuntu to turn off beside rsyslog (hidden-root.nix) and apport (distro.nix).
  # The welcome of the first login counts as done, as a person finishes it once.
  # Left open it starts whoopsie's settings service again each time that ends,
  # about once a minute (ubuntu-insights page, whoopsie_bus_owner_changed).
  # The console names each step, as a failure says only that one failed.
  ubuntu-26-04-gnome = ''
    set -eux
    from_store() {
      for wait in 10 30 0; do
        if snap install "$@"; then return; fi
        sleep "$wait"
      done
      echo "The Snap Store failed: no $1 in three tries. The window was not tested."
      exit 1
    }
    rm /etc/netplan/99_config.yaml
    netplan generate
    systemctl restart NetworkManager.service
    nm-online -t 120
    systemctl unmask snapd.service snapd.socket snapd.seeded.service
    systemctl start snapd.socket snapd.service
    snap wait system seed.loaded
    ${snaps}
    snap refresh --hold=48h
    snap list
    systemctl disable --now kdump-tools.service
    su testuser -c 'umask 077; cd; mkdir -p .config/gnome-initial-setup;
      echo yes > .config/gnome-initial-setup-done;
      touch .config/gnome-initial-setup/upgrade-26.04-done'
  '';
}

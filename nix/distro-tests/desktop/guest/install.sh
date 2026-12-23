#!/bin/bash
# The install that runs inside the booted cloud image (see ../build.sh).
#
# cloud-init runs this once, from the seed disk (label CIDATA) that build.sh
# attaches: it reads image.json beside it, pins the package manager to the
# snapshot the image names, installs the desktop, adds the test user and its
# automatic login, hands the network to NetworkManager, clears what this boot
# left behind (cloud-init's state included, so that a kexec cell can still
# provision the image with a seed disc of its own), and powers off. What it did goes to the output disk (label NAILSOUT):
# `status` ("ok" or the failure), its log, the installed packages and the
# facts build.sh puts in the manifest.
set -Eeuo pipefail

seed=$(cd "$(dirname "$0")" && pwd)
image=$seed/image.json
out=/run/nails-out
disk=/dev/sda

mkdir -p "$out"
for _ in $(seq 60); do
  [ -e /dev/disk/by-label/NAILSOUT ] && break
  sleep 1
done
mount /dev/disk/by-label/NAILSOUT "$out"
# The log is copied to the output disk at the end: an open file there would
# keep the disk from unmounting.
log=/run/nails-install.log
exec > >(tee -a "$log") 2>&1

finish() {
  local status=$1
  trap - ERR
  journalctl -b --no-pager >"$out/build-journal.txt" 2>/dev/null || true
  cp "$log" "$out/install.log" || true
  printf '%s\n' "$status" >"$out/status"
  sync
  umount "$out" || umount -l "$out" || true
  echo "nails-desktop-install: $status"
  systemctl poweroff
  exit 0
}
trap 'finish "failed at line $LINENO: $BASH_COMMAND"' ERR

# One value of image.json, by its dotted path; a list prints one item a line.
get() {
  python3 - "$image" "$1" <<'PY'
import json
import sys

value = json.load(open(sys.argv[1]))
for key in sys.argv[2].split("."):
    value = value.get(key) if isinstance(value, dict) else None
if value is None:
    pass
elif isinstance(value, list):
    if value:
        print("\n".join(str(item) for item in value))
else:
    print(value)
PY
}

manager=$(get packages.manager)
desktop=$(get desktop)
user=$(get user.name)
hostname=$(get hostname)
echo "nails-desktop-install: $(get family) on $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r)"
cat /proc/cmdline

# The root partition is grown by cloud-init's growpart; show what it did.
findmnt -n -o SOURCE,FSTYPE,SIZE / || true
df -h /

# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------

apt_install() {
  export DEBIAN_FRONTEND=noninteractive
  local apt_opts=(
    -y
    -o DPkg::Lock::Timeout=900
    -o Dpkg::Options::=--force-confdef
    -o Dpkg::Options::=--force-confold
  )

  # Nothing else may run apt while this does: the first boot starts the
  # daily apt timers.
  systemctl stop apt-daily.timer apt-daily-upgrade.timer apt-daily.service \
    apt-daily-upgrade.service unattended-upgrades.service 2>/dev/null || true

  # Every package from the snapshot alone. A snapshot's Release files keep
  # the Valid-Until of the day they were taken, so apt is told not to check
  # it, here and later in the tests.
  local keyring
  keyring=$(get packages.keyring)
  rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
  python3 - "$image" "$keyring" >/etc/apt/sources.list.d/snapshot.sources <<'PY'
import json
import sys

image = json.load(open(sys.argv[1]))
stanzas = []
for source in image["packages"]["sources"]:
    stanzas.append(
        "\n".join(
            [
                "Types: deb",
                f"URIs: {source['uri']}",
                f"Suites: {source['suites']}",
                f"Components: {source['components']}",
                f"Signed-By: {sys.argv[2]}",
            ]
        )
    )
print("\n\n".join(stanzas))
PY
  cat /etc/apt/sources.list.d/snapshot.sources
  cat >/etc/apt/apt.conf.d/80snapshot <<'EOF'
// The sources name a dated archive snapshot, whose Release files are past
// their Valid-Until.
Acquire::Check-Valid-Until "false";
Acquire::Retries "5";
EOF

  # GRUB's BIOS loader lives on this disk; an upgrade of grub-pc writes it
  # there and nowhere else.
  if dpkg -s grub-pc >/dev/null 2>&1; then
    echo "grub-pc grub-pc/install_devices multiselect $disk" | debconf-set-selections
  fi

  apt-get update
  apt-get "${apt_opts[@]}" full-upgrade

  local install=() exclude=()
  mapfile -t install < <(get packages.install)
  mapfile -t exclude < <(get packages.exclude)
  apt-get "${apt_opts[@]}" install "${install[@]}" "${exclude[@]/%/-}"

  apt-get "${apt_opts[@]}" autoremove --purge
  apt-get clean

  dpkg-query -W -f '${Package}=${Version}\n' | sort >"$out/packages.txt"
  echo "nails-desktop-install: $(wc -l <"$out/packages.txt") packages installed"

  # The initramfs holds every storage driver, not only this VM's: the tests
  # boot the disk on another controller than this install.
  printf 'MODULES=most\n' >/etc/initramfs-tools/conf.d/50-test-image
  update-initramfs -u -k all

  # The BIOS loader on the disk and its modules in /boot from one GRUB.
  if [ -d /boot/grub/i386-pc ]; then
    grub-install --target=i386-pc "$disk"
  fi
  update-grub
}

dnf_install() {
  # Fedora keeps no dated snapshots, but a release's own tree never changes
  # after the release: the image installs from it alone, without the updates
  # repository, so every build gets the same packages. The metalink of the
  # release repository lists every mirror of that tree, so one mirror that is
  # down costs a retry, not the build. dnf5 also reads repositories from
  # /usr/share/dnf5/repos.d, so every other repository is turned off by name.
  # The stock repository's key, the last resort below.
  stock_key=$(grep -h '^gpgkey=' /etc/yum.repos.d/fedora.repo /usr/share/dnf5/repos.d/fedora.repo 2>/dev/null |
    head -n 1 | cut -d= -f2- |
    sed -e "s/\$releasever/$(get release)/g" -e "s/\$basearch/x86_64/g") || true
  echo "stock key: ${stock_key:-none}"
  export stock_key
  rm -f /etc/yum.repos.d/*.repo
  python3 - "$image" >/etc/yum.repos.d/nails-release.repo <<'PY'
import glob
import json
import os
import sys

image = json.load(open(sys.argv[1]))
release = image["release"]
for repo in image["packages"]["repos"]:
    # The key file the image names, else the release's keys wherever the
    # image's fedora-gpg-keys put them: Fedora 45's cloud image has nothing
    # in /etc/pki/rpm-gpg.
    keys = [repo["gpgkey"].removeprefix("file://")]
    for top in ("/etc/pki", "/usr/share/pki", "/usr/lib/pki", "/usr/share"):
        keys += sorted(
            glob.glob(f"{top}/**/RPM-GPG-KEY-fedora-{release}-*", recursive=True)
        )
    keys = list(dict.fromkeys(k for k in keys if os.path.isfile(k)))
    if keys:
        repo["gpgkey"] = " ".join("file://" + k for k in keys)
    elif os.environ.get("stock_key"):
        repo["gpgkey"] = os.environ["stock_key"]
    else:
        sys.exit(f"no key for Fedora {release} on the image")
    print(f"[{repo['id']}]")
    print(f"name={repo['id']}")
    print(f"metalink={repo['metalink']}")
    print("enabled=1")
    print("gpgcheck=1")
    print(f"gpgkey={repo['gpgkey']}")
    print("skip_if_unavailable=False")
    print()
PY
  cat /etc/yum.repos.d/nails-release.repo

  local install=() exclude=() repos=()
  mapfile -t repos < <(python3 -c 'import json, sys
for repo in json.load(open(sys.argv[1]))["packages"]["repos"]:
    print(repo["id"])' "$image")
  local opts=(-y --setopt=retries=10 --setopt=timeout=120 "--disablerepo=*")
  for repo in "${repos[@]}"; do
    opts+=("--enablerepo=$repo")
  done
  mapfile -t install < <(get packages.install)
  mapfile -t exclude < <(get packages.exclude)
  for pattern in "${exclude[@]}"; do
    opts+=("--exclude=$pattern")
  done

  # The downloads, some 3 GB for a desktop, go to a disk of their own (see
  # ../build.sh). On the image's btrfs, the fstrim at the end of this script
  # discarded them in some builds and not in others, although dnf had deleted
  # them, and the compressed image then carried them. keepcache holds them
  # until the check below has seen that they went to that disk.
  local cache=/var/cache/libdnf5
  mkfs.ext4 -q /dev/disk/by-id/virtio-nailscache
  mkdir -p "$cache"
  mount -o context=system_u:object_r:rpm_var_cache_t:s0 /dev/disk/by-id/virtio-nailscache "$cache"
  opts+=(--setopt=keepcache=1)

  dnf "${opts[@]}" distro-sync
  dnf "${opts[@]}" install "${install[@]}"
  [ -n "$(find "$cache" -name '*.rpm' -print -quit)" ] ||
    finish "failed: dnf's downloads did not go to the disk at $cache"
  du -sh "$cache"
  dnf clean all
  umount "$cache"

  rpm -qa --qf '%{NAME}=%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort >"$out/packages.txt"
  echo "nails-desktop-install: $(wc -l <"$out/packages.txt") packages installed"

  # The initramfs holds every storage driver, not only this VM's.
  dracut --regenerate-all --force --no-hostonly
}

pacman_install() {
  # The live keyring comes from pacman-init.service at the first boot.
  timeout 600 systemctl is-system-running --wait || true
  systemctl is-active pacman-init.service || systemctl start pacman-init.service || true

  printf 'Server = %s\n' "$(get packages.server)" >/etc/pacman.d/mirrorlist
  cat /etc/pacman.d/mirrorlist
  # The archive is one server that stalls under load (see arch-install).
  sed -i \
    -e 's/^#\?ParallelDownloads.*/ParallelDownloads = 3/' \
    -e '/^\[options\]/a DisableDownloadTimeout' \
    /etc/pacman.conf

  local install=()
  mapfile -t install < <(get packages.install)
  pacman -Sy --noconfirm archlinux-keyring
  pacman -Su --noconfirm
  pacman -S --noconfirm --needed "${install[@]}"
  pacman -Scc --noconfirm
  find /var/cache/pacman/pkg -mindepth 1 -delete

  pacman -Q | sed 's/ /=/' | sort >"$out/packages.txt"
  echo "nails-desktop-install: $(wc -l <"$out/packages.txt") packages installed"

  # The initramfs holds every storage driver, not only this VM's.
  sed -i '/^HOOKS=/ s/ autodetect//' /etc/mkinitcpio.conf
  grep '^HOOKS=' /etc/mkinitcpio.conf
  mkinitcpio -P
  if [ -d /boot/grub ]; then
    grub-mkconfig -o /boot/grub/grub.cfg
  fi

  # A desktop user administers the machine through the wheel group.
  printf '%%wheel ALL=(ALL:ALL) ALL\n' >/etc/sudoers.d/10-wheel
  chmod 0440 /etc/sudoers.d/10-wheel
}

case "$manager" in
  apt) apt_install ;;
  dnf) dnf_install ;;
  pacman) pacman_install ;;
  *) finish "unknown package manager '$manager'" ;;
esac

# ---------------------------------------------------------------------------
# The test user and its automatic login
# ---------------------------------------------------------------------------

groups=()
while read -r group; do
  [ -n "$group" ] || continue
  if getent group "$group" >/dev/null; then
    groups+=("$group")
  fi
done < <(get user.groups)
useradd -m -s /bin/bash -c "Test User" -G "$(
  IFS=,
  echo "${groups[*]}"
)" "$user"
printf '%s:%s\n' "$user" "$(get user.password)" | chpasswd
id "$user"

home=$(getent passwd "$user" | cut -d: -f6)
install -d -o "$user" -g "$user" -m 0700 "$home/.config"
# GNOME's first-login setup counts as done.
printf 'yes' >"$home/.config/gnome-initial-setup-done"
chown "$user:$user" "$home/.config/gnome-initial-setup-done"

dm=$(get session.displayManager)
case "$dm" in
  gdm)
    # Debian reads daemon.conf, Ubuntu custom.conf, Fedora and Arch
    # /etc/gdm/custom.conf.
    conf=
    for candidate in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
      if [ -e "$candidate" ]; then
        conf=$candidate
        break
      fi
    done
    if [ -z "$conf" ]; then
      if [ -d /etc/gdm3 ]; then conf=/etc/gdm3/custom.conf; else conf=/etc/gdm/custom.conf; fi
      install -d "$(dirname "$conf")"
    fi
    cat >"$conf" <<EOF
# The test image logs its test user in at boot.
[daemon]
AutomaticLoginEnable=true
AutomaticLogin=$user
EOF
    echo "automatic login in $conf"
    unit=gdm.service
    ;;
  sddm | plasmalogin)
    # Fedora 44 moved KDE from SDDM to the Plasma Login Manager: take the
    # one the desktop installed.
    for candidate in "$dm" plasmalogin sddm; do
      if systemctl cat "$candidate.service" >/dev/null 2>&1; then
        dm=$candidate
        break
      fi
    done
    echo "display manager: $dm"
    install -d "/etc/$dm.conf.d"
    cat >"/etc/$dm.conf.d/50-test-image.conf" <<EOF
# The test image logs its test user in at boot.
[Autologin]
User=$user
Session=$(get session.desktopFile)
EOF
    unit=$dm.service
    ;;
  *) finish "unknown display manager '$dm'" ;;
esac
systemctl enable --force "$unit"
systemctl set-default graphical.target

# A test VM idles for long stretches: no screen lock, no blanking and no
# automatic suspend, which would stop the VM in the middle of a test.
if [ "$desktop" = gnome ]; then
  install -d /etc/dconf/profile /etc/dconf/db/local.d
  if [ ! -e /etc/dconf/profile/user ]; then
    printf 'user-db:user\nsystem-db:local\n' >/etc/dconf/profile/user
  elif ! grep -qx 'system-db:local' /etc/dconf/profile/user; then
    printf 'system-db:local\n' >>/etc/dconf/profile/user
  fi
  cat >/etc/dconf/db/local.d/50-test-image <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 0

[org/gnome/desktop/screensaver]
lock-enabled=false

[org/gnome/settings-daemon/plugins/power]
sleep-inactive-ac-type='nothing'
sleep-inactive-battery-type='nothing'
EOF
  # The login screen's own session suspends too.
  if [ -e /etc/dconf/profile/gdm ] && grep -q '^system-db:gdm' /etc/dconf/profile/gdm; then
    install -d /etc/dconf/db/gdm.d
    cat >/etc/dconf/db/gdm.d/50-test-image <<'EOF'
[org/gnome/settings-daemon/plugins/power]
sleep-inactive-ac-type='nothing'
sleep-inactive-battery-type='nothing'
EOF
  fi
  dconf update
fi

if [ "$desktop" = kde ]; then
  install -d /etc/xdg
  cat >/etc/xdg/kscreenlockerrc <<'EOF'
[Daemon]
Autolock=false
LockOnResume=false
EOF
  cat >/etc/xdg/powerdevilrc <<'EOF'
[AC][SuspendAndShutdown]
AutoSuspendAction=0

[AC][Display]
TurnOffDisplayWhenIdle=false
DimDisplayWhenIdle=false
EOF
fi

# ---------------------------------------------------------------------------
# What a desktop install has and the cloud image does not
# ---------------------------------------------------------------------------

# NetworkManager manages the network, as on a desktop install: no
# configuration of the cloud image's own stays behind.
if [ -d /etc/netplan ]; then
  rm -f /etc/netplan/*.yaml
  printf 'network:\n  version: 2\n  renderer: NetworkManager\n' >/etc/netplan/01-network-manager-all.yaml
  chmod 600 /etc/netplan/01-network-manager-all.yaml
fi
rm -f /etc/network/interfaces.d/50-cloud-init /etc/systemd/network/*cloud-init*
if systemctl is-enabled systemd-networkd.service >/dev/null 2>&1; then
  systemctl disable systemd-networkd.service systemd-networkd.socket 2>/dev/null || true
fi

printf '%s\n' "$hostname" >/etc/hostname
cat >/etc/hosts <<EOF
127.0.0.1	localhost
127.0.1.1	$hostname

# The following lines are desirable for IPv6 capable hosts
::1     localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
EOF

# The network belongs to NetworkManager, as on a desktop install.
systemctl enable NetworkManager.service

# cloud-init stays installed, so that a kexec cell can provision the image
# with a seed disc of its own, but forgets this build: with no seed it finds
# no data source and stays out of the boot. The SSH host keys stay, so that
# sshd starts on every family without cloud-init making them.
rm -f /etc/sudoers.d/90-cloud-init-users
cloud-init clean --logs || rm -rf /var/lib/cloud /var/log/cloud-init.log /var/log/cloud-init-output.log

# The facts build.sh records.
{
  echo "kernel=$(find /lib/modules -mindepth 1 -maxdepth 1 -printf "%f\n" | sort -V | tail -n 1)"
  case "$desktop" in
    gnome) echo "desktop-version=$(gnome-shell --version 2>/dev/null || true)" ;;
    kde) echo "desktop-version=$(plasmashell --version 2>/dev/null || true)" ;;
  esac
  echo "default-target=$(systemctl get-default)"
  echo "root-size=$(df -B1 --output=used / | tail -n 1 | tr -d ' ')"
} >"$out/facts.txt"
cat "$out/facts.txt"

# ---------------------------------------------------------------------------
# What this boot left behind
# ---------------------------------------------------------------------------

# Each test boot starts like the stock cloud images: a machine ID made at
# boot, no logins, no journal, no seed.
truncate -s 0 /etc/machine-id
if [ -f /var/lib/dbus/machine-id ] && [ ! -L /var/lib/dbus/machine-id ]; then
  rm -f /var/lib/dbus/machine-id
fi
rm -f /var/lib/systemd/random-seed
for log in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
  [ -e "$log" ] && truncate -s 0 "$log"
done
rm -f /var/lib/wtmpdb/wtmp.db /var/lib/lastlog/lastlog2.db
rm -rf /var/lib/dhcp/* /var/lib/NetworkManager/*.lease
journalctl --relinquish-var 2>/dev/null || true
rm -rf /var/log/journal/*

fstrim -av || true
finish ok

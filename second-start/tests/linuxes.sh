#!/bin/sh
# Fetches another Linux the way containers have it and types the public lines on it, see linuxes.py.
# It needs root, docker or podman, Nix, and OpenSSH 10.6:   just linux docker.io/library/archlinux
set -eu
here=$(dirname "$(realpath "$0")") d=$(mktemp -d /var/tmp/linux.XXXXXX)
box=$(command -v docker || command -v podman)
trap '$box rm -f "${d##*/}" > /dev/null; rm -rf "$d"' EXIT
nix-build "$here/.." -A signed -o "$d/signed"
nix-build "$here/.." -A sessions.certs -o "$d/certs"
# what an ordinary computer has and a container has not
$box run --network host --name "${d##*/}" "$1" sh -c '
  if type apt-get; then apt-get update; apt-get -y install sudo curl openssl openssh-client ca-certificates
  elif type dnf; then dnf -y install sudo curl openssl openssh openssh-clients util-linux passwd ca-certificates
  elif type pacman; then pacman -Syu --noconfirm sudo curl openssh ca-certificates
  elif type zypper; then zypper -n install sudo curl openssl openssh util-linux shadow ca-certificates-mozilla
  elif type xbps-install; then xbps-install -Syu xbps; xbps-install -yu
    mkdir -p /usr/local/share/ca-certificates; xbps-install -y bash sudo curl openssh ca-certificates
  elif type apk; then apk add bash sudo curl openssh coreutils findutils shadow ca-certificates
  fi' > "$d/log" 2>&1 || { tail -n 20 "$d/log"; exit 1; }
mkdir "$d/linux"
$box export "${d##*/}" | tar -xC "$d/linux"
python3 -uI "$here/linuxes.py" "$d/signed" "$d/certs" "$here/internet.py" "$here/../maker/new-key.sh" "$d/linux"

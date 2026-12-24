# The hidden root and the decoy's posture for the trace test on a desktop
# image (distro.nix). The image has one disk, the decoy, so the hidden root's
# backing file sits on a tmpfs below /run, which never reaches the decoy disk.
# LUKS is used on top where cryptsetup ships, plain ext4 on a loop device
# otherwise: the trace test reads the decoy disk alone. Every name is neutral
# ("data", "blk").
{
  # Shell that creates and mounts the hidden root at /mnt/data. Idempotent: when
  # the root is still mounted it is reused as is, never re-formatted; after a
  # session's power-off it is gone and a fresh one is made.
  setupHiddenRoot = ''
    set -eu

    mountpoint=/mnt/data
    store=/run/blk
    backing="$store/data.img"

    if mountpoint -q "$mountpoint"; then
      echo "Hidden root already mounted at $mountpoint"
    else
      # A RAM-backed home for the backing file. The cap only bounds growth: the
      # 1 GiB image is sparse, so only what is written consumes memory.
      mkdir -p "$store"
      if ! mountpoint -q "$store"; then
        mount -t tmpfs -o size=1200m,mode=0700 tmpfs "$store"
      fi
      truncate -s 1G "$backing"
      loop=$(losetup --show -f "$backing")
      printf '%s\n' "$loop" > /run/blk.dev

      if command -v cryptsetup >/dev/null 2>&1; then
        echo 'cryptsetup present: backing the hidden root with LUKS'
        # PBKDF2 with --iter-time 1 keeps formatting fast and avoids Argon2's
        # memory cost in a small VM; acceptable for a test passphrase.
        echo -n 'test-passphrase' | cryptsetup luksFormat -q --type luks2 \
          --pbkdf pbkdf2 --iter-time 1 "$loop" -
        echo -n 'test-passphrase' | cryptsetup luksOpen --key-file - "$loop" data
        mkfs.ext4 -q /dev/mapper/data
        mkdir -p "$mountpoint"
        mount /dev/mapper/data "$mountpoint"
      else
        echo 'cryptsetup absent: backing the hidden root with plain ext4 on loop'
        mkfs.ext4 -q "$loop"
        mkdir -p "$mountpoint"
        mount "$loop" "$mountpoint"
      fi
    fi

    echo 'Hidden root ready at '"$mountpoint"
  '';

  # Make the decoy amnesic, as the operator guide says, so that the launcher's
  # gate finds no persistent record: journald to volatile storage, an active
  # log or audit daemon stopped and masked. NAILS reads `Storage=` from the
  # main journald.conf; the drop-in keeps journald itself volatile where a
  # vendor drop-in would override it.
  makeDecoyAmnesic = ''
    set -eu
    printf '\n[Journal]\nStorage=volatile\n' >> /etc/systemd/journald.conf
    mkdir -p /etc/systemd/journald.conf.d
    printf '[Journal]\nStorage=volatile\n' > /etc/systemd/journald.conf.d/zz-volatile.conf
    systemctl restart systemd-journald

    # rsyslog is socket-activated through syslog.socket on Ubuntu, so both are
    # masked: a masked service cannot be re-activated by the socket.
    if systemctl is-active --quiet rsyslog.service; then
      systemctl mask --now rsyslog.service syslog.socket
    fi
    for unit in syslog-ng.service auditd.service; do
      if systemctl is-active --quiet "$unit"; then
        systemctl mask --now "$unit"
      fi
    done
    # The mask above stops auditd even where its unit refuses a manual stop
    # (RefuseManualStop=yes on Fedora, as the Fedora probes record): the
    # reload after the mask leaves a masked unit, which refuses nothing. As a
    # fallback for an auditd that still runs, the daemon is asked to stop
    # itself (audit 3.1.1 and newer).
    if command -v auditctl >/dev/null 2>&1 && pgrep -x auditd >/dev/null; then
      auditctl --signal stop
      for _ in $(seq 30); do
        pgrep -x auditd >/dev/null || break
        sleep 1
      done
    fi
    # A decoy whose auditd still runs is not amnesic: stop here rather than
    # carry on with one.
    if pgrep -x auditd >/dev/null; then
      echo "auditd still runs after it was told to stop" >&2
      exit 1
    fi
  '';
}

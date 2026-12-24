# The disks of the kexec harness, built from the layout constants
# (layout.json) and checked against them.
#
# The hidden volume is made in a build VM (vmTools.runInLinuxVM, which needs
# KVM): cryptsetup formats it with the test volume key, the hidden system's
# ext4 image is written through the mapping and grown to fill it, and the
# mapping's own table line (dmsetup table --showkeys) is kept for the cell's
# configuration, together with the first 4 KiB of its data area, where the
# entry's range starts. The build fails unless the table carries the test
# key and the layout's data offset.
#
# The test volume key is the 64 bytes 0x00 to 0x3f: a public test key,
# never a secret. Its keyslot passphrase is "kexec-harness-test".
#
# Every other step runs on the host with no VM and no root: the GPT is
# written by sfdisk into a sparse file, the decoy partitions by mkfs.ext4 -d
# and mkswap on files of their own, each copied in at its offset, and the
# result is read back with sfdisk --json and compared with the layout.
{
  pkgs,
  layout,
  # The hidden systems, by kernel (hidden-system.nix).
  hidden,
  # The flow cells' decoy (flow-decoy.nix), for a disk with an ESP and a
  # decoy root.
  flow ? null,
}:
let
  inherit (pkgs) lib;
  qemuImg = "${pkgs.qemu-utils}/bin/qemu-img";
  inherit (layout) sector;
  bytes = sectors: toString (sectors * sector);

  # Fixed identifiers, so every build of a disk is the same disk.
  diskUuid = "4b455843-0000-4000-8000-000000000000";
  partUuid = n: "4b455843-0000-4000-8000-00000000000${toString n}";
  types = {
    decoy-ext4 = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    hidden = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    decoy-swap = "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F";
    esp = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    decoy-root = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
  };

  decoyFiles = pkgs.runCommand "kexec-decoy-files" { } ''
    mkdir -p $out/notes
    printf 'shopping: bread, milk, coffee\n' > $out/notes/list.txt
    printf 'call the dentist on monday\n' > $out/notes/todo.txt
  '';

  # VeraCrypt ships under an unfree licence. Only the build VM that makes a
  # VeraCrypt volume uses it, from a nixpkgs instance of its own that allows
  # exactly this one package; nothing shipped and no other test sees it.
  inherit
    (import pkgs.path {
      inherit (pkgs.stdenv.hostPlatform) system;
      config.allowUnfreePredicate = pkg: lib.getName pkg == "veracrypt";
    })
    veracrypt
    ;
  # A VeraCrypt volume's size, in MiB, for its hidden volume: three quarters
  # of the volume (layout.json's tcrypt-hidden offset follows from it).
  hiddenMiB = sectors: sectors * 3 / 8192;
  vc = "veracrypt --text --non-interactive --keyfiles= --pim=0 --filesystem=none";
  vcCreate = "${vc} --random-source=/dev/urandom --quick --create /dev/vda";

  keyScript = "import sys; sys.stdout.buffer.write(bytes(range(64)))";
  keyHex = lib.concatMapStrings (n: lib.fixedWidthString 2 "0" (lib.toLower (lib.toHexString n))) (
    lib.range 0 63
  );

  formats = {
    luks2 = ''
      cryptsetup luksFormat --batch-mode --disable-locks --type luks2 \
        --cipher aes-xts-plain64 --key-size 512 --hash sha256 \
        --sector-size ${toString layout.stacks.luks2.sector_size} \
        --offset ${toString layout.stacks.luks2.offset} \
        --uuid 4b455843-0000-4000-8000-0000000000c2 \
        --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --volume-key-file /tmp/key --key-file /tmp/pass /dev/vda
      cryptsetup open --disable-locks --disable-keyring --key-file /tmp/pass /dev/vda hidden
    '';
    luks2-serpent = ''
      cryptsetup luksFormat --batch-mode --disable-locks --type luks2 \
        --cipher serpent-xts-plain64 --key-size 512 --hash sha256 \
        --sector-size ${toString layout.stacks.luks2-serpent.sector_size} \
        --offset ${toString layout.stacks.luks2-serpent.offset} \
        --uuid 4b455843-0000-4000-8000-0000000000c3 \
        --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --volume-key-file /tmp/key --key-file /tmp/pass /dev/vda
      cryptsetup open --disable-locks --disable-keyring --key-file /tmp/pass /dev/vda hidden
    '';
    luks1 = ''
      cryptsetup luksFormat --batch-mode --disable-locks --type luks1 \
        --cipher aes-xts-plain64 --key-size 512 --hash sha256 \
        --offset ${toString layout.stacks.luks1.offset} \
        --uuid 4b455843-0000-4000-8000-0000000000c1 \
        --pbkdf-force-iterations 1000 \
        --volume-key-file /tmp/key --key-file /tmp/pass /dev/vda
      cryptsetup open --disable-locks --disable-keyring --key-file /tmp/pass /dev/vda hidden
    '';
    plain = ''
      cryptsetup open --disable-locks --type plain --cipher aes-xts-plain64 \
        --key-size 512 --hash plain --key-file /tmp/key --keyfile-size 64 \
        --offset ${toString layout.stacks.plain.offset} /dev/vda hidden
    '';
    # A VeraCrypt hidden volume (a Serpent-AES cascade) inside an AES outer
    # volume, both made by VeraCrypt's own tool and the hidden one opened by
    # cryptsetup's tcrypt type: two crypt layers.
    tcrypt-hidden = sectors: ''
      ${vcCreate} --volume-type=normal --encryption=AES --hash=sha-512 \
        --password=kexec-outer-test
      ${vcCreate} --volume-type=hidden --size=${toString (hiddenMiB sectors)}M \
        --no-size-check --encryption=Serpent-AES --hash=sha-512 --password=kexec-harness-test
      printf %s kexec-harness-test | cryptsetup open --disable-locks --type tcrypt \
        --veracrypt --tcrypt-hidden /dev/vda hidden
    '';
    # A VeraCrypt volume whose header key comes from Argon2id, made and opened
    # by VeraCrypt's own tool with the kernel's dm-crypt (its default), which
    # cryptsetup cannot open.
    veracrypt-argon2 = ''
      ${vcCreate} --volume-type=normal --encryption=AES --hash=argon2 \
        --password=kexec-harness-test
      # VeraCrypt runs dmsetup from the system directories alone, which the
      # build VM does not have.
      mkdir -p /sbin
      ln -sf "$(command -v dmsetup)" /sbin/dmsetup
      echo "volume: mounting with VeraCrypt" >&2
      ${vc} --mount /dev/vda --slot=1 --protect-hidden=no --hash=argon2 \
        --password=kexec-harness-test
      echo "volume: mounted" >&2
      dmsetup rename veracrypt1 hidden
    '';
  };
  # A stack's format, for a volume of `sectors`.
  format =
    stack: sectors:
    if lib.isFunction formats.${stack} then formats.${stack} sectors else formats.${stack};

  # The hidden volume of `stack` holding the system of `kernel`, `sectors`
  # long: volume.qcow2, crypt (its table line) and first.hex.
  volume =
    {
      stack,
      kernel,
      sectors,
    }:
    pkgs.vmTools.runInLinuxVM (
      pkgs.runCommand "kexec-volume-${stack}-${kernel}"
        {
          # VeraCrypt's Argon2id takes far more memory than a LUKS2 header.
          memSize = if lib.hasPrefix "veracrypt" stack then 4096 else 2048;
          nativeBuildInputs = [
            pkgs.cryptsetup
            pkgs.e2fsprogs
            pkgs.lvm2
            pkgs.python3
          ]
          ++ lib.optionals (lib.hasPrefix "tcrypt" stack || lib.hasPrefix "veracrypt" stack) [
            veracrypt
            pkgs.fuse
            pkgs.util-linux
          ];
          # A qcow2 build disk: QEMU, probing a raw one, refuses a write to
          # its first sector that would make it probe as another format, and
          # a LUKS1 header does.
          preVM = ''
            mkdir -p $out
            diskImage=$out/volume.qcow2
            ${qemuImg} create -q -f qcow2 $diskImage ${bytes sectors}
          '';
          postVM = ''
            cp xchg/crypt $out/crypt
            # The range's first 4 KiB: the entry's range starts at the data
            # offset, past the volume's header. qemu-img dd counts the
            # skipped blocks in its count.
            ${qemuImg} dd -f qcow2 -O raw bs=4096 \
              skip=${toString (layout.stacks.${stack}.offset / 8)} \
              count=${toString (layout.stacks.${stack}.offset / 8 + 1)} \
              if=$out/volume.qcow2 of=first.raw
            od -An -v -tx1 < first.raw | tr -d ' \n' > $out/first.hex
            test "$(stat -c %s first.raw)" = 4096
          '';
        }
        ''
          set -euo pipefail
          export DM_DISABLE_UDEV=1 HOME=/tmp
          /run/modprobe dm_mod
          /run/modprobe dm_crypt
          ${lib.optionalString (lib.hasPrefix "veracrypt" stack) "/run/modprobe fuse || test -e /dev/fuse"}
          python3 -I -c '${keyScript}' > /tmp/key
          printf %s kexec-harness-test > /tmp/pass
          ${format stack sectors}
          # The layers under `hidden`, bottom first, by their device-mapper
          # names, down to the volume's disk.
          layers=hidden
          name=hidden
          while :; do
            below=$(dmsetup deps -o devname "$name" | sed -n 's/.*(\(.*\)).*/\1/p')
            [ "$below" = vda ] && break
            layers="$below $layers"
            name=$below
          done
          : > /tmp/xchg/crypt
          for name in $layers; do dmsetup table --showkeys "$name" >> /tmp/xchg/crypt; done
          python3 -I ${./py/nails_kexec/plaintext.py} check /tmp/xchg/crypt \
            ${builtins.toFile "kexec-stack-${stack}.json" (
              builtins.toJSON (
                layout.stacks.${stack}
                // {
                  inherit sectors;
                  key = if lib.hasPrefix "tcrypt" stack || lib.hasPrefix "veracrypt" stack then null else keyHex;
                }
              )
            )}
          dd if=${hidden.${kernel}.image} of=/dev/mapper/hidden bs=4M conv=fsync status=none
          resize2fs /dev/mapper/hidden
          # the stack the entry translates (the bottom layer over a
          # linear map of its data area, at offset 0) reads the same plaintext
          # as the stack the tools opened.
          python3 -I ${./py/nails_kexec/plaintext.py} tables /tmp/xchg/crypt /dev/vda tr > /tmp/plaintext.sh
          sh -eu /tmp/plaintext.sh
          cmp /dev/mapper/hidden /dev/mapper/tr-top
          for name in $(python3 -I ${./py/nails_kexec/plaintext.py} names /tmp/xchg/crypt tr) ; do dmsetup remove "$name"; done
          for name in $(echo $layers | tr ' ' '\n' | tac); do dmsetup remove "$name"; done
          sync
        ''
    );

  partitionImage =
    {
      content,
      sectors,
      stack,
      kernel,
    }:
    if content == "esp" then
      flow.esp sectors
    else if content == "decoy-root" then
      flow.root sectors
    else if content == "decoy-ext4" then
      ''
        # Every inode table zeroed now, not by the kernel's ext4lazyinit
        # thread in the VM at a time of its own (flow-decoy.nix's root).
        mke2fs -q -F -t ext4 -L decoy -U 4b455843-0000-4000-8000-0000000000d1 \
          -E root_owner=0:0,nodiscard,lazy_itable_init=0 -d ${decoyFiles} part.raw ${toString (sectors / 2)}k
        if dumpe2fs part.raw 2>/dev/null | grep '^Group [0-9]' | grep -v ITABLE_ZEROED; then
          echo "the decoy has inode tables the kernel would zero" >&2
          exit 1
        fi
      ''
    else if content == "decoy-swap" then
      ''
        truncate -s ${bytes sectors} part.raw
        mkswap -q -U 4b455843-0000-4000-8000-0000000000d2 -L decoy-swap part.raw
      ''
    else
      ''
        ${qemuImg} convert -q -f qcow2 -O raw ${
          volume { inherit stack kernel sectors; }
        }/volume.qcow2 part.raw
      '';

  # The disk `name` of the layout, its hidden volume (if any) under `stack`
  # with the system of `kernel`: disk.qcow2 and first.hex (its first 4 KiB).
  disk =
    {
      name,
      stack ? "luks2",
      kernel ? "lts",
    }:
    let
      spec = layout.disks.${name};
      partitions = spec.partitions or [ ];
      holdsHidden = spec.content or "" == "hidden" || lib.any (p: p.content == "hidden") partitions;
      sfdisk = pkgs.writeText "kexec-${name}.sfdisk" (
        ''
          label: gpt
          label-id: ${diskUuid}
          unit: sectors
          sector-size: ${toString sector}
          first-lba: 2048
        ''
        + lib.concatMapStrings (p: ''
          start=${toString p.start}, size=${toString p.sectors}, type=${types.${p.content}}, uuid=${partUuid p.number}
        '') partitions
      );
      place = p: ''
        ${partitionImage {
          inherit (p) content sectors;
          inherit stack kernel;
        }}
        dd if=part.raw of=disk.raw bs=1M seek=${bytes p.start} oflag=seek_bytes conv=notrunc,sparse status=none
        rm part.raw
      '';
    in
    pkgs.runCommand
      (if holdsHidden then "kexec-disk-${name}-${stack}-${kernel}" else "kexec-disk-${name}")
      {
        nativeBuildInputs = [
          pkgs.util-linux
          pkgs.e2fsprogs
          pkgs.python3
        ]
        ++ lib.optionals (flow != null) flow.tools;
      }
      (
        if spec.table == "none" then
          ''
            ${partitionImage {
              inherit (spec) content sectors;
              inherit stack kernel;
            }}
            mv part.raw disk.raw
            test "$(stat -c %s disk.raw)" = ${bytes spec.sectors}
            mkdir -p $out
            head -c 4096 disk.raw | od -An -v -tx1 | tr -d ' \n' > $out/first.hex
            ${qemuImg} convert -q -f raw -O qcow2 disk.raw $out/disk.qcow2
          ''
        else
          ''
            truncate -s ${bytes spec.sectors} disk.raw
            sfdisk --quiet --no-reread --no-tell-kernel disk.raw < ${sfdisk}
            ${lib.concatMapStrings place partitions}
            sfdisk --json disk.raw > table.json
            python3 -I ${./py/nails_kexec/table.py} table.json ${builtins.toFile "kexec-${name}.json" (builtins.toJSON spec)}
            mkdir -p $out
            head -c 4096 disk.raw | od -An -v -tx1 | tr -d ' \n' > $out/first.hex
            ${qemuImg} convert -q -f raw -O qcow2 disk.raw $out/disk.qcow2
          ''
      );
  # A decoy disk of the flow cells marked `raid`: a GPT with an md member
  # (a one-disk RAID 1, metadata 1.2) and an LVM physical volume (the group
  # decoyvg, one volume), each holding an ext4 with the decoy's files, made
  # in a build VM. The decoy assembles both at boot; the hidden session must
  # write nothing to this disk.
  raid = pkgs.vmTools.runInLinuxVM (
    pkgs.runCommand "kexec-decoy-raid"
      {
        memSize = 1024;
        nativeBuildInputs = [
          pkgs.e2fsprogs
          pkgs.lvm2
          pkgs.mdadm
          pkgs.util-linux
        ];
        preVM = ''
          mkdir -p $out
          diskImage=$out/raid.qcow2
          ${qemuImg} create -q -f qcow2 $diskImage 256M
        '';
      }
      ''
        set -euo pipefail
        export DM_DISABLE_UDEV=1 MDADM_NO_UDEV=1
        /run/modprobe dm_mod
        /run/modprobe raid1
        mkdir -p /run/lvm /etc/lvm
        printf 'label: gpt\nsize=100MiB\n,\n' | sfdisk --quiet /dev/vda
        partx -u /dev/vda 2>/dev/null || :
        test -b /dev/vda1 && test -b /dev/vda2
        mdadm --create /dev/md0 --run --level=1 --raid-devices=1 --force \
          --metadata=1.2 --name=decoy /dev/vda1
        mke2fs -q -F -t ext4 -L decoy-md -E lazy_itable_init=0 -d ${decoyFiles} /dev/md0
        mdadm --stop /dev/md0
        lvm pvcreate -q /dev/vda2
        lvm vgcreate -q decoyvg /dev/vda2
        lvm lvcreate -q -l 100%FREE -n data decoyvg
        mke2fs -q -F -t ext4 -L decoy-lv -E lazy_itable_init=0 -d ${decoyFiles} /dev/decoyvg/data
        lvm vgchange -q -an decoyvg
        sync
      ''
  );
in
{
  inherit
    volume
    disk
    decoyFiles
    raid
    ;
}

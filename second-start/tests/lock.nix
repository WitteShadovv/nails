# One emulated computer with throwaway disks of every kind that a laptop has. Without the lock every
# way to write to a closed disk has to work, else the try itself is wrong. With it none may.
#   nix-build second-start -A lock     both, beside each other
{ pkgs, programs }:
let
  static = pkgs.pkgsStatic;
  inherit (pkgs.linuxPackages) kernel;
  tries = static.runCommandCC "second-start-tries" { } ''
    $CC -O1 -static -o $out ${./lock.c}
  '';
  modules = "virtio_pci virtio_blk virtio_scsi sd_mod sg ahci nvme dm-mod sdhci-pci mmc_block ext4 vfat loop zram nls_cp437 nls_iso8859-1";
  initrd =
    pkgs.runCommand "second-start-lock-initrd"
      {
        nativeBuildInputs = with pkgs; [
          kmod
          cpio
          xz
        ];
      }
      ''
        mkdir -p r/mods
        cp ${static.busybox}/bin/busybox ${programs}/lock r/; cp ${tries} r/tries
        cp ${./lock.sh} r/init; cp ${../power-off.sh} r/power-off.sh; chmod 755 r/init
        modprobe -d ${kernel.modules or kernel} -S ${kernel.modDirVersion} --show-depends -a ${modules} |
          awk '$1 == "insmod" && !seen[$2]++ {print $2}' | while read -r m; do
          n=$(basename "$m" .xz); xz -dc "$m" > "r/mods/$n"; echo "$n"; done > order
        mv order r/mods/; (cd r; find . | cpio -o -H newc --quiet) | gzip -1 > $out
      '';
  run =
    how: check:
    pkgs.runCommand "second-start-lock-${how}"
      {
        nativeBuildInputs = with pkgs; [
          qemu_test
          e2fsprogs
          dosfstools
          mtools
          util-linux
        ];
        requiredSystemFeatures = [ ];
      }
      ''
        blank() { head -c 16M /dev/zero | tr '\0' Z > $1; }
        for d in scsi sata nvme sd parts ext4 vfat late; do blank $d; done; truncate -s 16M swap
        mkfs.ext4 -q -E nodiscard ext4; mkfs.vfat vfat > /dev/null; mkswap swap
        for d in parts late; do
          printf 'label: dos\nstart=2048, size=4096\nstart=8192, size=4096\n' | sfdisk -q $d; done
        mkdir letter; echo "ORDINARY a closed stick can be read" > letter/letter
        mkfs.ext4 -q -d letter part 2M; dd if=part of=late bs=512 seek=2048 conv=notrunc status=none
        for d in scsi sata nvme sd parts ext4 vfat late; do cp $d $d.before; done
        disk() { echo "-drive if=none,id=$1,format=raw,discard=unmap,file=$1 -device $2,drive=$1"; }
        timeout 1500 qemu-system-x86_64 -M q35,accel=kvm:tcg -cpu max -smp 2 -m 1024 -nodefaults \
          -serial stdio -display none -no-reboot -nic none -kernel ${kernel}/bzImage -initrd ${initrd} \
          -append "console=ttyS0 quiet panic=-1 ${how}" -device virtio-scsi-pci,id=s \
          $(disk scsi scsi-hd,bus=s.0) $(disk sata ide-hd) $(disk late scsi-hd,bus=s.0) \
          $(disk nvme nvme,serial=n) -device sdhci-pci $(disk sd sd-card) $(disk parts virtio-blk-pci) \
          $(disk ext4 virtio-blk-pci) $(disk vfat virtio-blk-pci) $(disk swap virtio-blk-pci) \
          < /dev/null | stdbuf -o0 tr -d '\r' | tee log
        grep -q 'END OF CASES' log; [ $(grep -c '^ORDINARY' log) = 4 ]
        ${check}
        cp log $out
      '';
  parts = rec {
    without = run "without" ''
      ! grep '^WAY.* nothing' log
    '';
    closed = run "closed" ''
      grep '^NUMBERS.* 0 wrong' log; ! grep '^WAY.* WORKED' log
      [ $(grep -c '^WAY' log) = $(grep -c '^WAY' ${without}) ]
      grep 'signal USR1: lives' log; grep 'signal TERM: ended' log
      for d in scsi sata nvme sd parts ext4 vfat; do cmp $d $d.before; done
    '';
  };
in
pkgs.linkFarm "second-start-lock" parts // parts

# One small emulated computer whose memory is a file, so one sees what is still in it when it is off. Without the
# last step of the second session many marks have to be left, else the try itself is wrong. With it nearly none may.
# The older Linux of Debian 13 gives free room of the swap back later, and some have a second swap before ours (zswap).
#   nix-build second-start -A empty     all of them
{ pkgs, programs }:
let
  static = pkgs.pkgsStatic;
  marks =
    static.runCommandCC "second-start-marks" { nativeBuildInputs = [ static.buildPackages.rustc ]; }
      ''
        cp ${./marks.rs} marks.rs
        rustc --edition 2024 --target x86_64-unknown-linux-musl -C linker=$CC -C strip=symbols -o $out marks.rs
      '';
  ours = pkgs.linuxPackages.kernel;
  older = (pkgs.linuxPackages_6_12 or pkgs.linuxPackages).kernel;
  tools = with pkgs; [
    kmod
    cpio
    xz
  ];
  initrd =
    kernel:
    pkgs.runCommand "second-start-empty-initrd" { nativeBuildInputs = tools; } ''
      mkdir -p r/mods
      modprobe -d ${kernel.modules or kernel} -S ${kernel.modDirVersion} --show-depends -a zram e1000e |
        awk '$1 == "insmod" {print $2}' | while read -r m; do
        n=$(basename "$m" .xz); xz -dc "$m" > "r/mods/$n"; echo "$n"; done > order
      mv order r/mods/; cp ${static.busybox}/bin/busybox ${programs}/lock r/; cp ${marks} r/marks
      cp ${./marks.sh} r/init; cp ${../empty.sh} r/empty.sh; chmod 755 r/init
      (cd r; find . | cpio -o -H newc --quiet) | gzip -1 > $out
    '';
  run =
    kernel: how: check:
    pkgs.runCommand "second-start-empty-${pkgs.lib.head (pkgs.lib.splitString " " how)}"
      {
        nativeBuildInputs = with pkgs; [
          qemu_test
          python3
        ];
        requiredSystemFeatures = [ ];
      }
      ''
        # below and above 4 GB, as in nearly every laptop. Linux keeps lists of its own for each part
        timeout 1500 qemu-system-x86_64 -M q35,accel=kvm:tcg,memory-backend=ram,max-ram-below-4g=1G \
          -object memory-backend-file,id=ram,size=2G,mem-path=ram,share=on -cpu max -smp 4 -m 2048 -nodefaults \
          -serial stdio -display none -no-reboot -kernel ${kernel}/bzImage \
          -nic "user,model=e1000e,restrict=on,guestfwd=tcp:10.0.2.100:7-cmd:cat" \
          -initrd ${initrd kernel} -append "console=ttyS0 panic=-1 ${how}" < /dev/null | tr -d '\r' > log
        grep -E 'MARKS are left|kept by the first' log
        python3 -I - << 'PROGRAM' | tee $out
        import collections, re
        left, pages = collections.Counter(), []
        with open("ram", "rb") as ram:
            while piece := ram.read(4096):
                marks = [x.decode() for x in re.findall(rb"MARK-([A-Z]{4}) barley", piece)]
                # one name alone is a path that a program asked for, see NAME. Only pages full of names count here
                kinds = set(marks) - ({"KEPT"} if marks.count("KEPT") < 4 else set())
                left.update(kinds)
                pages += [(ram.tell() - 4096, piece)] if kinds else []
        print("pages with a mark:", dict(left))
        for place, piece in pages if len(pages) < 60 else []:
            at = piece.find(b"MARK-")
            print(hex(place), "at", at, 4096 - piece.count(0), "signs", piece[max(0, at - 16) : at + 99])
        ${check}
        PROGRAM
        ! grep -E 'not emptied|Kernel panic|nearly empty' log
      '';
  parts = {
    without = run ours "without" ''
      assert all(left[x] > 30 for x in ("PIPE", "LINE", "SOCK", "NAME", "HEAP", "ARGS", "FILE", "CARD", "DESK", "IPCS", "SWAP")), "the try is wrong"
    '';
    emptied = run ours "emptied" emptied;
    older = run older "older" emptied;
    # a mark in nearly every page. Without "head" before each dd some names stay in the lists of the last processor
    full =
      run ours "full"
        ''assert not left["FULL"] + left["KEPT"], "pages that nobody asks for again"'';
    full-older =
      run older "full-older full"
        ''assert not left["FULL"] + left["KEPT"], "pages that nobody asks for again"'';
    skip = run ours "skip full" ''assert left["KEPT"], "then nobody needs this order"'';
    skip-older =
      run older "skip-older skip full"
        ''assert left["KEPT"], "then nobody needs this order"'';
    zswap = run ours "zswap zswap.enabled=1" emptied;
    # newer Linuxes of Ubuntu keep rooms for the next Linux, and not everything may go in there. And who runs virtual
    # machines can keep large pages for them, of another size than the usual one
    handover = run ours "handover kho=on default_hugepagesz=1G hugepagesz=2M hugepages=64" (
      ''
        assert re.search(r"next Linux: [1-9]", open("log").read()), "no room was kept"
      ''
      + emptied
    );
  };
  emptied = ''
    # the last processor keeps two pieces of 32 KB for network cards. One page is the program that leaves the
    # marks. Some names of files stay where Linux still has others
    assert left.pop("CARD", 0) < 17 and left.pop("NAME", 0) < 40, "packets or names"
    assert not left["SWAP"], "the swap keeps what was in it"
    assert sum(left.values()) < 3, "something keeps what was in it"
  '';
in
pkgs.linkFarm "second-start-empty" parts // parts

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
        grep -E 'MARKS are left|lists given back|not emptied|Kernel panic' log
        python3 -I - << 'PROGRAM' | tee $out
        import collections, re
        left, pages = collections.Counter(), []
        with open("ram", "rb") as ram:
            while piece := ram.read(4096):
                kinds = {x.decode() for x in re.findall(rb"MARK-([A-Z]{4}) barley", piece)}
                left.update(kinds)
                pages += [(ram.tell() - 4096, piece)] if kinds else []
        print("pages with a mark:", dict(left))
        seen = [int(x) for x in re.findall(r"lists given back: (\d+)", open("log").read())]
        given = [b - a for a, b in zip(seen, seen[1:])]
        print("lists given back in each round of ${how}:", given)
        rounds = len(re.findall(r"Killed process \d+ \(dd\)", open("log").read()))
        assert rounds == ${
          if how == "without" then "0" else "4"
        }, f"{rounds} rounds wrote until nothing was left"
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
    # without the large pages before each dd Linux gives back none of what the last processor keeps for itself
    skip = run ours "skip" ''assert given == [0, 0, 0, 0], "then nobody needs this order"'';
    skip-older =
      run older "skip-older skip"
        ''assert given == [0, 0, 0, 0], "then nobody needs this order"'';
    zswap = run ours "zswap zswap.enabled=1" emptied;
    large = run ours "large" emptied;
    large-older = run older "large-older large" emptied;
    # without a swap in the memory there is nothing that "head" could read
    unread = run older "unread" emptied;
    unread-large = run older "unread-large unread large" emptied;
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
    # Linux shares out boxes of 32 KB in pieces of 2 KB. A box stays as it is while one piece of it is in use, with old
    # packets in the others. That were 0 to 18 pages in about 90 tries, and 120 to 209 when packets still waited to be
    # read. One page is the program that leaves the marks. Some names of files stay where Linux still has others
    assert left.pop("CARD", 0) < 33 and left.pop("NAME", 0) < 40, "packets or names"
    assert not left["SWAP"], "the swap keeps what was in it"
    assert sum(left.values()) < 3, "something keeps what was in it"
    assert len(given) == 4 and all(given), "what the last processor keeps for itself stays as it is"
  '';
in
pkgs.linkFarm "second-start-empty" parts // parts

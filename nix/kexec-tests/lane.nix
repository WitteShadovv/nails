# The fence lane's cells (cells.json), built: for each cell the hidden
# kernel, its initrd with the golden configuration appended as the last
# archive, and its drives. The test script (py/nails_kexec/cells.py) makes a
# fresh overlay of each drive, starts QEMU with the cell's command line and
# judges the run strictly.
#
# The stops change one input each: the configuration's first bytes
# (wrong-first-bytes), its length (truncated-conf), its clock reading, an
# hour before the clock's start (stale-image) or after it (clock-back), the
# command line (dm-create-word, extra-word, in cells.json), the first
# archive (no-init, stray-dm, whose /init makes a device-mapper device
# before it runs nails-init, and no-clock-driver, which carries no driver
# of the hardware clock), the range (whole-disk-on-partitioned) or the
# drives (no-hidden-disk, two-nvme-controllers). A stop marked pending in
# cells.json is not built.
{
  pkgs,
  layout,
  # cells.json.
  lane,
  # The hidden systems, by kernel (hidden-system.nix).
  hidden,
  # disks.nix.
  disks,
  # A package with bin/nails-init.
  init,
  # A package with bin/stray-dm (stray/stray-dm.c).
  stray,
  # Whether the hidden images carry the program (hidden-system.nix).
  withKexec ? false,
}:
let
  inherit (pkgs) lib;
  # The archive the stray-dm stop appends to the first one: its /init makes
  # a device-mapper device and then runs nails-init, kept as /init.nails, as
  # the same PID 1. The kernel lets a later archive's file replace an
  # earlier one of the same name.
  strayArchive = pkgs.runCommand "kexec-stray-archive" { nativeBuildInputs = [ pkgs.cpio ]; } ''
    mkdir -p $out root
    install -m 0755 ${stray}/bin/stray-dm root/init
    install -m 0755 ${init}/bin/nails-init root/init.nails
    (
      cd root
      find . -exec touch -h -d @1 {} +
      find . -print0 | sort -z | cpio --quiet -o -H newc -R +0:+0 --reproducible --null
    ) > $out/stray.cpio
  '';

  like = raw: lane.cells.${raw.like};
  drivesOf = raw: raw.drives or (like raw).drives;

  # Every cell as cells.json gives it, the stops and ends resolved to the
  # cell they are like.
  all =
    lib.mapAttrs (_: raw: raw // { kind = "cell"; }) lane.cells
    // lib.mapAttrs (
      _: raw:
      (like raw)
      // raw
      // {
        kind = "stop";
        drives = drivesOf raw;
      }
    ) lane.stops
    // lib.mapAttrs (_: raw: (like raw) // raw // { kind = "end"; }) lane.ends
    // lib.mapAttrs (_: raw: (like raw) // raw // { kind = "net"; }) (lane.nets or { });
  # A cell marked kexec runs the hidden system's program, which only an
  # image built with one carries.
  built = lib.filterAttrs (_: cell: !(cell ? pending) && (withKexec || !(cell.kexec or false))) all;

  # The hidden system a cell boots, by kernel: a network cell in the tor
  # mode boots that kernel's system with the mode on (default.nix), N2 the
  # one with NetworkManager too, and E23 the one with an update waiting.
  system =
    cell:
    if cell.network or "none" == "tor" then
      "${cell.kernel}-tor" + lib.optionalString (cell.networkmanager or false) "-nm"
    else
      cell.kernel + lib.optionalString (cell.update or false) "-update";

  hiddenOf = cell: lib.findFirst (d: d.hidden) null cell.drives;
  # The drive whose driver chain the initrd carries: the hidden one, or the
  # one that stands in its place in a cell without it.
  chainOf = cell: if hiddenOf cell != null then hiddenOf cell else lib.head cell.drives;

  # A decoy drive marked early has its driver chain in the initrd too, so
  # its disk has its nodes before the fence. A stack may name crypt modules
  # of its own (crypt-<stack>).
  early = cell: lib.filter (drive: drive.early or false) cell.drives;
  roots =
    cell:
    lib.unique (
      lane.modules.first
      ++ lane.modules.${(chainOf cell).bus}
      ++ lib.concatMap (drive: lane.modules.${drive.bus}) (early cell)
      ++ (lane.modules."crypt-${cell.stack}" or lane.modules.crypt)
      ++ lane.modules.fs
    );

  diskOf =
    cell: drive:
    disks.disk (
      {
        name = drive.disk;
      }
      // lib.optionalAttrs drive.hidden {
        inherit (cell) stack;
        kernel = system cell;
      }
    );

  # The hidden volume the configuration names: the cell's own, or for a
  # cell without one the volume of the cell it is like.
  volumeOf =
    cell:
    let
      shape = (lib.findFirst (d: d.hidden) null (lane.cells.${cell.like or ""} or cell).drives).disk;
      hiddenRange = layout.disks.${shape};
      sectors =
        if hiddenRange.table == "none" then
          hiddenRange.sectors
        else
          (lib.findFirst (p: p.content == "hidden") null hiddenRange.partitions).sectors;
    in
    {
      inherit shape;
      volume = disks.volume {
        inherit (cell) stack;
        kernel = system cell;
        inherit sectors;
      };
    };

  # The configuration's `disk` line: the range on the hidden drive.
  range =
    shape:
    let
      spec = layout.disks.${shape};
      part = lib.findFirst (p: p.content == "hidden") null (spec.partitions or [ ]);
    in
    if spec.table == "none" then
      [
        spec.sectors
        0
        0
        spec.sectors
      ]
    else
      [
        spec.sectors
        part.number
        part.start
        part.sectors
      ];

  initrdOf =
    cell:
    import ./initrd.nix {
      inherit pkgs init;
      hidden = hidden.${system cell};
      rtc =
        if cell.stop or "" == "no-clock-driver" then "" else lib.concatStringsSep "|" lane.modules.rtc;
      roots = roots cell;
    };

  # How far a stop moves its configuration's clock reading from the clock's
  # start (cells.py's RTC_OFFSETS).
  rtcOffset =
    cell:
    {
      stale-image = -3600;
      clock-back = 3600;
    }
    .${cell.stop or ""} or 0;

  conf =
    name: cell:
    let
      inherit (volumeOf cell) shape volume;
      whole = cell.stop or "" == "whole-disk-on-partitioned";
      shared = disks.disk {
        name = shape;
        inherit (cell) stack;
        kernel = system cell;
      };
      spec = {
        inherit (lane)
          session
          init
          hook
          rtc
          ;
        disk =
          if whole then
            [
              layout.disks.${shape}.sectors
              0
              0
              layout.disks.${shape}.sectors
            ]
          else
            range shape;
        first_file = if whole then "${shared}/first.hex" else "${volume}/first.hex";
        rtc_offset = rtcOffset cell;
        crypt_file = "${volume}/crypt";
        order_file = "${(initrdOf cell).modules}/order.json";
        flip_first = cell.stop or "" == "wrong-first-bytes";
        # The PCI functions beside the drives, kept from every driver.
        nobind = map (f: "${f.pci} ${f.id}") (cell.functions or [ ]);
      };
    in
    pkgs.runCommand "kexec-conf-${name}"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.cpio
        ];
        spec = builtins.toJSON spec;
        passAsFile = [ "spec" ];
      }
      ''
        mkdir -p $out root
        python3 -I ${./py/nails_kexec/conf.py} "$specPath" root/nails.conf
        ${lib.optionalString (cell.stop or "" == "truncated-conf") ''
          size=$(stat -c %s root/nails.conf)
          head -c $((size / 2)) root/nails.conf > short
          mv short root/nails.conf
        ''}
        touch -d @1 root/nails.conf
        (cd root && echo nails.conf | cpio --quiet -o -H newc -R +0:+0 --reproducible) > $out/conf.cpio
      '';

  cellOf =
    name: cell:
    let
      base = initrdOf cell;
      configuration = conf name cell;
      first =
        if cell.stop or "" == "no-init" then
          "head -c 4096 ${base.modules}/modules.cpio"
        else if cell.stop or "" == "stray-dm" then
          "cat ${base.initrd}/initrd ${strayArchive}/stray.cpio"
        else
          "cat ${base.initrd}/initrd";
    in
    {
      inherit (hidden.${system cell}) kernel;
      inherit (cell) kind;
      network = cell.network or "none";
      networkmanager = cell.networkmanager or false;
      inherit (base) modules;
      conf = configuration;
      initrd = pkgs.runCommand "kexec-initrd-${name}" { } ''
        mkdir -p $out
        { ${first}; cat ${configuration}/conf.cpio; } > $out/initrd
      '';
      images = lib.listToAttrs (
        map (drive: lib.nameValuePair drive.id "${diskOf cell drive}/disk.qcow2") cell.drives
      );
    };
in
lib.mapAttrs cellOf built

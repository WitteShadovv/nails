# Builds the search for a graphics card, for Windows and for Linux, with a trial of one minute:
#   nix-build second-start/maker                 the folder for the PC with the card
#   nix-build second-start/maker -A test && ./result/bin/card-test    its tests, with a processor that
#                                                plays the card. About 8 minutes on two cores
{
  nixpkgs ? (builtins.fromJSON (builtins.readFile ../../flake.lock)).nodes.nixpkgs-stable.locked,
  pkgs ? import (fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${nixpkgs.rev}.tar.gz";
    sha256 = nixpkgs.narHash;
  }) { system = "x86_64-linux"; },
  # another list of words, how many of the 24 letters have to be words in the trial, and how many words
  list ? ./public-words.txt,
  letters ? "18",
  words ? "5",
}:
let
  # Both programs take OpenCL from the driver of the card, so here it is only a list of names
  folder =
    pkgs.runCommand "word-search"
      {
        nativeBuildInputs = [
          pkgs.zig
          pkgs.python3
        ];
      }
      ''
        export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig
        mkdir $out
        grep ^cl ${./OpenCL.def} | sed 's/.*/void &(void) {}/' > names.c
        zig cc -target x86_64-linux-gnu.2.28 -shared -Wl,-soname,libOpenCL.so.1 names.c -o libOpenCL.so
        zig dlltool -m i386:x86-64 -d ${./OpenCL.def} -l OpenCL.lib
        flags="-std=gnu11 -O2 -Wall -s -I ${pkgs.opencl-headers}/include"
        zig cc -target x86_64-linux-gnu.2.28 $flags ${./search.c} libOpenCL.so -lpthread -o $out/search
        zig cc -target x86_64-windows-gnu $flags ${./search.c} OpenCL.lib -o $out/search.exe
        cp ${./search.c} $out/search.c
        cp ${./card.cl} $out/card.cl
        cp ${./check.py} $out/check.py
        cp ${list} $out/public-words.txt
        # The first file is not final yet, so this is only a trial: not all of the 24 letters have to be words
        # and the random number is an old one
        grep -vE '^# ([.]*[a-z0-9]*$|drand )' ${../first.sh} > $out/first.sh
        cd $out
        python3 -I check.py promise first.sh public-words.txt 24 ${letters} ${words} > /dev/null
        sed -i 's/^round .*/round 1000000/' job.txt
        echo random b22aad4794f7451896f7a371aa46106fd84d919f3f569acd5b2fddf1d1440af3 >> job.txt
        printf '@cd /d "%%~dp0"\r\n@search.exe 60\r\n@pause\r\n' > trial.bat
        printf '@cd /d "%%~dp0"\r\n@search.exe\r\n@pause\r\n' > go.bat
        printf 'cd "$(dirname "$0")" && chmod +x search && ./search 60\n' > trial.sh
        printf 'cd "$(dirname "$0")" && chmod +x search && exec systemd-inhibit --what=sleep:idle ./search\n' > go.sh
      '';
  test = pkgs.writeShellApplication {
    name = "card-test";
    runtimeInputs = [
      pkgs.python3
      pkgs.gcc
    ];
    text = ''
      export OCL_ICD_VENDORS=${pkgs.pocl}/etc/OpenCL/vendors
      export OPENCL_FLAGS="-I${pkgs.opencl-headers}/include -L${pkgs.ocl-icd}/lib"
      work=$(mktemp -d)
      read -ra flags <<< "$OPENCL_FLAGS"
      gcc -std=gnu11 -O2 ${../.}/maker/search.c "''${flags[@]}" -lOpenCL -pthread -o "$work/search"
      python3 ${../.}/tests/card.py "$work/search" gcc "$work/jobs" "$@"
    '';
  };
in
folder // { inherit test; }

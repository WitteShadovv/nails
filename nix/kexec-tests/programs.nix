# The kexec harness's two small static programs: the in-guest probe
# (probe/kexec-probe.c), and a stand-in for nails-init (stub/stub-init.c)
# that the harness's own smoke test boots before the real one exists.
{ pkgs }:
let
  static =
    name: src: file: bin:
    pkgs.pkgsStatic.stdenv.mkDerivation {
      pname = name;
      version = "0";
      inherit src;
      dontConfigure = true;
      buildPhase = ''
        runHook preBuild
        $CC -O2 -Wall -Wextra -Werror -static -o ${bin} ${file}
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        install -D -m 0755 ${bin} $out/bin/${bin}
        runHook postInstall
      '';
    };
in
{
  probe = static "kexec-probe" ./probe "kexec-probe.c" "kexec-probe";
  stub = static "kexec-stub-init" ./stub "stub-init.c" "nails-init";
}

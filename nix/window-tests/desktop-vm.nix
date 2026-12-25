# One desktop test image (nix/distro-tests/images.json, fetched by hash from
# its mirror) as a VM on the NixOS test driver, through numtide/nix-vm-test: a
# host driver, `bin/test-driver`, whose machine is called `vm`. QEMU boots the
# image with -snapshot, so the guest's writes are gone when it exits, and with
# UEFI on q35, as a kexec cell boots a decoy.
#
# nix-vm-test keeps its own nixpkgs on purpose (its driver takes a command line
# that newer NixOS drivers reject), so its prepare functions and its generic
# test builder are evaluated against that nixpkgs. The builder lies at its
# non-exported generic/ path; the assert turns an upstream move into a message
# that points here.
{ pkgs, nix-vm-test }:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) system;
  mirrors = import ../distro-tests/mirrors.nix;
  vmNixpkgs = nix-vm-test.inputs.nixpkgs;
  vmPkgs = import vmNixpkgs { inherit system; };

  genericDir = nix-vm-test + "/generic";
  generic =
    assert lib.assertMsg (builtins.pathExists (
      genericDir + "/default.nix"
    )) "nix-vm-test no longer has generic/default.nix; nix/window-tests/desktop-vm.nix needs it";
    vmPkgs.callPackage genericDir { nixpkgs = vmNixpkgs; };

  common = {
    hostPkgs = vmPkgs;
    diskSize = null;
    extraPathsToRegister = [ ];
  };
  prepare = {
    debian =
      originalImage:
      (vmPkgs.callPackage (nix-vm-test + "/debian") { inherit generic system; }).prepareDebianImage (
        common // { inherit originalImage; }
      );
    ubuntu =
      originalImage:
      (vmPkgs.callPackage (nix-vm-test + "/ubuntu") { inherit generic system; }).prepareUbuntuImage (
        common // { inherit originalImage; }
      );
    # With SELinux enforcing, as Fedora ships it.
    fedora =
      originalImage:
      (vmPkgs.callPackage (nix-vm-test + "/fedora") { inherit generic system; }).prepareFedoraImage (
        common
        // {
          inherit originalImage;
          selinuxEnforcing = true;
        }
      );
  };

  # The image by its hash. A large one is published in parts (a release asset
  # stays under 2 GiB): the parts joined, checked against the whole's hash.
  fetch =
    source:
    let
      url =
        asset:
        mirrors.urlFor {
          inherit (source) family;
          inherit asset;
        };
    in
    if (source.parts or [ ]) == [ ] then
      vmPkgs.fetchurl {
        url = url source.asset;
        hash = source.sha256;
        name = source.asset;
      }
    else
      vmPkgs.runCommand source.asset
        {
          nativeBuildInputs = [ vmPkgs.curl ];
          SSL_CERT_FILE = "${vmPkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
          outputHash = source.sha256;
          outputHashMode = "flat";
          urls = map url source.parts;
        }
        ''
          for url in $urls; do
            curl --fail --location --retry 5 --silent --show-error "$url" >> "$out"
          done
        '';
in
{
  name,
  family,
  source,
  testScript,
}:
let
  test = generic.makeVmTest {
    name = "vm-test-${name}";
    inherit system testScript;
    sharedDirs = { };
    memorySize = 4096;
    image = prepare.${family} (fetch source);
  };
in
# nix-vm-test starts QEMU with no firmware or machine option and appends
# $QEMU_OPTS to its command line. On q35 its root drive is a SATA disk: under
# OVMF on the default machine, Linux finds no drive on the IDE controller.
pkgs.writeShellScriptBin "test-driver" ''
  export QEMU_OPTS="-machine q35 -bios ${vmPkgs.OVMF.fd}/FV/OVMF.fd''${QEMU_OPTS:+ $QEMU_OPTS}"
  exec ${test.driver}/bin/test-driver "$@"
''

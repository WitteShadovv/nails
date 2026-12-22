# Test 14: Forensic-oracle real-image slice over a VeraCrypt hidden volume --
# retain before/control/after.raw for ci/oracle/run-scan.sh.
#
# The configuration docs/threat-model.md's "Evaluation scope" names (a
# VeraCrypt hidden volume with ext4 inside, opened with cryptsetup, no swap,
# volatile journald, dead-disk analysis), on a disk-backed NixOS decoy root,
# which the whole-root session supports. The spec lives in
# lib/oracle-images.nix, shared with 13-oracle-images.nix; see its header.
args:
import ./../../lib/oracle-images.nix (args // { backend = "veracrypt"; })
// {
  name = "oracle-images-veracrypt";

  # Imaging the decoy root three times (baseline, control, post), one extra
  # reboot for the control run, the session (a soft-reboot in, a power-off and
  # a cold boot out) and three sparse retain copies; the margin
  # backends/tcrypt-veracrypt-hidden.nix gives the slow container formatting.
  globalTimeout = 3300;
}

# Test 13: Forensic-oracle real-image slice over a LUKS2 hidden volume --
# retain before/control/after.raw for ci/oracle/run-scan.sh.
#
# The spec lives in lib/oracle-images.nix, shared with
# 14-oracle-images-veracrypt.nix; see its header.
args:
import ./../../lib/oracle-images.nix (args // { backend = "luks"; })
// {
  name = "oracle-images";

  # Imaging the decoy root three times (baseline, control, post), one extra
  # reboot for the control run, the session (a soft-reboot in, a power-off and
  # a cold boot out) and three sparse retain copies; the same generous margin
  # forensic/06 uses.
  globalTimeout = 2700;
}

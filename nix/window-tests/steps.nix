# What each cell of a desktop's trace test runs once the engine and the window
# lie on the volume, for the NixOS and the distribution cells alike: Python
# with a window_trace.Trace called `trace`. The cells of a desktop run side by
# side, and all of them passing in one run admits it.
#
#   trace     the phases and the logout, each against the ordinary command;
#   konsole   on Plasma, where the window has Konsole's name: the window
#             against a real Konsole;
#   attach    the programs that try to take the window over, and its crashes.
#
# `run` leaves what it found in `problems`, by its kind, and `judge` is the
# call that fails on them.
{
  parts,
  # Whether the guest's kernel lacks the fix of CVE-2026-46333, as Python.
  openKernel ? "False",
  # Whether a software centre keeps metadata of its own there.
  packages ? false,
}:
let
  settle = ''
    ${
      if packages then
        ''
          with subtest("the software centre's metadata is fresh"):
              trace.refresh_packages()
        ''
      else
        ""
    }
    with subtest("what the timers start is done"):
        trace.run_timers()
  '';
in
{
  trace = {
    judge = "trace.verdict";
    run = ''
      with subtest("the gate, with no hook, where the desktop is not admitted"):
          trace.gate()

      ${settle}
      with subtest("the phases"):
          trace.run_phases()

      with subtest("what only the window phase has"):
          trace.analyse()
          problems = {"reads a real Konsole does not make": trace.konsole_reads_too()}

      with subtest("a logout with the window open"):
          problems["what the logout kept of the window"] = trace.kept_at_logout()
    '';
  };
  konsole = {
    judge = "trace.judge";
    run = ''
      ${settle}
      with subtest("the ordinary command"):
          trace.run_phases(("control", "control2"))

      with subtest("the window without a Konsole, against one"):
          problems = trace.against_konsole()
    '';
  };
  attach = {
    judge = "trace.judge";
    run = ''
      with subtest("no program of the operator attaches to the window as it starts"):
          trace.attach("${parts.attach}/bin/attach")

      with subtest("no program of the operator takes the window's input as it ends"):
          trace.exit_race("${parts.exitRace}/bin/exit-race", open_kernel=${openKernel})

      with subtest("a crash of the window or its helper"):
          problems = {"what a crash left": trace.crash()}
    '';
  };
}

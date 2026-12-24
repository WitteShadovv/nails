# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the bundle's window as the launcher starts it and check what it loads.

Usage: run-window.py <bundle> <out dir> <name> <loader fd>

The window starts from the bundle's entry (gui/bin/session) as `session`, with
one end of a socket pair as its standard input, as `nails gui` starts it, and
the environment this script was given (DISPLAY or WAYLAND_DISPLAY, the runtime
directory, a fonts.conf). The helper's end stays silent, so the window opens
and waits for the hello. With the loader's log (LD_DEBUG=libs,files) the
script checks, after a few seconds:

- the window still runs, as `session` with the command line `session`;
- every place the loader looked for a library is the bundle's gui/lib or a
  path that cannot resolve (/dev/null//...);
- every library the loader mapped lies in the bundle's gui/lib (the loader
  itself is named after the descriptor the entry opened it on);
- every library the window asked for by name was found, apart from the ones
  a library only tries (ALLOWED_MISSING).
"""

import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

# FreeType tries HarfBuzz for its auto-hinter and carries on without it.
ALLOWED_MISSING = {"libharfbuzz.so.0"}

# Where the bundle's build put every store path compiled in.
UNREACHABLE = "/dev/null//"
# An absolute dlopen(3), found or not (x11-dl tries its build directories).
OPENED = re.compile(r"file=(/\S+) \[\d+\];\s+dynamically loaded by")

FIND = re.compile(r"find library=(\S+) \[")
MAPPED = re.compile(r"file=(\S+) \[\d+\];\s+generating link map")
TRYING = re.compile(r"trying file=(\S+)")
INIT = re.compile(r"calling init: (\S+)")


def main() -> int:
    bundle, out, name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    loader_fd = int(sys.argv[4])
    entry = bundle / "gui/bin/session"
    lib = (bundle / "gui/lib").resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = {
        key: os.environ[key]
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "FONTCONFIG_FILE")
        if key in os.environ
    }
    env["HOME"] = str(out)
    env["LD_DEBUG"] = "libs,files"
    env["LD_DEBUG_OUTPUT"] = str(out / f"ld-{name}")
    ours, theirs = socket.socketpair()
    with open(out / f"stderr-{name}", "w") as stderr:
        window = subprocess.Popen(
            ["session"],
            executable=entry,
            stdin=theirs,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
            env=env,
            cwd="/",
        )
    theirs.close()
    failures: list[str] = []
    time.sleep(6)
    if window.poll() is not None:
        failures.append(f"the window ended with {window.returncode}")
    else:
        comm = Path(f"/proc/{window.pid}/comm").read_text().strip()
        cmdline = Path(f"/proc/{window.pid}/cmdline").read_bytes()
        if comm != "session":
            failures.append(f"the window's process is called {comm!r}")
        if cmdline != b"session\0":
            failures.append(f"the window's command line is {cmdline!r}")
        window.kill()
        window.wait()
    ours.close()

    asked: set[str] = set()
    mapped: set[str] = set()
    paths: list[str] = []
    tried: list[str] = []
    for log in sorted(out.glob(f"ld-{name}.*")):
        last_tried = None
        for line in log.read_text(errors="replace").splitlines():
            if m := FIND.search(line):
                asked.add(m.group(1))
            elif m := OPENED.search(line):
                tried.append(m.group(1))
            elif m := TRYING.search(line):
                last_tried = m.group(1)
                tried.append(last_tried)
            elif m := MAPPED.search(line):
                soname = m.group(1)
                if soname.startswith("/"):
                    tried.append(soname)
                    paths.append(soname)
                    mapped.add(os.path.basename(soname))
                else:
                    mapped.add(soname)
                    if last_tried is not None:
                        paths.append(last_tried)
                last_tried = None
            elif m := INIT.search(line):
                paths.append(m.group(1))
    if not asked:
        failures.append("the loader's log names no library: did LD_DEBUG work?")
    # Every place the loader looked, found or not, is the bundle's
    # gui/lib or a path no lookup can pass (/dev/null// is where the build
    # put every store path compiled in): a library missing from the bundle
    # is never looked for anywhere else.
    for path in sorted(set(tried)):
        if path.startswith(UNREACHABLE) or path == f"/proc/self/fd/{loader_fd}":
            continue
        # glibc-hwcaps/ subdirectories of gui/lib are tried too.
        if not Path(os.path.normpath(path)).is_relative_to(lib):
            failures.append(f"looked for outside the bundle: {path}")
    for path in sorted(set(paths)):
        # The loader's own name is the descriptor the entry opened it on.
        if path == f"/proc/self/fd/{loader_fd}":
            continue
        if Path(os.path.normpath(path)).parent != lib:
            failures.append(f"loaded from outside the bundle: {path}")
    for soname in sorted(asked - mapped - ALLOWED_MISSING):
        failures.append(f"asked for and not found: {soname}")
    if failures:
        print(f"{name}: FAILED", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        print((out / f"stderr-{name}").read_text(), file=sys.stderr)
        return 1
    print(f"{name}: {len(mapped)} libraries mapped, all from {lib}")
    for soname in sorted(mapped):
        print(f"  {soname}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

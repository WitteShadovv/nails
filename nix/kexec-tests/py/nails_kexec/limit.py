"""A time limit for one boot, kept on the host.

The test driver keeps the limit of a guest command inside the guest. The host
waits for the answer without one, and so it does for the greeting of a new root
shell. A guest that is off answers nothing: the test would stand still until the
driver's own limit, with no word of where. Here a timer on the host ends such a
boot. It logs the guest's state and the step the test stands in, and it kills
QEMU, which ends every such wait.
"""

from __future__ import annotations

import sys
import threading
import traceback
from pathlib import Path
from typing import Any

#: Seconds a boot may take. A boot takes about half a minute, and the waits that
#: have a limit of their own end before this one.
BOOT = 900.0
#: Seconds QEMU has to tell the guest's state.
STATE = 10.0
#: How many of the innermost calls the message names.
CALLS = 6


class LimitPassed(Exception):
    """A boot took longer than its limit and was ended."""


class Limit:
    """The limit of the boot ``name`` of ``machine``, for the thread that makes
    it. It runs from now on until :meth:`end`."""

    def __init__(
        self, name: str, machine: Any, qmp: Any, seconds: float = BOOT
    ) -> None:
        self.name = name
        self.machine = machine
        self.qmp = qmp
        self.seconds = seconds
        self.passed: str | None = None
        self._waits = threading.get_ident()
        self._timer = threading.Timer(seconds, self._pass)
        self._timer.daemon = True
        self._timer.start()

    def end(self) -> None:
        """The boot is over: raise when it was the limit that ended it."""
        self._timer.cancel()
        self._timer.join()
        if self.passed is not None:
            raise LimitPassed(self.passed)

    def _pass(self) -> None:
        self.passed = (
            f"the {self.name} boot took over {self.seconds:.0f} s and was ended: "
            f"the test stood in {self._step()}, the guest was {self._state()}"
        )
        self.machine.log(f"kexec flow: {self.passed}")
        if self.machine.process is not None:
            self.machine.process.kill()

    def _step(self) -> str:
        """The innermost calls of the thread that waits, the outer one first."""
        frame = sys._current_frames().get(self._waits)
        calls = traceback.extract_stack(frame)[-CALLS:] if frame else []
        return " > ".join(
            f"{call.name} ({Path(call.filename).name}:{call.lineno})" for call in calls
        )

    def _state(self) -> str:
        """QEMU's word for the guest, such as ``running`` or ``shutdown``. The
        question has a thread of its own, since QEMU may not answer either."""
        said: list[str] = []

        def ask() -> None:
            try:
                said.append(str(self.qmp.send("query-status")["status"]))
            except Exception as e:  # noqa: BLE001 - whatever it is, the boot ends
                said.append(f"unknown ({type(e).__name__}: {e})")

        asks = threading.Thread(target=ask, daemon=True)
        asks.start()
        asks.join(STATE)
        return said[0] if said else "unknown (QEMU did not answer)"

"""A time limit for one boot or one step of it, kept on the host.

The test driver keeps the limit of a guest command inside the guest. The host
waits for the answer without one, and so it does for the greeting of a new root
shell. A guest that is off answers nothing: the test would stand still until the
driver's own limit, with no word of where. Here a timer on the host ends such a
boot. It logs the guest's state and the step the test stands in, and it kills
QEMU, which ends every such wait.

A guest that works can leave the driver waiting too. QEMU drops what the guest's
shell says while the driver's socket is full. Where that is the end of a line the
driver waits for it for ever. So the shell is asked for one more line first,
which tells such a lost answer from a guest that stands still.

What QEMU drops from the middle of an answer mostly leaves no error, only a
hole. It drops nothing before the socket holds about 100 kB, which is 75 kB of
an answer. So :func:`whole` refuses a longer answer than :data:`ANSWER_BYTES`.
"""

from __future__ import annotations

import sys
import threading
import time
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
#: The driver's call that waits for the end of a line from the guest's shell.
ANSWER = "_next_newline_closed_block_from_shell"
#: How much one answer of the guest may hold. What is longer goes to a file in
#: the guest and is fetched in pieces.
ANSWER_BYTES = 48 * 1024


class LimitPassed(Exception):
    """A boot or a step took longer than its limit and was ended."""


class AnswerTooLong(Exception):
    """An answer of the guest is so long that a part of it may be lost."""


def whole(machine: Any) -> Any:
    """``machine``, whose every command from now on raises for an answer that
    may have a hole. The driver's other calls go through ``execute`` too."""
    run = machine.execute

    def execute(command: str, *args: Any, **kwargs: Any) -> tuple[int, str]:
        status, said = run(command, *args, **kwargs)
        if (size := len(said.encode())) > ANSWER_BYTES:
            raise AnswerTooLong(
                f"an answer of {size} bytes, of which the console may have lost"
                f" some, to: {command[:200]}"
            )
        return status, said

    machine.execute = execute
    return machine


class Limit:
    """The limit of the boot ``name`` of ``machine``, or of another ``what`` of
    that name, for the thread that makes it. It runs from now on until
    :meth:`end`."""

    def __init__(
        self,
        name: str,
        machine: Any,
        qmp: Any,
        seconds: float = BOOT,
        what: str = "boot",
    ) -> None:
        self.name = f"{name} {what}"
        self.machine = machine
        self.qmp = qmp
        self.seconds = seconds
        self.passed: str | None = None
        self._waits = threading.get_ident()
        self._timer = threading.Timer(seconds, self._pass)
        self._timer.daemon = True
        self._timer.start()

    def end(self) -> None:
        """It is over: raise when it was the limit that ended it."""
        self._timer.cancel()
        self._timer.join()
        if self.passed is not None:
            raise LimitPassed(self.passed)

    def _pass(self) -> None:
        step = self._step()
        self.passed = (
            f"the {self.name} took over {self.seconds:.0f} s and was ended: "
            f"the test stood in {step}, the guest was {self._state()}"
            f"{self._shell(step)}"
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

    def _shell(self, step: str) -> str:
        """What the guest's shell does with one more line, when the test stood
        in a wait for its answer. A shell that has said all it had to say
        answers it, and that ends the wait."""
        if ANSWER not in step:
            return ""
        # The innermost call moves with every piece of an answer.
        waits = step.rpartition(" > ")[0]
        try:
            self.machine.shell.send(b"echo\n")
        except Exception as e:  # noqa: BLE001 - whatever it is, the boot ends
            return f", its shell was gone ({type(e).__name__}: {e})"
        until = time.monotonic() + STATE
        while time.monotonic() < until:
            if self._step().rpartition(" > ")[0] != waits:
                return (
                    ", its shell took one more line: the end of its last answer"
                    " was lost, or the command ended only now"
                )
            time.sleep(0.05)
        return ", its shell did not answer"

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

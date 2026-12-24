"""Build VM tests and record their outcomes and durations, for the kexec
harness (ci/kexec.py).

``run_build`` builds every resolved attribute in one ``nix build --keep-going
-L``, so VMs that do not share a dependency run in parallel, one failure does
not abandon the rest, and a test that already passed with the same derivation
is substituted from a binary cache instead of booting.

A test whose output is missing from the store after its build failed. Failed
tests can be retried; one that passes on a retry is a flaky pass, reported as
FLAKY rather than hidden. A test of the kexec harness is judged by a strict
oracle, and one with a write it found is never retried: it may run once more
only when its log shows that no oracle window opened (:func:`retry_refusal`).
A run that must boot every test (``require_boot``) fails a test that was not
built in it, because the store or a binary cache already held its output,
rather than count an earlier run's pass. Durations are written as
``{"test","result","seconds"}`` JSON lines.

A run can go under a :class:`TimeLimit`, as a CI job does: one attempt of a
test runs at most a share of the run's time, so a test that hangs is stopped
by name and its log kept; and the run itself ends before the CI job would be
cancelled, so the job can still upload the logs instead of losing them all.
"""

from __future__ import annotations

import json
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from . import evaluate

# nix activity type for a derivation build (`Logger::Fields`, actBuild).
ACT_BUILD = 105
# nix result type of one line a build logged (resBuildLogLine).
RES_BUILD_LOG_LINE = 101
_NIX_PREFIX = "@nix "
DEFAULT_ATTR_PREFIX = ".#legacyPackages.x86_64-linux.e2e"
# Of a CI job's timeout, the minutes kept for the steps around the run:
# checking out and setting up Nix before it, and after it the drift report and
# the upload of the durations and of the logs of failed tests.
JOB_RESERVE_MINUTES = 5
# No test starts or is retried with less than this left before the run's time
# limit: a VM test could not boot and finish in it.
MIN_TEST_SECONDS = 60
# A failed test that ran at least its timeout less this had run out of time.
TIMEOUT_SLACK_SECONDS = 5
# How long a stopped nix build or driver gets to exit before it is killed.
STOP_GRACE_SECONDS = 30
# Lines of a failed driver's log repeated on stderr, so the cause shows in the
# job log without downloading the artifact.
LOG_TAIL_LINES = 60


class RunError(Exception):
    """This host cannot run the drivers as asked."""


@dataclass
class TestOutcome:
    result: str
    seconds: int
    flaky: bool = False
    # A failure only because the test did not boot in a run that requires it:
    # the store or a binary cache already held its output.
    not_booted: bool = False
    # The test ran out of time, its own or its share of the run's, and was
    # stopped.
    timed_out: bool = False
    # The run reached its time limit before the test could start.
    not_run: bool = False


@dataclass(frozen=True)
class TimeLimit:
    """How long a run may take, and one attempt of one test in it.

    ``deadline`` is a :func:`time.monotonic` reading: there the run stops what
    still runs, starts nothing more and reports. ``test_seconds`` bounds one
    attempt of one test.
    """

    deadline: float
    test_seconds: int

    def left(self) -> float:
        """Seconds until the deadline, never below zero."""
        return max(0.0, self.deadline - time.monotonic())

    def for_test(self) -> int:
        """The most one attempt of a test started now may take."""
        return max(1, min(self.test_seconds, int(self.left())))


def job_time_limit(job_minutes: int, retries: int) -> TimeLimit:
    """The time limit of a run in a CI job whose timeout is ``job_minutes``.

    The run ends JOB_RESERVE_MINUTES before the job would be cancelled, so it
    still reports the tests it stopped and the job still uploads their logs.
    One attempt of a test gets an equal share of the rest per attempt, half of
    it with one retry, so a test that hangs is stopped well inside the job and
    its retry can follow.
    """
    seconds = (job_minutes - JOB_RESERVE_MINUTES) * 60
    if seconds < MIN_TEST_SECONDS:
        raise RunError(
            f"a {job_minutes}-minute job leaves no time to run a test: "
            f"{JOB_RESERVE_MINUTES} minutes are kept for the steps around the run"
        )
    return TimeLimit(time.monotonic() + seconds, seconds // (retries + 1))


def ran_out(seconds: int, timeout: int | None) -> bool:
    """Whether a failed test that ran ``seconds`` failed by its ``timeout``."""
    return timeout is not None and seconds + TIMEOUT_SLACK_SECONDS >= timeout


def _drv_from_fields(payload: Mapping[str, object]) -> str | None:
    fields = payload.get("fields")
    if isinstance(fields, list) and fields and isinstance(fields[0], str):
        candidate = fields[0]
        if candidate.endswith(".drv"):
            return candidate
    text = payload.get("text")
    if isinstance(text, str):
        start = text.find("/nix/store/")
        end = text.find(".drv", start)
        if start != -1 and end != -1:
            return text[start : end + len(".drv")]
    return None


class BuildWatch:
    """Follow the ``--log-format internal-json`` stream of a ``nix build``.

    A test that starts and stops a build is a timed ``pass``; one that starts
    without stopping (killed or failed build) is a ``fail``; a test with no
    build activity was served from the store and gets no outcome here. Nix also
    stops the activity of a failed build, so the caller corrects the result
    from the store afterwards (see ``missing_outputs``).

    The lines carry no time of their own: ``clock`` is read as each start and
    stop line is fed. Feed the live stream of a running ``nix build``, never
    lines collected after it exited, in which every build would take the same
    instant and last zero seconds.

    With ``logs``, each line a test's build logs goes to ``<logs>/<test>.log``
    as it arrives, so a test stopped part way keeps its log so far. With
    ``progress``, a line there says when each test starts and stops, and nix's
    errors and warnings are copied there, so a job log shows what ran and what
    never ended even when the job itself is cut short.
    """

    def __init__(
        self,
        drv_to_test: Mapping[str, str],
        clock: Callable[[], float] = time.monotonic,
        logs: Path | None = None,
        progress: TextIO | None = None,
    ) -> None:
        self.outcomes: dict[str, TestOutcome] = {}
        self._drv_to_test = drv_to_test
        self._clock = clock
        self._logs = logs
        self._progress = progress
        self._started: dict[int, tuple[str, float]] = {}
        self._files: dict[int, TextIO] = {}

    def feed(self, line: str) -> None:
        if not line.startswith(_NIX_PREFIX):
            return
        try:
            payload = json.loads(line[len(_NIX_PREFIX) :])
        except json.JSONDecodeError:
            return
        if not isinstance(payload, dict):
            return
        action = payload.get("action")
        activity = payload.get("id")
        if action == "msg":
            self._relay(payload)
        elif not isinstance(activity, int):
            return
        elif action == "start" and payload.get("type") == ACT_BUILD:
            self._start(activity, payload)
        elif action == "result" and payload.get("type") == RES_BUILD_LOG_LINE:
            handle = self._files.get(activity)
            fields = payload.get("fields")
            if handle is not None and isinstance(fields, list) and fields:
                handle.write(f"{fields[0]}\n")
        elif action == "stop" and activity in self._started:
            test, start = self._started.pop(activity)
            seconds = round(self._clock() - start)
            self.outcomes[test] = TestOutcome("pass", seconds)
            self._close(activity)
            self._say(f"{test}: finished after {seconds}s")

    def finish(self) -> set[str]:
        """End the stream: each build that never stopped is a failure.

        Returns those tests, timed up to now.
        """
        unfinished: set[str] = set()
        now = self._clock() if self._started else 0.0
        for activity, (test, start) in self._started.items():
            self.outcomes.setdefault(test, TestOutcome("fail", round(now - start)))
            unfinished.add(test)
            self._close(activity)
        self._started.clear()
        return unfinished

    def _start(self, activity: int, payload: Mapping[str, object]) -> None:
        drv = _drv_from_fields(payload)
        test = self._drv_to_test.get(drv) if drv is not None else None
        if test is None:
            return
        self._started[activity] = (test, self._clock())
        if self._logs is not None:
            path = self._logs / f"{test}.log"
            # Line-buffered, so the log is on disk however the run ends.
            self._files[activity] = path.open("w", encoding="utf-8", buffering=1)
        self._say(f"{test}: started")

    def _close(self, activity: int) -> None:
        handle = self._files.pop(activity, None)
        if handle is not None:
            handle.close()

    def _relay(self, payload: Mapping[str, object]) -> None:
        level = payload.get("level")
        message = payload.get("msg")
        # Levels 0 and 1 are errors and warnings; the rest is chatter that the
        # failure logs hold anyway.
        if isinstance(level, int) and level <= 1 and isinstance(message, str):
            self._say(message)

    def _say(self, text: str) -> None:
        if self._progress is not None:
            print(text, file=self._progress, flush=True)


def write_durations(
    path: Path, tests: Sequence[str], outcomes: Mapping[str, TestOutcome]
) -> None:
    """Write one JSON line per resolved test, in run order.

    A test with no recorded outcome was served from the Nix store, so it counts
    as a zero-second pass rather than being dropped. A flaky pass carries
    ``"flaky": true`` next to the duration of the passing attempt, a test that
    failed only because it did not boot carries ``"not_booted": true``, one
    stopped for running out of time ``"timed_out": true``, and one the run's
    time limit kept from starting ``"not_run": true``.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for test in tests:
            outcome = outcomes.get(test, TestOutcome("pass", 0))
            record: dict[str, object] = {
                "test": test,
                "result": outcome.result,
                "seconds": outcome.seconds,
            }
            for flag in ("flaky", "not_booted", "timed_out", "not_run"):
                if getattr(outcome, flag):
                    record[flag] = True
            handle.write(json.dumps(record) + "\n")


def eval_drvs(
    tests: Sequence[str],
    attr_prefix: str,
    batch_size: int | None,
    workers: int | None = None,
) -> dict[str, str]:
    """Map each test to its ``.drv`` path, evaluating in parallel batches.

    ``batch_size`` tests go to one ``nix eval`` process, and at most
    ``workers`` processes run at once (by default as many as the host's cores
    and memory allow); without ``batch_size`` the tests are spread evenly
    over the processes. See :mod:`ci.e2e.evaluate`.
    """
    paths = evaluate.evaluate(
        attr_prefix,
        tests,
        "t: t.drvPath",
        workers=workers or evaluate.auto_workers(),
        batch_size=batch_size,
    )
    return {test: str(drv) for test, drv in paths.items()}


def missing_outputs(drv_to_test: Mapping[str, str]) -> list[str]:
    """Return the tests whose outputs are not valid store paths, in order.

    A VM test produces its output only when its script passed, so a missing
    output is a failed (or never started) test, whatever the log said.
    """
    outputs: dict[str, list[str]] = {}
    for drv, test in drv_to_test.items():
        listed = subprocess.run(
            ["nix-store", "--query", "--outputs", drv],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
        outputs[test] = listed
    paths = [path for listed in outputs.values() for path in listed]
    if not paths:
        return list(outputs)
    invalid = set(
        subprocess.run(
            ["nix-store", "--check-validity", "--print-invalid", *paths],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
    )
    return [
        test
        for test, listed in outputs.items()
        if not listed or any(path in invalid for path in listed)
    ]


@dataclass
class _Attempt:
    """One ``nix build`` of a set of tests."""

    status: int
    # The tests whose build started, timed (see BuildWatch).
    outcomes: dict[str, TestOutcome]
    # Started and still building when the stream ended.
    unfinished: set[str] = field(default_factory=set)
    # The run's time limit stopped the build.
    stopped: bool = False
    # The most any one build could run (nix --timeout), if bounded.
    timeout: int | None = None


def _build_once(
    tests: Sequence[str],
    drv_to_test: Mapping[str, str],
    jobs: int | None,
    clock: Callable[[], float],
    logs: Path | None = None,
    limit: TimeLimit | None = None,
) -> _Attempt:
    # Build by derivation path, not by flake attribute: the paths were already
    # evaluated in bounded batches, so this nix process evaluates nothing and
    # its memory stays small however many tests it runs.
    wanted = {drv: test for drv, test in drv_to_test.items() if test in tests}
    command = ["nix", "build", "--keep-going", "-L", "--log-format", "internal-json"]
    if jobs is not None:
        command += ["--max-jobs", str(jobs)]
    timeout = None
    if limit is not None:
        # nix stops any build that runs longer, a test's or another, and fails
        # it: the test's share of the run, or what is left of the run.
        timeout = limit.for_test()
        command += ["--timeout", str(timeout)]
    command += ["--no-link", *(f"{drv}^*" for drv in wanted)]

    watch = BuildWatch(wanted, clock, logs, sys.stderr)
    stopped = threading.Event()
    with subprocess.Popen(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    ) as process:
        assert process.stderr is not None
        timer = None
        if limit is not None:
            timer = threading.Timer(limit.left(), _stop_build, (process, stopped))
            timer.daemon = True
            timer.start()
        try:
            # Parsed while nix runs, so each build is timed as its start and
            # stop lines arrive.
            for raw in process.stderr:
                watch.feed(raw.rstrip("\n"))
            status = process.wait()
        finally:
            if timer is not None:
                timer.cancel()
            unfinished = watch.finish()
    return _Attempt(status, watch.outcomes, unfinished, stopped.is_set(), timeout)


def _stop_build(process: subprocess.Popen[str], stopped: threading.Event) -> None:
    """Stop a nix build at the run's time limit, as Ctrl+C would.

    Interrupted, nix ends its builds and exits; one that lingers is killed,
    which the daemon also takes as the end of the builds it ran for it.
    """
    if process.poll() is not None:
        return
    stopped.set()
    print("the run reached its time limit: stopping the build", file=sys.stderr)
    process.send_signal(signal.SIGINT)
    deadline = time.monotonic() + STOP_GRACE_SECONDS
    while process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.5)
    if process.poll() is None:
        process.kill()


def _failure(
    test: str, attempt: _Attempt, timeouts: Mapping[str, int] | None
) -> TestOutcome:
    """The outcome of a test whose output ``attempt`` left missing.

    A test that never started failed with a dependency, or, when the time limit
    stopped the build, was not run. One still running when it was stopped timed
    out, and so did one that ran into its own timeout or nix's.
    """
    built = attempt.outcomes.get(test)
    if built is None:
        return TestOutcome("fail", 0, not_run=attempt.stopped)
    limits = [t for t in ((timeouts or {}).get(test), attempt.timeout) if t]
    timed_out = (attempt.stopped and test in attempt.unfinished) or ran_out(
        built.seconds, min(limits, default=None)
    )
    return TestOutcome("fail", built.seconds, timed_out=timed_out)


def _has_text(path: Path) -> bool:
    try:
        return path.stat().st_size > 0
    except OSError:
        return False


def _write_nix_log(drv: str, path: Path) -> None:
    completed = subprocess.run(
        ["nix", "log", drv], capture_output=True, text=True, check=False
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(completed.stdout or completed.stderr, encoding="utf-8")


#: What marks a line of the block-write oracle's report in a test's log
#: (nix/e2e-tests/py/nails_e2e/blockwrites.py).
ORACLE_MARK = "block-write oracle"
#: What marks a line of the kexec harness's strict oracle in a test's log
#: (nix/kexec-tests/py/nails_kexec/verdict.py).
KEXEC_ORACLE_MARK = "kexec oracle"
#: The lines of the strict oracle after which a failed test is never run
#: again: it prints the first before it puts a bitmap on any drive, so a log
#: without it comes from a run in which no window opened; the others say what
#: a window found.
KEXEC_WINDOW_MARKS = (
    "kexec oracle: window opened",
    "kexec oracle: finding",
    "kexec oracle: error",
)
#: The names of the kexec harness's tests: they keep the strict rule even
#: where their log is lost.
KEXEC_TEST_PREFIX = "kexec-"
#: How many times a failed test under the strict rule may run again.
STRICT_RETRIES = 1


def is_strict(test: str, text: str) -> bool:
    """Whether ``test``, with the log ``text``, runs under the strict oracle."""
    return test.startswith(KEXEC_TEST_PREFIX) or KEXEC_ORACLE_MARK in text


def retry_refusal(test: str, text: str, retry: int) -> str | None:
    """Why the failed ``test``, whose log holds ``text`` ("" where it has
    none), may not run its ``retry``-th retry (1 for the first); ``None``
    when it may.

    A test outside the kexec harness may always, up to the run's retries. A
    test under its strict oracle may run again once, and only when its log
    is there and shows that no oracle window opened: a run with a finding or
    an oracle error is never retried, so a write that happens in one run of
    two cannot pass on the second.
    """
    if not is_strict(test, text):
        return None
    if retry > STRICT_RETRIES:
        return (
            f"it ran again {STRICT_RETRIES} time(s) already, the most a test "
            "under the strict oracle gets"
        )
    if not text.strip():
        return "its log is missing, so it cannot show that no oracle window opened"
    for mark in KEXEC_WINDOW_MARKS:
        if mark in text:
            return f"an oracle window opened (its log says {mark!r})"
    return None


def _log_text(log: Path) -> str:
    try:
        return log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _retryable(
    tests: Sequence[str], logs: Path, retry: int, refused: set[str]
) -> list[str]:
    """Those of the failed ``tests`` that may run their ``retry``-th retry
    (:func:`retry_refusal`). Each refusal is printed with its reason once and
    added to ``refused``, and each strict test that runs again says why."""
    again: list[str] = []
    for test in tests:
        if test in refused:
            continue
        text = _log_text(logs / f"{test}.log")
        why = retry_refusal(test, text, retry)
        if why is not None:
            refused.add(test)
            print(f"{test}: not retried: {why}", file=sys.stderr)
            continue
        if is_strict(test, text):
            print(f"{test}: run again: no oracle window opened", file=sys.stderr)
        again.append(test)
    return again


def keep_oracle_report(log: Path) -> Path | None:
    """Copy the oracles' reports out of ``log`` before a passing test's log is
    removed, as ``<test>.block-writes.txt`` beside it: the lines of the
    block-write oracle and of the kexec harness's strict oracle, and the
    writer lines indented below each. The block-write oracle reports without
    failing a test, and the strict oracle's passing report holds what the
    hidden volume took, so a green test's report would go with its log.
    Returns where it is kept, or ``None`` where the log has none."""
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    kept: list[str] = []
    following = False
    for line in lines:
        if ORACLE_MARK in line or KEXEC_ORACLE_MARK in line:
            kept.append(line)
            following = True
        elif following and line.startswith("    "):
            kept.append(line)
        else:
            following = False
    if not kept:
        return None
    report = log.with_name(log.name.removesuffix(".log") + ".block-writes.txt")
    report.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return report


def _keep_failed_attempt(logs: Path, test: str, attempt: int) -> Path | None:
    """Keep the log of ``test``'s failed ``attempt`` (1 for the first) before
    its retry writes its own, as ``<test>.attempt-<attempt>.log``, so a test
    that passes on its retry still leaves the log of the attempt that failed,
    as far as it got. Returns where the log is kept, or ``None`` where the
    attempt left none.
    """
    path = logs / f"{test}.log"
    if not path.exists():
        return None
    kept = logs / f"{test}.attempt-{attempt}.log"
    path.replace(kept)
    print(
        f"{test}: the log of attempt {attempt} is kept as {kept.name}",
        file=sys.stderr,
    )
    return kept


def run_build(
    tests: Sequence[str],
    attr_prefix: str = DEFAULT_ATTR_PREFIX,
    jobs: int | None = None,
    durations_out: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    retries: int = 0,
    log_dir: Path | None = None,
    report: Callable[[Sequence[str], Mapping[str, TestOutcome]], None] | None = None,
    eval_batch: int | None = None,
    eval_workers: int | None = None,
    require_boot: bool = False,
    timeouts: Mapping[str, int] | None = None,
    limit: TimeLimit | None = None,
) -> int:
    """Build every resolved test in one ``nix build`` and record outcomes.

    The derivations are evaluated first, ``eval_batch`` tests per ``nix eval``
    process and ``eval_workers`` processes at once (see :func:`eval_drvs`),
    and then built by path with at most ``jobs`` VM tests at a time. Each
    test's build log is kept as it runs, and a line on stderr says when each
    test starts and finishes.

    Failed tests are rebuilt up to ``retries`` more times (Nix does not cache a
    failure); a test that passes on a retry is a flaky pass. A test under the
    kexec harness's strict oracle is rebuilt once at most, and only when its
    log shows that no oracle window opened (:func:`retry_refusal`). The log of each
    failed attempt before a retry is kept in ``log_dir`` as
    ``<test>.attempt-<n>.log`` (:func:`_keep_failed_attempt`). With
    ``require_boot``, a test that passed without being built, because the
    store or a binary cache already held its output, fails as not booted, so
    that a runner whose own Nix settings or store hold an earlier run's pass
    cannot pass it off as this run's.

    With a ``limit``, nix stops any build that runs longer than one test's
    share of it, and the build is stopped when the run reaches its deadline: a
    test still running then timed out, one that had not started was not run,
    and no retry starts with less than MIN_TEST_SECONDS left. ``timeouts``
    (each test's own, from the metadata) tell a test that its driver stopped
    for running out of time from one that failed. The log of every failed test
    is kept in ``log_dir``, and the tail of a timed-out test's is printed.

    Returns 0 when every test passed, 1 when a test still fails, timed out,
    was not run or did not boot, and the ``nix build`` status when the build
    failed without a failed test to blame (an evaluation error, for example),
    which is never retried. Nix is required; this is reached only through the
    ``run`` subcommand.
    """
    if not tests:
        return 0
    test_to_drv = eval_drvs(tests, attr_prefix, eval_batch, eval_workers)
    drv_to_test = {drv: test for test, drv in test_to_drv.items()}
    keep_logs = log_dir is not None
    logs = log_dir if log_dir is not None else Path(tempfile.mkdtemp(prefix="e2e-"))
    logs.mkdir(parents=True, exist_ok=True)

    attempt = _build_once(tests, drv_to_test, jobs, clock, logs, limit)
    status, outcomes, stopped = attempt.status, dict(attempt.outcomes), attempt.stopped
    failed: list[str] = []
    if status != 0:
        failed = missing_outputs(drv_to_test)
        for test in failed:
            outcomes[test] = _failure(test, attempt, timeouts)
    # A test that passed without a build in the attempt that passed it was
    # served from the store or a binary cache: its pass is an earlier run's.
    served = {test for test in tests if test not in outcomes}

    refused: set[str] = set()
    for done in range(1, retries + 1):
        again = _retryable(failed, logs, done, refused)
        if not again:
            break
        if limit is not None and limit.left() < MIN_TEST_SECONDS:
            print(
                f"no time left to retry {len(again)} failed test(s): "
                f"{' '.join(again)}",
                file=sys.stderr,
            )
            break
        print(
            f"retrying {len(again)} failed test(s): {' '.join(again)}",
            file=sys.stderr,
        )
        for test in again:
            _keep_failed_attempt(logs, test, done)
        retry_map = {test_to_drv[test]: test for test in again}
        retried = _build_once(again, retry_map, jobs, clock, logs, limit)
        stopped = stopped or retried.stopped
        still_failed = set(missing_outputs(retry_map))
        for test in again:
            if test not in still_failed:
                seconds = retried.outcomes.get(test, TestOutcome("pass", 0)).seconds
                outcomes[test] = TestOutcome("pass", seconds, flaky=True)
                if test not in retried.outcomes:
                    served.add(test)
            elif test in retried.outcomes:
                outcomes[test] = _failure(test, retried, timeouts)
        failed = [test for test in failed if test not in again or test in still_failed]

    not_booted: list[str] = []
    if require_boot:
        not_booted = [test for test in tests if test in served]
        for test in not_booted:
            outcomes[test] = TestOutcome("fail", 0, not_booted=True)
        if not_booted:
            print(
                f"{len(not_booted)} test(s) did not boot, because the store or a "
                "binary cache already held their results, and this run must "
                f"boot every test: {' '.join(not_booted)}",
                file=sys.stderr,
            )

    log_paths: dict[str, str] = {}
    for test in tests:
        path = logs / f"{test}.log"
        if test not in failed or outcomes[test].not_run:
            # Passing logs are removed; only failures are worth uploading,
            # and the block-write oracle's report of every test.
            keep_oracle_report(path)
            path.unlink(missing_ok=True)
            continue
        if not _has_text(path):
            _write_nix_log(test_to_drv[test], path)
        if outcomes[test].timed_out:
            print(
                f"{test} ran out of time after {outcomes[test].seconds}s; the end "
                f"of its log:\n{_tail(path, LOG_TAIL_LINES)}",
                file=sys.stderr,
            )
        log_paths[test] = str(path) if keep_logs else f"nix log {test_to_drv[test]}"
    if not keep_logs:
        shutil.rmtree(logs, ignore_errors=True)
    if durations_out is not None:
        write_durations(durations_out, tests, outcomes)
    print(format_console_summary(tests, outcomes, log_paths), file=sys.stderr)
    if report is not None:
        report(tests, outcomes)
    if (
        status != 0
        and not failed
        and not stopped
        and not any(o.flaky for o in outcomes.values())
    ):
        # The build failed, yet every test output exists: nothing to retry and
        # nothing to blame, so pass the original status on.
        return status
    return 1 if failed or not_booted else 0


def _tail(path: Path, count: int) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-count:])


def _label(outcome: TestOutcome) -> str:
    if outcome.not_booted:
        return "FAIL (not booted)"
    if outcome.not_run:
        return "FAIL (not run)"
    if outcome.timed_out:
        return "FAIL (timed out)"
    if outcome.result == "fail":
        return "FAIL"
    if outcome.flaky:
        return "FLAKY (passed on retry)"
    return "pass"


def format_console_summary(
    tests: Sequence[str],
    outcomes: Mapping[str, TestOutcome],
    logs: Mapping[str, str],
) -> str:
    """One line per test for the terminal, each failure with its log.

    A test with no recorded outcome was served from the store; it is listed as
    ``cached`` so a reader can tell it apart from a test that booted.
    """
    lines = []
    for test in tests:
        outcome = outcomes.get(test)
        if outcome is None:
            label, seconds = "cached", "-"
        else:
            label, seconds = _label(outcome), f"{outcome.seconds}s"
        line = f"{label:<24} {seconds:>6}  {test}"
        if test in logs:
            line += f"  log: {logs[test]}"
        lines.append(line)
    failed = sum(1 for o in outcomes.values() if o.result == "fail")
    lines.append(f"{len(tests)} test(s), {failed} failed")
    return "\n".join(lines)


def format_summary(
    heading: str, tests: Sequence[str], outcomes: Mapping[str, TestOutcome]
) -> str:
    """Markdown table of every test's result, failures and flaky passes first."""
    rows = [(test, outcomes.get(test, TestOutcome("pass", 0))) for test in tests]
    rows.sort(key=lambda row: (row[1].result != "fail", not row[1].flaky))
    failed = sum(1 for _test, outcome in rows if outcome.result == "fail")
    flaky = sum(1 for _test, outcome in rows if outcome.flaky)
    lines = [
        f"## {heading}",
        "",
        f"{len(rows)} test(s): {len(rows) - failed} passed ({flaky} FLAKY), "
        f"{failed} failed.",
        "",
        "| Test | Result | Seconds |",
        "|---|---|---:|",
    ]
    lines += [
        f"| `{test}` | {_label(outcome)} | {outcome.seconds} |"
        for test, outcome in rows
    ]
    return "\n".join(lines) + "\n\n"


def format_annotations(
    tests: Sequence[str], outcomes: Mapping[str, TestOutcome]
) -> list[str]:
    """GitHub workflow commands that flag each failed and flaky test."""
    annotations = []
    for test in tests:
        outcome = outcomes.get(test)
        if outcome is None:
            continue
        if outcome.not_booted:
            annotations.append(
                f"::error title=E2E test not booted::{test} did not boot: the "
                "store or a binary cache already held its result, and this run "
                "must boot every test"
            )
        elif outcome.not_run:
            annotations.append(
                f"::error title=E2E test not run::{test} did not start: the run "
                "reached its time limit first"
            )
        elif outcome.timed_out:
            annotations.append(
                f"::error title=E2E test timed out::{test} ran out of time after "
                f"{outcome.seconds}s and was stopped; its log so far is kept with "
                "the logs of the failed tests"
            )
        elif outcome.result == "fail":
            annotations.append(f"::error title=E2E test failed::{test} failed")
        elif outcome.flaky:
            annotations.append(
                f"::warning title=FLAKY E2E test::{test} failed, then passed on retry"
            )
    return annotations

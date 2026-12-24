"""Tests for ci/e2e/run.py: the internal-json duration parser and one build."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from ci.e2e import evaluate, run

DRV_TO_TEST = {"/nix/store/a.drv": "a", "/nix/store/b.drv": "b"}


def _running(pid: int, wait: float = 5.0) -> bool:
    """Whether a process is still alive (not gone, and not a zombie) after
    up to ``wait`` seconds."""
    deadline = time.monotonic() + wait
    while True:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        except OSError:
            return False
        # The state follows the command name, which is in parentheses.
        if stat.rpartition(")")[2].split()[0] == "Z":
            return False
        if time.monotonic() > deadline:
            return True
        time.sleep(0.1)
REPO_ROOT = Path(__file__).resolve().parents[2]


class LiveTimingTest(unittest.TestCase):
    """A build is timed while nix runs, as its start and stop lines arrive."""

    def test_each_build_takes_the_time_between_its_lines(self) -> None:
        lines = [
            '@nix {"action":"start","type":105,"id":1,"fields":["/nix/store/a.drv"]}\n',
            '@nix {"action":"start","type":105,"id":2,"fields":["/nix/store/b.drv"]}\n',
            '@nix {"action":"stop","id":1}\n',
            '@nix {"action":"msg","level":0,"msg":"error: a warning of b"}\n',
            '@nix {"action":"stop","id":2}\n',
        ]
        arrived = 0

        def stream() -> Iterator[str]:
            nonlocal arrived
            for line in lines:
                arrived += 1
                yield line

        process = mock.MagicMock()
        process.__enter__.return_value = process
        process.stderr = stream()
        process.wait.return_value = 0
        with (
            mock.patch.object(run.subprocess, "Popen", return_value=process),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            # Ten seconds pass between two lines. Lines read to the end before
            # any was parsed would all carry the time of the last one.
            attempt = run._build_once(
                ["a", "b"], DRV_TO_TEST, None, lambda: arrived * 10.0
            )
        self.assertEqual(attempt.status, 0)
        self.assertEqual(
            attempt.outcomes,
            {"a": run.TestOutcome("pass", 20), "b": run.TestOutcome("pass", 30)},
        )
        self.assertFalse(attempt.stopped)
        # Each test's start and finish, and nix's own errors and warnings.
        self.assertEqual(
            stderr.getvalue().splitlines(),
            [
                "a: started",
                "b: started",
                "a: finished after 20s",
                "error: a warning of b",
                "b: finished after 30s",
            ],
        )


class WriteDurationsTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)

    def test_writes_one_line_per_test_in_run_order(self) -> None:
        path = self.tmp / "nested" / "e2e-durations.json"
        outcomes = {
            "a": run.TestOutcome("pass", 120),
            "b": run.TestOutcome("fail", 0),
        }
        run.write_durations(path, ["a", "b", "cached"], outcomes)
        records = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual(
            records,
            [
                {"test": "a", "result": "pass", "seconds": 120},
                {"test": "b", "result": "fail", "seconds": 0},
                {"test": "cached", "result": "pass", "seconds": 0},
            ],
        )

    def test_a_test_out_of_time_or_never_run_says_so(self) -> None:
        path = self.tmp / "e2e-durations.json"
        outcomes = {
            "h": run.TestOutcome("fail", 750, timed_out=True),
            "q": run.TestOutcome("fail", 0, not_run=True),
        }
        run.write_durations(path, ["h", "q"], outcomes)
        self.assertEqual(
            [json.loads(line) for line in path.read_text().splitlines()],
            [
                {"test": "h", "result": "fail", "seconds": 750, "timed_out": True},
                {"test": "q", "result": "fail", "seconds": 0, "not_run": True},
            ],
        )


class RunBuildTest(unittest.TestCase):
    """run_build against a stand-in `nix` that serves drvPaths and build logs."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        self.log = self.tmp / "nix.log"
        fake = bin_dir / "nix"
        fake.write_text(
            # The interpreter running these tests, by its path: the hermetic Nix
            # build sandbox the ci-python check runs in has no /usr/bin/env.
            f"#!{sys.executable}\n"
            "import json, os, sys, time\n"
            "def emit(payload):\n"
            "    print('@nix ' + json.dumps(payload), file=sys.stderr, flush=True)\n"
            "args = sys.argv[1:]\n"
            "if args[0] == 'eval':\n"
            "    expression = args[args.index('--apply') + 1]\n"
            "    names = json.loads(expression.split(\"''\")[1])\n"
            "    print(json.dumps({n: f'/nix/store/{n}.drv' for n in names}))\n"
            "elif args[0] == 'build':\n"
            "    with open(os.environ['FAKE_NIX_LOG'], 'a') as log:\n"
            "        log.write('build ' + ' '.join(args) + '\\n')\n"
            # A test whose name FAKE_NIX_SERVED lists is already in the store: no build.
            "    served = os.environ.get('FAKE_NIX_SERVED', '').split()\n"
            "    ident = 0\n"
            "    for arg in args:\n"
            "        if arg.startswith('/nix/store/') and arg.endswith('.drv^*'):\n"
            "            drv = arg.removesuffix('^*')\n"
            "            name = drv.removeprefix('/nix/store/').removesuffix('.drv')\n"
            "            if name in served:\n"
            "                continue\n"
            "            ident += 1\n"
            "            emit({'action': 'start', 'type': 105, 'id': ident,\n"
            "                  'fields': [drv]})\n"
            "            emit({'action': 'result', 'type': 101, 'id': ident,\n"
            "                  'fields': [name + ' logged this']})\n"
            # A test FAKE_NIX_ORACLE names logs a block-write oracle verdict.
            "            if name in os.environ.get('FAKE_NIX_ORACLE', '').split():\n"
            "                line = 'machine: block-write oracle verdict: x'\n"
            "                emit({'action': 'result', 'type': 101, 'id': ident,\n"
            "                      'fields': [line]})\n"
            # The test FAKE_NIX_HANG names never finishes: the build waits
            # until it is stopped, and the tests after it never start.
            "            if name == os.environ.get('FAKE_NIX_HANG'):\n"
            "                time.sleep(60)\n"
            "            emit({'action': 'stop', 'id': ident})\n"
            # FAKE_NIX_FAIL fails the build, as a failed test does.
            "    if os.environ.get('FAKE_NIX_FAIL'):\n"
            "        sys.exit(1)\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        self.bin_dir = bin_dir

    def test_one_build_records_one_duration_per_test(self) -> None:
        durations = self.tmp / "e2e-durations.json"
        env = {
            **os.environ,
            "PATH": f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "FAKE_NIX_LOG": str(self.log),
        }
        with mock.patch.dict(os.environ, env, clear=True):
            status = run.run_build(
                ["basic-workflow", "verify"],
                durations_out=durations,
                clock=iter([0.0, 5.0, 60.0, 75.0]).__next__,
            )
        self.assertEqual(status, 0)
        build_calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(build_calls), 1, build_calls)
        records = [json.loads(line) for line in durations.read_text().splitlines()]
        self.assertEqual([r["test"] for r in records], ["basic-workflow", "verify"])
        self.assertTrue(all(r["result"] == "pass" for r in records))

    def test_builds_by_derivation_path_with_bounded_jobs(self) -> None:
        env = {
            **os.environ,
            "PATH": f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "FAKE_NIX_LOG": str(self.log),
        }
        with (
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = run.run_build(
                ["basic-workflow", "verify"],
                jobs=3,
                clock=iter([0.0, 5.0, 60.0, 75.0]).__next__,
            )
        self.assertEqual(status, 0)
        (call,) = self.log.read_text(encoding="utf-8").splitlines()
        args = call.split()
        self.assertIn("--keep-going", args)
        self.assertEqual(args[args.index("--max-jobs") + 1], "3")
        self.assertIn("/nix/store/basic-workflow.drv^*", args)
        self.assertFalse([a for a in args if ".e2e." in a], args)
        self.assertIn("2 test(s), 0 failed", stderr.getvalue())

    def test_a_test_the_store_served_fails_only_a_run_that_must_boot(self) -> None:
        env = {
            **os.environ,
            "PATH": f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "FAKE_NIX_LOG": str(self.log),
            "FAKE_NIX_SERVED": "verify",
        }
        for require_boot, expected in ((False, 0), (True, 1)):
            durations = self.tmp / f"durations-{require_boot}.jsonl"
            with (
                mock.patch.dict(os.environ, env, clear=True),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                status = run.run_build(
                    ["basic-workflow", "verify"],
                    durations_out=durations,
                    clock=iter([0.0, 30.0]).__next__,
                    require_boot=require_boot,
                )
            self.assertEqual(status, expected, stderr.getvalue())
            records = [json.loads(line) for line in durations.read_text().splitlines()]
            self.assertEqual(records[0]["result"], "pass")
            self.assertEqual(records[1]["result"], "fail" if require_boot else "pass")
            self.assertEqual(records[1].get("not_booted", False), require_boot)


    def environ(self, **extra: str) -> dict[str, str]:
        return {
            **os.environ,
            "PATH": f"{self.bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "FAKE_NIX_LOG": str(self.log),
            **extra,
        }

    def test_the_log_of_a_failed_test_is_kept_as_it_was_built(self) -> None:
        logs = self.tmp / "logs"
        with (
            mock.patch.dict(os.environ, self.environ(FAKE_NIX_FAIL="1"), clear=True),
            mock.patch.object(run, "missing_outputs", return_value=["verify"]),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            status = run.run_build(["basic-workflow", "verify"], log_dir=logs)
        self.assertEqual(status, 1)
        self.assertEqual(
            (logs / "verify.log").read_text(encoding="utf-8"), "verify logged this\n"
        )
        # Passing logs are removed; only failures are worth uploading.
        self.assertFalse((logs / "basic-workflow.log").exists())

    def test_the_strict_oracle_report_of_a_passing_test_is_kept(self) -> None:
        log = self.tmp / "kexec-f1.log"
        log.write_text(
            "machine: kexec oracle: strict\n"
            "machine: booting\n"
            "machine: kexec oracle: hidden data area: 210763776 bytes\n"
            "machine: kexec oracle: verdict: pass\n",
            encoding="utf-8",
        )
        kept = run.keep_oracle_report(log)
        assert kept is not None
        self.assertEqual(
            kept.read_text(encoding="utf-8").splitlines(),
            [
                "machine: kexec oracle: strict",
                "machine: kexec oracle: hidden data area: 210763776 bytes",
                "machine: kexec oracle: verdict: pass",
            ],
        )

    def test_the_oracle_report_of_a_passing_test_is_kept(self) -> None:
        log = self.tmp / "t.log"
        log.write_text(
            "boot\n"
            "machine: block-write oracle: a: switch: decoy drive drive1: 1 bytes\n"
            "    sectors 0: the whole disk, ext4 blocks 0-0: superblock of group 0\n"
            "machine: other\n    indented but not the oracle's\n"
            "machine: block-write oracle verdict: no finding\n",
            encoding="utf-8",
        )
        kept = run.keep_oracle_report(log)
        assert kept is not None
        self.assertEqual(kept.name, "t.block-writes.txt")
        self.assertEqual(
            kept.read_text(encoding="utf-8").splitlines(),
            [
                "machine: block-write oracle: a: switch: decoy drive drive1: 1 bytes",
                "    sectors 0: the whole disk, ext4 blocks 0-0: superblock of group 0",
                "machine: block-write oracle verdict: no finding",
            ],
        )
        (self.tmp / "u.log").write_text("nothing\n", encoding="utf-8")
        self.assertIsNone(run.keep_oracle_report(self.tmp / "u.log"))
        self.assertIsNone(run.keep_oracle_report(self.tmp / "missing.log"))

    def test_a_passing_build_keeps_the_oracle_report_of_its_log(self) -> None:
        logs = self.tmp / "logs"
        with (
            mock.patch.dict(
                os.environ, self.environ(FAKE_NIX_ORACLE="verify"), clear=True
            ),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            status = run.run_build(["basic-workflow", "verify"], log_dir=logs)
        self.assertEqual(status, 0)
        self.assertFalse((logs / "verify.log").exists())
        self.assertEqual(
            (logs / "verify.block-writes.txt").read_text(encoding="utf-8"),
            "machine: block-write oracle verdict: x\n",
        )
        self.assertFalse((logs / "basic-workflow.block-writes.txt").exists())

    def test_a_pass_on_retry_keeps_the_log_of_the_attempt_that_failed(self) -> None:
        logs = self.tmp / "logs"
        with (
            mock.patch.dict(os.environ, self.environ(FAKE_NIX_FAIL="1"), clear=True),
            mock.patch.object(run, "missing_outputs", side_effect=[["verify"], []]),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = run.run_build(
                ["basic-workflow", "verify"], log_dir=logs, retries=1
            )
        self.assertEqual(status, 0, stderr.getvalue())
        self.assertIn("FLAKY", stderr.getvalue())
        # The failed attempt's log stays for the upload, beside nothing else:
        # the passing attempts' logs are removed.
        self.assertEqual(
            sorted(log.name for log in logs.glob("*.log")), ["verify.attempt-1.log"]
        )
        self.assertEqual(
            (logs / "verify.attempt-1.log").read_text(encoding="utf-8"),
            "verify logged this\n",
        )
        self.assertIn("verify: the log of attempt 1 is kept", stderr.getvalue())

    def test_the_time_limit_stops_a_hung_test_and_keeps_its_log(self) -> None:
        logs = self.tmp / "logs"
        durations = self.tmp / "durations.jsonl"
        limit = run.TimeLimit(time.monotonic() + 1.0, 600)
        with (
            mock.patch.dict(
                os.environ, self.environ(FAKE_NIX_HANG="verify"), clear=True
            ),
            mock.patch.object(run, "STOP_GRACE_SECONDS", 5),
            mock.patch.object(
                run, "missing_outputs", return_value=["verify", "lifecycle"]
            ),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = run.run_build(
                ["basic-workflow", "verify", "lifecycle"],
                durations_out=durations,
                log_dir=logs,
                retries=1,
                limit=limit,
            )
        self.assertEqual(status, 1)
        records = {
            record["test"]: record
            for record in map(json.loads, durations.read_text().splitlines())
        }
        self.assertEqual(records["basic-workflow"]["result"], "pass")
        self.assertEqual(records["verify"]["result"], "fail")
        self.assertTrue(records["verify"]["timed_out"])
        self.assertTrue(records["lifecycle"]["not_run"])
        # The hung test's log up to the stop, and nothing for the others.
        self.assertEqual(
            (logs / "verify.log").read_text(encoding="utf-8"), "verify logged this\n"
        )
        self.assertFalse((logs / "basic-workflow.log").exists())
        self.assertFalse((logs / "lifecycle.log").exists())
        # nix was told the test's share, and nothing was retried: the run was
        # out of time.
        (call,) = self.log.read_text(encoding="utf-8").splitlines()
        self.assertIn("--timeout", call.split())
        text = stderr.getvalue()
        self.assertIn("verify: started", text)
        self.assertIn("the run reached its time limit: stopping the build", text)
        self.assertIn("verify ran out of time after", text)
        self.assertIn("verify logged this", text)
        self.assertIn("no time left to retry 2 failed test(s)", text)


class FailureTest(unittest.TestCase):
    """How run_build tells a test that failed from one that ran out of time."""

    def test_a_build_still_running_at_the_stop_timed_out(self) -> None:
        attempt = run._Attempt(
            1, {"a": run.TestOutcome("fail", 30)}, unfinished={"a"}, stopped=True
        )
        self.assertEqual(
            run._failure("a", attempt, None),
            run.TestOutcome("fail", 30, timed_out=True),
        )

    def test_a_test_the_stop_kept_from_starting_was_not_run(self) -> None:
        attempt = run._Attempt(1, {}, stopped=True)
        self.assertEqual(
            run._failure("a", attempt, None), run.TestOutcome("fail", 0, not_run=True)
        )

    def test_a_test_that_never_started_otherwise_failed(self) -> None:
        # A dependency failed, so its build never started.
        self.assertEqual(
            run._failure("a", run._Attempt(1, {}), None), run.TestOutcome("fail", 0)
        )

    def test_a_build_nix_stopped_at_its_timeout_timed_out(self) -> None:
        attempt = run._Attempt(101, {"a": run.TestOutcome("pass", 750)}, timeout=750)
        self.assertTrue(run._failure("a", attempt, {"a": 900}).timed_out)

    def test_a_driver_stopped_by_its_own_timeout_timed_out(self) -> None:
        attempt = run._Attempt(1, {"a": run.TestOutcome("pass", 902)}, timeout=1500)
        self.assertTrue(run._failure("a", attempt, {"a": 900}).timed_out)

    def test_a_failure_well_inside_its_time_is_a_plain_failure(self) -> None:
        attempt = run._Attempt(1, {"a": run.TestOutcome("pass", 120)}, timeout=750)
        self.assertEqual(
            run._failure("a", attempt, {"a": 900}), run.TestOutcome("fail", 120)
        )


class TimeLimitTest(unittest.TestCase):
    def test_a_job_keeps_its_reserve_and_shares_the_rest_per_attempt(self) -> None:
        with mock.patch.object(run.time, "monotonic", return_value=1000.0):
            limit = run.job_time_limit(30, retries=1)
            self.assertEqual(limit.deadline, 1000.0 + 25 * 60)
            self.assertEqual(limit.test_seconds, 750)
            self.assertEqual(limit.for_test(), 750)
        self.assertEqual(run.job_time_limit(30, retries=0).test_seconds, 1500)

    def test_a_test_is_stopped_well_before_its_shard_job(self) -> None:
        # A short job, the kexec lane's (90 minutes) and a longer one: one
        # attempt of a test, even with its retry after it, ends with time to
        # spare for the reporting and the uploads.
        for minutes in (30, 45, 90, 120):
            with self.subTest(minutes=minutes):
                limit = run.job_time_limit(minutes, retries=1)
                self.assertLessEqual(limit.test_seconds, minutes * 60 / 2)
                self.assertLessEqual(
                    2 * limit.test_seconds, (minutes - run.JOB_RESERVE_MINUTES) * 60
                )

    def test_a_test_never_runs_past_the_deadline(self) -> None:
        limit = run.TimeLimit(deadline=1100.0, test_seconds=750)
        with mock.patch.object(run.time, "monotonic", return_value=1000.0):
            self.assertEqual(limit.left(), 100.0)
            self.assertEqual(limit.for_test(), 100)
        with mock.patch.object(run.time, "monotonic", return_value=1200.0):
            self.assertEqual(limit.left(), 0.0)
            self.assertEqual(limit.for_test(), 1)

    def test_a_job_too_short_for_its_reserve_is_refused(self) -> None:
        with self.assertRaisesRegex(run.RunError, "leaves no time to run a test"):
            run.job_time_limit(run.JOB_RESERVE_MINUTES, retries=1)


class EvalDrvsTest(unittest.TestCase):
    @staticmethod
    def names(command: list[str]) -> list[str]:
        return json.loads(command[command.index("--apply") + 1].split("''")[1])

    def fake_run(self, calls: list[list[str]]):
        def fake(command, **_kwargs):
            calls.append(command)
            payload = {name: f"/nix/store/{name}.drv" for name in self.names(command)}
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

        return fake

    def test_batches_bound_each_nix_eval_process(self) -> None:
        calls: list[list[str]] = []
        with mock.patch.object(
            evaluate.subprocess, "run", side_effect=self.fake_run(calls)
        ):
            drvs = run.eval_drvs(["a", "b", "c", "d", "e"], ".#x.e2e", 2, workers=3)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(c[:3] == ["nix", "eval", "--json"] for c in calls))
        self.assertTrue(all(len(self.names(c)) <= 2 for c in calls))
        self.assertEqual(drvs["e"], "/nix/store/e.drv")
        self.assertEqual(list(drvs), ["a", "b", "c", "d", "e"])

    def test_without_a_batch_size_the_tests_spread_over_the_processes(self) -> None:
        calls: list[list[str]] = []
        with mock.patch.object(
            evaluate.subprocess, "run", side_effect=self.fake_run(calls)
        ):
            drvs = run.eval_drvs(["a", "b", "c", "d", "e"], ".#x.e2e", None, workers=2)
        self.assertEqual(sorted(len(self.names(c)) for c in calls), [2, 3])
        self.assertEqual(list(drvs), ["a", "b", "c", "d", "e"])


class ConsoleSummaryTest(unittest.TestCase):
    def test_lists_every_test_with_failure_logs(self) -> None:
        text = run.format_console_summary(
            ["a", "b", "c"],
            {"a": run.TestOutcome("pass", 50), "b": run.TestOutcome("fail", 7)},
            {"b": "/logs/b.log"},
        )
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("pass") and lines[0].endswith("a"))
        self.assertIn("FAIL", lines[1])
        self.assertTrue(lines[1].endswith("log: /logs/b.log"))
        self.assertTrue(lines[2].startswith("cached"))
        self.assertEqual(lines[3], "3 test(s), 1 failed")


class RetryTest(unittest.TestCase):
    """run_build's failure detection, retry and flaky marking, nix mocked out."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        patches = [
            mock.patch.object(run, "eval_drvs", side_effect=self._drvs),
            mock.patch.object(run, "_write_nix_log", side_effect=self._log),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.logged: list[str] = []

    @staticmethod
    def _drvs(tests, *_args) -> dict[str, str]:
        return {test: f"/nix/store/{test}.drv" for test in tests}

    def _log(self, drv: str, path: Path) -> None:
        self.logged.append(path.name)

    def run_with(
        self,
        builds: list[tuple[int, dict[str, run.TestOutcome]]],
        missing: list[list[str]],
        retries: int,
        require_boot: bool = False,
        tests: tuple[str, ...] = ("a", "b", "c"),
        logs: dict[str, str] | None = None,
    ) -> tuple[int, list[dict[str, object]], list[list[str]]]:
        """Run ``tests`` through stand-in builds, each failed test's log
        holding what ``logs`` gives for it, as the build would have written
        it."""
        built: list[list[str]] = []
        log_dir = self.tmp / "logs"

        def fake_build(tests, *_args):
            built.append(list(tests))
            status, outcomes = builds.pop(0)
            for test in tests:
                if test in (logs or {}):
                    log_dir.mkdir(parents=True, exist_ok=True)
                    (log_dir / f"{test}.log").write_text(
                        (logs or {})[test], encoding="utf-8"
                    )
            return run._Attempt(status, outcomes)

        durations = self.tmp / "d.jsonl"
        with (
            mock.patch.object(run, "_build_once", side_effect=fake_build),
            mock.patch.object(run, "missing_outputs", side_effect=missing),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = run.run_build(
                list(tests),
                durations_out=durations,
                retries=retries,
                log_dir=log_dir,
                require_boot=require_boot,
            )
        self.stderr = stderr.getvalue()
        records = [json.loads(line) for line in durations.read_text().splitlines()]
        return status, records, built

    def test_a_pass_on_retry_is_flaky_and_the_run_passes(self) -> None:
        status, records, built = self.run_with(
            builds=[
                (
                    1,
                    {
                        "a": run.TestOutcome("pass", 50),
                        "b": run.TestOutcome("pass", 70),
                    },
                ),
                (0, {"b": run.TestOutcome("pass", 65)}),
            ],
            missing=[["b"], []],
            retries=1,
        )
        self.assertEqual(status, 0)
        self.assertEqual(built, [["a", "b", "c"], ["b"]])
        self.assertEqual(
            records,
            [
                {"test": "a", "result": "pass", "seconds": 50},
                {"test": "b", "result": "pass", "seconds": 65, "flaky": True},
                {"test": "c", "result": "pass", "seconds": 0},
            ],
        )
        self.assertEqual(self.logged, [])

    def test_a_test_failing_every_attempt_fails_the_run_and_keeps_its_log(
        self,
    ) -> None:
        status, records, built = self.run_with(
            builds=[(1, {"b": run.TestOutcome("pass", 70)}), (1, {})],
            missing=[["b"], ["b"]],
            retries=1,
        )
        self.assertEqual(status, 1)
        self.assertEqual(len(built), 2)
        self.assertEqual(records[1], {"test": "b", "result": "fail", "seconds": 70})
        self.assertEqual(self.logged, ["b.log"])

    def test_without_retries_a_failure_is_not_rebuilt(self) -> None:
        status, _records, built = self.run_with(
            builds=[(1, {})], missing=[["c"]], retries=0
        )
        self.assertEqual(status, 1)
        self.assertEqual(built, [["a", "b", "c"]])

    def test_a_failed_build_without_a_failed_test_keeps_its_status(self) -> None:
        status, records, built = self.run_with(
            builds=[(100, {})], missing=[[]], retries=1
        )
        self.assertEqual(status, 100)
        self.assertEqual(len(built), 1)
        self.assertTrue(all(r["result"] == "pass" for r in records))

    def test_a_green_build_never_queries_the_store(self) -> None:
        status, _records, built = self.run_with(builds=[(0, {})], missing=[], retries=1)
        self.assertEqual(status, 0)
        self.assertEqual(len(built), 1)

    def test_a_run_that_must_boot_fails_a_test_the_store_served(self) -> None:
        status, records, built = self.run_with(
            builds=[
                (
                    0,
                    {
                        "a": run.TestOutcome("pass", 50),
                        "b": run.TestOutcome("pass", 70),
                    },
                )
            ],
            missing=[],
            retries=1,
            require_boot=True,
        )
        self.assertEqual(status, 1)
        # Building again cannot boot a test whose output the store holds.
        self.assertEqual(len(built), 1)
        self.assertEqual(
            records,
            [
                {"test": "a", "result": "pass", "seconds": 50},
                {"test": "b", "result": "pass", "seconds": 70},
                {"test": "c", "result": "fail", "seconds": 0, "not_booted": True},
            ],
        )
        self.assertEqual(self.logged, [])

    def test_a_run_that_must_boot_passes_when_every_test_was_built(self) -> None:
        status, records, _built = self.run_with(
            builds=[(0, {test: run.TestOutcome("pass", 40) for test in "abc"})],
            missing=[],
            retries=1,
            require_boot=True,
        )
        self.assertEqual(status, 0)
        self.assertTrue(all(r["result"] == "pass" for r in records))

    def test_a_run_that_must_boot_fails_a_retry_the_store_served(self) -> None:
        # b fails its build; the retry finds its output without building it.
        status, records, _built = self.run_with(
            builds=[
                (
                    1,
                    {test: run.TestOutcome("pass", 40) for test in "abc"},
                ),
                (0, {}),
            ],
            missing=[["b"], []],
            retries=1,
            require_boot=True,
        )
        self.assertEqual(status, 1)
        self.assertEqual(
            records[1],
            {"test": "b", "result": "fail", "seconds": 0, "not_booted": True},
        )


    def test_a_strict_test_whose_oracle_window_opened_is_never_rebuilt(
        self,
    ) -> None:
        window = "machine: kexec oracle: window opened on drive0\n"
        status, records, built = self.run_with(
            builds=[(1, {"b": run.TestOutcome("pass", 70)}), (0, {})],
            missing=[["kexec-a", "b"], []],
            retries=3,
            tests=("kexec-a", "b"),
            logs={"kexec-a": window, "b": "broken\n"},
        )
        self.assertEqual(status, 1)
        # Only the soft-reboot test runs again.
        self.assertEqual(built, [["kexec-a", "b"], ["b"]])
        self.assertEqual(
            records[0], {"test": "kexec-a", "result": "fail", "seconds": 0}
        )
        self.assertEqual(records[1]["flaky"], True)
        self.assertIn(
            "kexec-a: not retried: an oracle window opened (its log says "
            "'kexec oracle: window opened')",
            self.stderr,
        )
        self.assertEqual(self.stderr.count("kexec-a: not retried"), 1)

    def test_a_strict_test_with_no_oracle_window_runs_again_once(self) -> None:
        early = "machine: kexec oracle: strict\nQEMU never started\n"
        status, records, built = self.run_with(
            builds=[(1, {}), (1, {}), (1, {})],
            missing=[["kexec-a"], ["kexec-a"], ["kexec-a"]],
            retries=3,
            tests=("kexec-a",),
            logs={"kexec-a": early},
        )
        self.assertEqual(status, 1)
        self.assertEqual(built, [["kexec-a"], ["kexec-a"]])
        self.assertEqual(records, [{"test": "kexec-a", "result": "fail", "seconds": 0}])
        self.assertIn("kexec-a: run again: no oracle window opened", self.stderr)
        self.assertIn(
            "kexec-a: not retried: it ran again 1 time(s) already", self.stderr
        )

    def test_a_strict_test_without_a_log_is_never_rebuilt(self) -> None:
        status, _records, built = self.run_with(
            builds=[(1, {})],
            missing=[["kexec-a"]],
            retries=1,
            tests=("kexec-a",),
        )
        self.assertEqual(status, 1)
        self.assertEqual(built, [["kexec-a"]])
        self.assertIn("kexec-a: not retried: its log is missing", self.stderr)

    def test_a_log_with_a_strict_finding_keeps_any_test_from_a_retry(self) -> None:
        # The name does not say it, the log does.
        finding = "machine: kexec oracle: finding: drive0: 512 bytes\n"
        status, _records, built = self.run_with(
            builds=[(1, {})],
            missing=[["a"]],
            retries=1,
            tests=("a",),
            logs={"a": finding},
        )
        self.assertEqual(status, 1)
        self.assertEqual(built, [["a"]])
        self.assertIn("a: not retried: an oracle window opened", self.stderr)


class RetryRefusalTest(unittest.TestCase):
    """The strict retry rule on a failed test's log."""

    def test_a_test_outside_the_kexec_harness_keeps_the_run_s_retries(self) -> None:
        for text in ("", "broken\n", "machine: block-write oracle verdict: x\n"):
            for retry in (1, 2, 5):
                with self.subTest(text=text, retry=retry):
                    self.assertIsNone(run.retry_refusal("session-x", text, retry))

    def test_only_a_run_in_which_no_window_opened_may_run_again(self) -> None:
        early = "machine: kexec oracle: strict\nthe build of the disk failed\n"
        self.assertIsNone(run.retry_refusal("kexec-f1", early, 1))
        self.assertIsNone(run.retry_refusal("kexec-f1", "no harness line\n", 1))
        for mark in run.KEXEC_WINDOW_MARKS:
            with self.subTest(mark=mark):
                why = run.retry_refusal("kexec-f1", f"{early}machine: {mark} x\n", 1)
                assert why is not None
                self.assertIn("an oracle window opened", why)

    def test_a_network_cell_with_a_judged_dump_is_not_retried(self) -> None:
        # nix/kexec-tests/py/nails_kexec/net.py's marks.
        for text in (
            "kexec oracle: window opened: the network dump\n",
            "kexec oracle: finding: frame 3 left the guest\n",
        ):
            self.assertIsNotNone(run.retry_refusal("kexec-fence-n1", text, 1))

    def test_a_strict_test_runs_again_once_at_most(self) -> None:
        why = run.retry_refusal("kexec-f1", "no window\n", 2)
        assert why is not None
        self.assertIn("1 time(s) already", why)

    def test_a_missing_or_empty_log_cannot_show_no_window_opened(self) -> None:
        for text in ("", "  \n"):
            with self.subTest(text=text):
                why = run.retry_refusal("kexec-f1", text, 1)
                assert why is not None
                self.assertIn("its log is missing", why)

    def test_the_oracle_s_lines_make_any_test_strict(self) -> None:
        self.assertTrue(run.is_strict("kexec-w1", ""))
        self.assertTrue(run.is_strict("smoke", "machine: kexec oracle: strict\n"))
        self.assertFalse(run.is_strict("smoke", "machine: block-write oracle: x\n"))
        self.assertFalse(run.is_strict("session-kexec-x", ""))


class MissingOutputsTest(unittest.TestCase):
    def test_a_test_with_an_invalid_output_is_missing(self) -> None:
        def fake_run(command, **_kwargs):
            if command[:3] == ["nix-store", "--query", "--outputs"]:
                name = command[3].removeprefix("/nix/store/").removesuffix(".drv")
                stdout = f"/nix/store/out-{name}\n"
            else:
                self.assertEqual(
                    command[:3], ["nix-store", "--check-validity", "--print-invalid"]
                )
                stdout = "/nix/store/out-b\n"
            return subprocess.CompletedProcess(command, 0, stdout=stdout)

        with mock.patch.object(run.subprocess, "run", side_effect=fake_run):
            missing = run.missing_outputs(
                {"/nix/store/a.drv": "a", "/nix/store/b.drv": "b"}
            )
        self.assertEqual(missing, ["b"])


class ReportTest(unittest.TestCase):
    OUTCOMES = {
        "a": run.TestOutcome("pass", 40),
        "b": run.TestOutcome("pass", 90, flaky=True),
        "c": run.TestOutcome("fail", 12),
    }

    def test_summary_lists_failures_and_flaky_passes_first(self) -> None:
        summary = run.format_summary("E2E shard 1/2", ["a", "b", "c"], self.OUTCOMES)
        self.assertIn("## E2E shard 1/2", summary)
        self.assertIn("3 test(s): 2 passed (1 FLAKY), 1 failed.", summary)
        rows = [line for line in summary.splitlines() if line.startswith("| `")]
        self.assertEqual(
            rows,
            [
                "| `c` | FAIL | 12 |",
                "| `b` | FLAKY (passed on retry) | 90 |",
                "| `a` | pass | 40 |",
            ],
        )

    def test_annotations_flag_failed_and_flaky_tests(self) -> None:
        self.assertEqual(
            run.format_annotations(["a", "b", "c"], self.OUTCOMES),
            [
                "::warning title=FLAKY E2E test::b failed, then passed on retry",
                "::error title=E2E test failed::c failed",
            ],
        )

    def test_a_test_that_did_not_boot_is_named_as_such(self) -> None:
        outcomes = {"d": run.TestOutcome("fail", 0, not_booted=True)}
        summary = run.format_summary("E2E shard 1/1", ["d"], outcomes)
        self.assertIn("| `d` | FAIL (not booted) | 0 |", summary)
        self.assertIn("1 test(s): 0 passed (0 FLAKY), 1 failed.", summary)
        (annotation,) = run.format_annotations(["d"], outcomes)
        self.assertTrue(
            annotation.startswith("::error title=E2E test not booted::d did not boot"),
            annotation,
        )

    def test_a_test_out_of_time_and_one_never_run_are_named_as_such(self) -> None:
        outcomes = {
            "h": run.TestOutcome("fail", 750, timed_out=True),
            "q": run.TestOutcome("fail", 0, not_run=True),
        }
        summary = run.format_summary("E2E shard 1/1", ["h", "q"], outcomes)
        self.assertIn("| `h` | FAIL (timed out) | 750 |", summary)
        self.assertIn("| `q` | FAIL (not run) | 0 |", summary)
        self.assertIn("2 test(s): 0 passed (0 FLAKY), 2 failed.", summary)
        timed_out, not_run = run.format_annotations(["h", "q"], outcomes)
        self.assertTrue(
            timed_out.startswith(
                "::error title=E2E test timed out::h ran out of time after 750s"
            ),
            timed_out,
        )
        self.assertTrue(
            not_run.startswith("::error title=E2E test not run::q did not start"),
            not_run,
        )
        console = run.format_console_summary(["h", "q"], outcomes, {"h": "/l/h.log"})
        self.assertIn("FAIL (timed out)", console)
        self.assertTrue(console.splitlines()[0].endswith("h  log: /l/h.log"))


if __name__ == "__main__":
    unittest.main()

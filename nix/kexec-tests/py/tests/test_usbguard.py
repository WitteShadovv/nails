import unittest

from nails_kexec import usbguard

VOLUME = '1: allow id 46f4:0003 via-port "2-1"'
HARNESS = '2: allow id 46f4:0001 serial "late"'


def output(
    active: str = "active",
    rules: tuple[str, ...] = (VOLUME, HARNESS),
    appended: str = "0",
    rule_file: str = 'allow id 46f4:0001 serial "late"\n' + usbguard.PROBE + "\n",
) -> str:
    listed = "".join(rule + "\n" for rule in rules)
    return f"{active}\n==\n{listed}==\n{appended}\n==\n{rule_file}"


class JudgeTests(unittest.TestCase):
    def test_a_running_daemon_with_both_rules_and_a_kept_append_passes(self) -> None:
        self.assertEqual(usbguard.judge(output()), [])

    def test_a_dead_daemon_fails(self) -> None:
        failures = usbguard.judge(output(active="inactive", rules=()))
        self.assertIn("usbguard.service is inactive, not active", failures)
        self.assertEqual(len(failures), 3)

    def test_a_missing_volume_rule_fails(self) -> None:
        failures = usbguard.judge(output(rules=(HARNESS,)))
        self.assertEqual(len(failures), 1)
        self.assertIn("no rule for the volume", failures[0])

    def test_the_volume_rule_must_come_first(self) -> None:
        late = '2: allow id 46f4:0003 via-port "2-1"'
        failures = usbguard.judge(
            output(rules=('1: allow id 46f4:0001 serial "late"', late))
        )
        self.assertEqual(len(failures), 1)
        self.assertIn("come before", failures[0])

    def test_an_append_that_fails_or_is_not_kept_fails(self) -> None:
        failures = usbguard.judge(
            output(appended="1", rule_file="allow id 46f4:0001\n")
        )
        self.assertEqual(len(failures), 2)

    def test_unreadable_output_fails(self) -> None:
        self.assertEqual(len(usbguard.judge("Failed to connect")), 1)


if __name__ == "__main__":
    unittest.main()

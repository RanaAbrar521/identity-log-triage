import unittest
from datetime import datetime, timedelta, timezone

from identity_log_triage.detect import detect
from identity_log_triage.models import Config, Event


BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(seconds, user="alex", ip="192.0.2.1", outcome="failure", provider="demo", identifier=None):
    return Event(BASE + timedelta(seconds=seconds), user, ip, outcome, provider, identifier or f"{seconds}-{user}-{ip}-{outcome}", 1)


def rule(events, name, **settings):
    return [f for f in detect(events, Config.from_dict(settings)) if f.rule_id == name]


class DetectionTests(unittest.TestCase):
    def test_earliest_valid_datetime_does_not_overflow_window_math(self):
        values = [Event(datetime(1, 1, 1, tzinfo=timezone.utc), "alex", "192.0.2.1", "failure", "demo", str(i), i + 1) for i in range(5)]
        self.assertEqual(len(rule(values, "ILT-001")), 1)

    def test_failure_boundary_is_inclusive(self):
        self.assertEqual(len(rule([event(0), event(300)], "ILT-001", failure_threshold=2)), 1)
        self.assertEqual(len(rule([event(0), event(301)], "ILT-001", failure_threshold=2)), 0)

    def test_failures_require_same_source_account_and_provider(self):
        for second in (event(1, user="sam"), event(1, ip="192.0.2.2"), event(1, provider="other")):
            with self.subTest(second=second):
                self.assertEqual(rule([event(0), second], "ILT-001", failure_threshold=2), [])

    def test_continuous_failure_episode_generates_one_finding(self):
        self.assertEqual(len(rule([event(n) for n in range(30)], "ILT-001")), 1)

    def test_new_failure_episode_after_window_expiry(self):
        result = rule([event(n) for n in [0, 1, 500, 501]], "ILT-001", failure_threshold=2)
        self.assertEqual(len(result), 2)

    def test_spray_counts_distinct_accounts_not_failure_volume(self):
        self.assertEqual(rule([event(n) for n in range(20)], "ILT-002"), [])
        self.assertEqual(len(rule([event(n, user=f"u{n}") for n in range(5)], "ILT-002")), 1)

    def test_spray_separates_source_ips_and_providers(self):
        self.assertEqual(rule([event(n, user=f"u{n}", ip=f"192.0.2.{n + 1}") for n in range(5)], "ILT-002"), [])
        self.assertEqual(rule([event(n, user=f"u{n}", provider=f"p{n}") for n in range(5)], "ILT-002"), [])

    def test_spray_window_expiration_updates_distinct_counts(self):
        values = [event(0, "a"), event(1, "a"), event(301, "b"), event(302, "c")]
        self.assertEqual(rule(values, "ILT-002", spray_user_threshold=3), [])

    def test_spray_boundary_is_inclusive(self):
        self.assertEqual(len(rule([event(0, "a"), event(300, "b")], "ILT-002", spray_user_threshold=2)), 1)

    def test_success_correlates_across_source_addresses(self):
        values = [event(n) for n in range(3)] + [event(3, ip="198.51.100.2", outcome="success")]
        result = rule(values, "ILT-003")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].evidence_count, 4)
        self.assertEqual(result[0].evidence[-1]["outcome"], "success")

    def test_success_boundary_and_expiration(self):
        self.assertEqual(len(rule([event(0), event(900, outcome="success")], "ILT-003", success_failure_threshold=1)), 1)
        self.assertEqual(rule([event(0), event(901, outcome="success")], "ILT-003", success_failure_threshold=1), [])

    def test_success_closes_sequence_and_is_not_repeated(self):
        values = [event(n) for n in range(3)] + [event(3, outcome="success"), event(4, outcome="success")]
        self.assertEqual(len(rule(values, "ILT-003")), 1)

    def test_below_threshold_success_also_closes_sequence(self):
        values = [event(0), event(1, outcome="success"), event(2), event(3), event(4, outcome="success")]
        self.assertEqual(rule(values, "ILT-003"), [])

    def test_success_does_not_correlate_different_account_or_provider(self):
        failures = [event(n) for n in range(3)]
        self.assertEqual(rule(failures + [event(3, user="someone-else", outcome="success")], "ILT-003"), [])
        self.assertEqual(rule(failures + [event(3, provider="other", outcome="success")], "ILT-003"), [])

    def test_future_failures_cannot_explain_a_past_success(self):
        values = [event(n + 10) for n in range(3)] + [event(0, outcome="success")]
        self.assertEqual(rule(values, "ILT-003"), [])

    def test_input_order_does_not_change_finding_ids(self):
        values = [event(n) for n in range(5)] + [event(5, outcome="success")]
        self.assertEqual([f.finding_id for f in detect(values, Config())], [f.finding_id for f in detect(list(reversed(values)), Config())])

    def test_finding_ids_distinguish_ambiguous_display_subjects(self):
        values = [event(i, user="c", provider="a/b", identifier=f"f{i}") for i in range(2)]
        values += [event(i, user="b/c", provider="a", identifier=f"f{i}") for i in range(2)]
        findings = rule(values, "ILT-001", failure_threshold=2)
        self.assertEqual(len(findings), 2)
        self.assertEqual(len({finding.finding_id for finding in findings}), 2)

    def test_equal_time_failures_precede_success_deterministically(self):
        values = [event(0, identifier=f"f{n}") for n in range(3)] + [event(0, outcome="success")]
        self.assertEqual(len(rule(list(reversed(values)), "ILT-003")), 1)

    def test_evidence_is_bounded_but_keeps_trigger_and_count(self):
        result = rule([event(n) for n in range(5)] + [event(5, outcome="success")], "ILT-003", evidence_limit=2)[0]
        self.assertEqual(result.evidence_count, 6)
        self.assertEqual(len(result.evidence), 2)
        self.assertTrue(result.evidence_truncated)
        self.assertEqual(result.evidence[-1]["outcome"], "success")

    def test_large_repeated_source_does_not_generate_per_record_alerts(self):
        self.assertEqual(len(detect([event(n / 100) for n in range(10000)], Config())), 1)

    def test_config_rejects_unknown_invalid_and_boolean_values(self):
        for settings in ({"typo": 1}, {"failure_threshold": 1}, {"failure_threshold": True}, {"spray_window_seconds": 0}, {"evidence_limit": 101}, [], {"success_failure_threshold": 1.5}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                Config.from_dict(settings)

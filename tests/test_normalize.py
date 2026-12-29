import io
import json
import sys
import unittest

from identity_log_triage.normalize import InputError, MAX_LINE_CHARACTERS, normalize, read_stream


def record(**changes):
    value = {"timestamp": "2026-01-01T12:00:00Z", "user": "alex", "source_ip": "192.0.2.1", "outcome": "failure"}
    value.update(changes)
    return value


def load(*records, **options):
    return read_stream(io.StringIO("\n".join(json.dumps(r) for r in records)), **options)


class NormalizationTests(unittest.TestCase):
    def test_timezones_normalize_to_the_same_instant_and_deduplicate(self):
        result = load(record(), record(timestamp="2026-01-01T05:00:00-07:00"))
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.duplicate_records, 1)
        self.assertEqual(result.events[0].as_dict()["timestamp"], "2026-01-01T12:00:00Z")

    def test_ipv6_compressed_and_account_whitespace_trimmed(self):
        event, _ = normalize(record(user=" alex ", source_ip="2001:0db8:0:0:0:0:0:1"), 7)
        self.assertEqual((event.user, event.source_ip, event.source_line), ("alex", "2001:db8::1", 7))

    def test_invalid_required_fields(self):
        for changes in ({"timestamp": "2026-01-01T12:00:00"}, {"timestamp": "bad"}, {"timestamp": 1}, {"user": ""}, {"user": "a\nb"}, {"user": "\ud800"}, {"source_ip": "hostname"}, {"source_ip": "fe80::1%eth0"}, {"outcome": "unknown"}, {"provider": None}):
            with self.subTest(changes=changes), self.assertRaises(InputError):
                normalize(record(**changes), 1)

    def test_missing_fields_and_non_object_are_rejected(self):
        for value in ({}, [], "text", None):
            with self.subTest(value=value), self.assertRaises(InputError):
                normalize(value, 1)

    def test_event_codes_are_mapped_and_conflicts_rejected(self):
        value = record(event_code=4624)
        del value["outcome"]
        self.assertEqual(normalize(value, 1)[0].outcome, "success")
        with self.assertRaisesRegex(InputError, "conflicts"):
            normalize(record(event_code=4624), 1)
        with self.assertRaises(InputError):
            normalize(record(event_code=1234), 1)

    def test_external_ids_distinguish_same_timestamp_attempts(self):
        result = load(record(event_id="1"), record(event_id="2"), record(event_id="1"))
        self.assertEqual(len(result.events), 2)
        self.assertEqual(result.duplicate_records, 1)

    def test_conflicting_external_id_is_not_silently_discarded(self):
        with self.assertRaisesRegex(InputError, "event_id was reused"):
            load(record(event_id="1"), record(event_id="1", outcome="success"))

    def test_external_ids_are_scoped_to_provider(self):
        self.assertEqual(len(load(record(event_id="1", provider="a"), record(event_id="1", provider="b")).events), 2)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(InputError, "duplicate key"):
            read_stream(io.StringIO('{"user":"a", "user":"b"}'))

    def test_non_finite_numbers_are_rejected_even_in_unused_fields(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            text = json.dumps(record())[:-1] + ',"unused":' + value + '}'
            with self.subTest(value=value), self.assertRaisesRegex(InputError, "NaN or Infinity"):
                read_stream(io.StringIO(text))

    def test_oversized_json_integer_can_be_skipped_as_invalid_record(self):
        previous = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(4300)
            text = '{"unused":' + "9" * 5000 + '}\n' + json.dumps(record())
            result = read_stream(io.StringIO(text), skip_invalid=True)
            self.assertEqual((len(result.events), result.invalid_records), (1, 1))
        finally:
            sys.set_int_max_str_digits(previous)

    def test_skip_invalid_reports_loss_and_does_not_echo_raw_values(self):
        result = read_stream(io.StringIO("{secret-token\n" + json.dumps(record())), skip_invalid=True)
        self.assertEqual((result.records_read, result.invalid_records, len(result.events)), (2, 1, 1))
        self.assertNotIn("secret-token", str(result.diagnostics))
        self.assertEqual(result.events[0].source_line, 2)

    def test_diagnostics_are_bounded(self):
        result = read_stream(io.StringIO("invalid\n" * 25), skip_invalid=True)
        self.assertEqual((result.invalid_records, len(result.diagnostics)), (25, 20))

    def test_blank_lines_do_not_count_as_records(self):
        result = read_stream(io.StringIO("\n\n" + json.dumps(record()) + "\n\n"), max_records=1)
        self.assertEqual((result.records_read, result.events[0].source_line), (1, 3))

    def test_record_limit_counts_duplicates(self):
        with self.assertRaisesRegex(InputError, "record limit"):
            load(record(), record(), max_records=1)

    def test_long_lines_stop_even_when_skipping_invalid(self):
        with self.assertRaisesRegex(InputError, "line exceeds"):
            read_stream(io.StringIO(" " * (MAX_LINE_CHARACTERS + 1)), skip_invalid=True)

    def test_sorting_is_chronological_with_failures_first_on_ties(self):
        result = load(record(outcome="success", event_id="s"), record(event_id="f"), record(timestamp="2026-01-01T11:00:00Z"))
        self.assertEqual([e.outcome for e in result.events], ["failure", "failure", "success"])

    def test_unused_fields_are_not_retained(self):
        event, _ = normalize(record(password="do-not-copy", token="private"), 1)
        self.assertNotIn("password", event.as_dict())
        self.assertNotIn("private", str(event.as_dict()))

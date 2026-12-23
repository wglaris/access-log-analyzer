import copy
import itertools
import random
import unittest

from access_log_analyzer import (
    DEFAULT_EVENTS, analyse_logs, brute_force_locations, first_successful_time,
    get_invalid_logs, location_timeline,
)


def denied(time, credential, location="Archive"):
    return (time, location, "ACCESS_DENIED", credential)


class ValidationTests(unittest.TestCase):
    def test_all_event_types_and_door_placeholders(self):
        records = [
            (1, "Lobby", "ACCESS_GRANTED", "abcd"),
            (2, "Lobby", "ACCESS_DENIED", "efgh"),
            (3, "Lobby", "DOOR_OPEN", ""),
            (4, "Lobby", "DOOR_CLOSED", ""),
        ]
        self.assertEqual(get_invalid_logs(records), [])

    def test_zero_negative_boolean_and_float_time(self):
        records = [(time, "A", "DOOR_OPEN", "") for time in (0, -1, True, 1.0, "1")]
        self.assertEqual(get_invalid_logs(records), records)

    def test_bad_field_types_and_empty_location(self):
        records = [
            (1, "", "DOOR_OPEN", ""), (1, 2, "DOOR_OPEN", ""),
            (1, "A", None, ""), (1, "A", "DOOR_OPEN", None),
        ]
        self.assertEqual(get_invalid_logs(records), records)

    def test_short_access_identifier_and_unknown_event(self):
        records = [(1, "A", "ACCESS_GRANTED", "abc"), (1, "A", "OPEN", "abcd")]
        self.assertEqual(get_invalid_logs(records), records)

    def test_selected_event_set(self):
        record = denied(1, "abcd")
        self.assertEqual(get_invalid_logs([record], ["ACCESS_GRANTED"]), [record])

    def test_malformed_records_are_retained_without_crashing(self):
        records = [None, 42, "abcd", {}, [], [1, "A", "DOOR_OPEN"], [1, 2, 3, 4, 5]]
        self.assertEqual(get_invalid_logs(records), records)

    def test_duplicate_invalid_records_preserve_order(self):
        invalid = (0, "A", "DOOR_OPEN", "")
        records = [invalid, (1, "A", "DOOR_OPEN", ""), invalid]
        self.assertEqual(get_invalid_logs(records), [invalid, invalid])


class FirstAccessTests(unittest.TestCase):
    def test_unsorted_locations_choose_earliest(self):
        logs = [
            (9, "A", "ACCESS_GRANTED", "late"),
            (8, "B", "ACCESS_GRANTED", "bbbb"),
            (2, "A", "ACCESS_GRANTED", "early"),
            denied(1, "zzzz", "A"),
        ]
        self.assertEqual(first_successful_time(logs), {"A": (2, "early"), "B": (8, "bbbb")})

    def test_equal_times_keep_first_input(self):
        logs = [(2, "A", "ACCESS_GRANTED", "first"), (2, "A", "ACCESS_GRANTED", "second")]
        self.assertEqual(first_successful_time(logs), {"A": (2, "first")})

    def test_grants_must_be_selected(self):
        self.assertEqual(first_successful_time([(1, "A", "ACCESS_GRANTED", "abcd")], ["DOOR_OPEN"]), {})

    def test_empty(self):
        self.assertEqual(first_successful_time([]), {})


class TimelineTests(unittest.TestCase):
    def test_sort_format_and_location_filter(self):
        logs = [(11, "A", "DOOR_CLOSED", ""), denied(9, "abcd", "A"), (10, "B", "DOOR_OPEN", "")]
        self.assertEqual(location_timeline(logs, DEFAULT_EVENTS, "A"), ["9: ACCESS_DENIED abcd", "11: DOOR_CLOSED"])

    def test_equal_times_preserve_input_order(self):
        logs = [(2, "A", "DOOR_OPEN", ""), (2, "A", "ACCESS_GRANTED", "abcd")]
        self.assertEqual(location_timeline(logs, DEFAULT_EVENTS, "A"), ["2: DOOR_OPEN", "2: ACCESS_GRANTED abcd"])

    def test_event_filter(self):
        logs = [denied(9, "abcd", "A"), (10, "A", "DOOR_OPEN", "")]
        self.assertEqual(location_timeline(logs, ["DOOR_OPEN"], "A"), ["10: DOOR_OPEN"])

    def test_missing_location(self):
        self.assertEqual(location_timeline([], DEFAULT_EVENTS, "unknown"), [])


class ReviewWindowTests(unittest.TestCase):
    def test_inclusive_window_boundary(self):
        logs = [denied(1, "aaaa"), denied(3, "bbbb"), denied(6, "cccc")]
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 5), ["Archive"])
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 4), [])

    def test_interspersed_repeated_identifiers_do_not_hide_three_distinct(self):
        logs = [denied(1, "aaaa"), denied(2, "aaaa"), denied(3, "bbbb"), denied(4, "bbbb"), denied(5, "cccc")]
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 5), ["Archive"])

    def test_repeated_identifier_alone_is_not_enough(self):
        self.assertEqual(brute_force_locations([denied(i, "aaaa") for i in range(1, 10)], DEFAULT_EVENTS, 5), [])

    def test_same_timestamp_and_unsorted_locations(self):
        logs = [denied(5, identifier, location) for location in ("Z", "A") for identifier in ("cccc", "aaaa", "bbbb")]
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 1), ["A", "Z"])

    def test_locations_are_independent(self):
        logs = [denied(1, "aaaa", "A"), denied(2, "bbbb", "B"), denied(3, "cccc", "C")]
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 5), [])

    def test_window_moves_past_old_occurrences(self):
        logs = [denied(1, "aaaa"), denied(2, "aaaa"), denied(10, "bbbb"), denied(11, "cccc")]
        self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, 5), [])

    def test_empty_and_disabled_event(self):
        logs = [denied(1, "aaaa"), denied(1, "bbbb"), denied(1, "cccc")]
        self.assertEqual(brute_force_locations([], DEFAULT_EVENTS, 5), [])
        self.assertEqual(brute_force_locations(logs, ["ACCESS_GRANTED"], 5), [])

    def test_invalid_window(self):
        for window in (0, -1, True, 1.5, "5"):
            with self.subTest(window=window), self.assertRaises(ValueError):
                brute_force_locations([], DEFAULT_EVENTS, window)

    def test_matches_independent_exhaustive_oracle(self):
        rng = random.Random(718)
        for case in range(150):
            logs = [denied(rng.randint(1, 20), rng.choice(("aaaa", "bbbb", "cccc", "dddd")), rng.choice(("A", "B"))) for _ in range(rng.randrange(12))]
            window = rng.randint(1, 8)
            expected = set()
            for triple in itertools.combinations(logs, 3):
                if len({log[1] for log in triple}) == 1 and len({log[3] for log in triple}) == 3:
                    if max(log[0] for log in triple) - min(log[0] for log in triple) <= window:
                        expected.add(triple[0][1])
            with self.subTest(case=case):
                self.assertEqual(brute_force_locations(logs, DEFAULT_EVENTS, window), sorted(expected))


class ReportTests(unittest.TestCase):
    def test_invalid_rows_are_excluded_from_analysis(self):
        records = [[0, "A", "ACCESS_GRANTED", "fake"], [1, "A", "ACCESS_GRANTED", "real"], None]
        report = analyse_logs(records)
        self.assertEqual(report["summary"], {"records": 3, "accepted": 1, "rejected": 2})
        self.assertEqual([row["index"] for row in report["invalid_records"]], [0, 2])
        self.assertEqual(report["first_successful_access"]["A"]["credential_identifier"], "real")

    def test_location_limits_only_timeline(self):
        logs = [denied(1, identifier) for identifier in ("aaaa", "bbbb", "cccc")]
        report = analyse_logs(logs, location="missing")
        self.assertEqual(report["timelines"], {"missing": []})
        self.assertEqual(report["flagged_locations"], ["Archive"])

    def test_analysis_does_not_mutate_input(self):
        logs = [[5, "A", "ACCESS_DENIED", "cccc"], [1, "A", "ACCESS_DENIED", "aaaa"], [2, "A", "ACCESS_DENIED", "bbbb"]]
        before = copy.deepcopy(logs)
        analyse_logs(logs)
        self.assertEqual(logs, before)


if __name__ == "__main__":
    unittest.main()

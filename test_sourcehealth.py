#!/usr/bin/env python3
"""Tests for sourcehealth. Run with: python3 -m unittest test_sourcehealth"""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone

import sourcehealth


BASE = datetime(2026, 12, 30, 20, 0, 0, tzinfo=timezone.utc)


def rows_for(source, counts, start=BASE, step_hours=1):
    return [{"source": source, "time": start + timedelta(hours=index * step_hours), "count": count}
            for index, count in enumerate(counts)]


def status_of(report, source):
    for item in report["sources"]:
        if item["source"] == source:
            return item["status"]
    raise AssertionError("source not found: %s" % source)


class AnalyseTests(unittest.TestCase):
    def test_steady_source_is_ok(self):
        report = sourcehealth.analyse(rows_for("fw", [1200, 1180, 1210, 1190]))
        self.assertEqual(status_of(report, "fw"), sourcehealth.OK)

    def test_silent_source(self):
        rows = rows_for("fw", [1200, 1180, 1210, 1190, 1200, 1210])
        rows += rows_for("okta", [400, 390, 410])  # stops three hours early
        report = sourcehealth.analyse(rows)
        self.assertEqual(status_of(report, "okta"), sourcehealth.SILENT)
        self.assertEqual(status_of(report, "fw"), sourcehealth.OK)

    def test_drop_is_detected(self):
        report = sourcehealth.analyse(rows_for("dns", [1450, 1500, 1420, 1470, 1440, 300]))
        self.assertEqual(status_of(report, "dns"), sourcehealth.DROP)

    def test_drop_threshold_is_configurable(self):
        report = sourcehealth.analyse(rows_for("dns", [1000, 1000, 1000, 700]), drop_percent=50)
        self.assertEqual(status_of(report, "dns"), sourcehealth.OK)
        report = sourcehealth.analyse(rows_for("dns", [1000, 1000, 1000, 700]), drop_percent=20)
        self.assertEqual(status_of(report, "dns"), sourcehealth.DROP)

    def test_spike_is_detected(self):
        report = sourcehealth.analyse(rows_for("auth", [100, 110, 95, 500]))
        self.assertEqual(status_of(report, "auth"), sourcehealth.SPIKE)

    def test_gap_is_detected(self):
        rows = rows_for("fw", [1200, 1180, 1210, 1190])
        del rows[1]
        rows += [{"source": "other", "time": BASE, "count": 10},
                 {"source": "other", "time": BASE + timedelta(hours=3), "count": 10}]
        report = sourcehealth.analyse(rows)
        self.assertEqual(status_of(report, "fw"), sourcehealth.GAP)
        self.assertEqual([item for item in report["sources"] if item["source"] == "fw"][0]["missing_buckets"], 1)

    def test_source_that_stops_early_is_silent_not_gap(self):
        rows = rows_for("fw", [1200, 1180, 1210, 1190])
        rows += rows_for("late", [10, 10], start=BASE + timedelta(hours=6))
        report = sourcehealth.analyse(rows)
        self.assertEqual(status_of(report, "fw"), sourcehealth.SILENT)

    def test_interval_is_inferred_for_daily_data(self):
        rows = rows_for("daily", [500, 520, 480, 510], step_hours=24)
        report = sourcehealth.analyse(rows)
        item = [entry for entry in report["sources"] if entry["source"] == "daily"][0]
        self.assertEqual(item["interval_seconds"], 86400)

    def test_interval_override(self):
        rows = rows_for("fw", [1200, 1180, 1210, 1190], step_hours=2)
        report = sourcehealth.analyse(rows, interval_minutes=120)
        item = [entry for entry in report["sources"] if entry["source"] == "fw"][0]
        self.assertEqual(item["interval_seconds"], 7200)

    def test_zero_buckets_are_reported(self):
        report = sourcehealth.analyse(rows_for("fw", [1200, 0, 1210, 1190]))
        item = [entry for entry in report["sources"] if entry["source"] == "fw"][0]
        self.assertEqual(item["zero_buckets"], 1)

    def test_median_count(self):
        report = sourcehealth.analyse(rows_for("fw", [100, 200, 300]))
        item = [entry for entry in report["sources"] if entry["source"] == "fw"][0]
        self.assertEqual(item["median_count"], 200)


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_column_aliases(self):
        path = self.write("c.csv", "Name,Day,Events\nfw,2026-12-30 20:00:00,1200\n")
        rows, skipped = sourcehealth.load_rows(path, {})
        self.assertEqual(rows[0]["source"], "fw")
        self.assertEqual(rows[0]["count"], 1200)
        self.assertEqual(skipped, 0)

    def test_counts_with_thousands_separator(self):
        path = self.write("c.csv", "source,time,count\nfw,2026-12-30 20:00:00,\"1,200\"\n")
        rows, _ = sourcehealth.load_rows(path, {})
        self.assertEqual(rows[0]["count"], 1200)

    def test_bad_rows_are_skipped(self):
        path = self.write("c.csv", "source,time,count\nfw,not-a-time,1200\nfw,2026-12-30 20:00:00,abc\n"
                                   "fw,2026-12-30 21:00:00,900\n")
        rows, skipped = sourcehealth.load_rows(path, {})
        self.assertEqual(len(rows), 1)
        self.assertEqual(skipped, 2)

    def test_missing_columns_raise(self):
        path = self.write("c.csv", "a,b\n1,2\n")
        with self.assertRaises(ValueError):
            sourcehealth.load_rows(path, {})

    def test_map_override(self):
        path = self.write("c.csv", "Log,When,Total\nfw,2026-12-30 20:00:00,10\n")
        with self.assertRaises(ValueError):
            sourcehealth.load_rows(path, {})
        rows, _ = sourcehealth.load_rows(path, {"source": "Log", "time": "When", "count": "Total"})
        self.assertEqual(rows[0]["source"], "fw")


class CliTests(unittest.TestCase):
    def test_sample_file(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-counts.csv")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = sourcehealth.main([path])
        text = buffer.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("okta-signins", text)
        self.assertIn("SILENT", text)
        self.assertIn("dns-queries", text)
        self.assertIn("DROP", text)
        self.assertIn("firewall-events", text)

    def test_json_output(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-counts.csv")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = sourcehealth.main([path, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        names = {item["source"]: item["status"] for item in payload["sources"]}
        self.assertEqual(names["okta-signins"], "silent")
        self.assertEqual(names["dns-queries"], "drop")

    def test_fail_on_problem(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-counts.csv")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(sourcehealth.main([path, "--fail-on-problem"]), 1)

    def test_fail_on_problem_clean_file(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "clean.csv")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("source,time,count\n")
                for hour in range(5):
                    handle.write("fw,2026-12-30 2%d:00:00,1000\n" % hour)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(sourcehealth.main([path, "--fail-on-problem"]), 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_missing_file_exits_two(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(sourcehealth.main(["/nonexistent/counts.csv"]), 2)

    def test_bad_drop_percent_exits_two(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-counts.csv")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(sourcehealth.main([path, "--drop-percent", "120"]), 2)


if __name__ == "__main__":
    unittest.main()

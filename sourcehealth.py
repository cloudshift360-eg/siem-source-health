#!/usr/bin/env python3
"""sourcehealth - catch the log source that quietly stopped sending.

A SIEM is only as good as the feeds going into it, and a connector that stops
sending does not raise anything: the tables just get emptier. This reads a CSV
of event counts per source per bucket (hourly or daily) and flags the sources
that went silent, dropped, or have holes in them.

Input CSV: one row per source per bucket, with a source name, a timestamp and a
count. Export it from your SIEM with a query like:
    SecurityEvent | summarize count() by Source = "firewall", bin(TimeGenerated, 1h)
or build it by hand.

Usage:
    python3 sourcehealth.py counts.csv
    python3 sourcehealth.py counts.csv --drop-percent 60 --json
    python3 sourcehealth.py counts.csv --fail-on-problem

Exit codes:
    0  ran
    1  a problem was found and --fail-on-problem was passed
    2  usage problem, unreadable file, or no usable rows

Standard library only. Tested on Python 3.10.
"""

import argparse
import csv
import json
import statistics
import sys
from datetime import datetime, timedelta, timezone

SOURCE_ALIASES = ["source", "name", "connector", "logsource", "table", "feed"]
TIME_ALIASES = ["time", "timestamp", "date", "day", "bucket", "timegenerated", "hour"]
COUNT_ALIASES = ["count", "events", "volume", "rows", "count_"]

OK = "ok"
SILENT = "silent"
DROP = "drop"
SPIKE = "spike"
GAP = "gap"


def normalize(text):
    return "".join(character for character in (text or "").lower() if character.isalnum())


def pick(headers, aliases, field, overrides):
    if field in overrides:
        if overrides[field] not in headers:
            raise ValueError("--map %s=%s: no such column (columns: %s)"
                             % (field, overrides[field], ", ".join(headers)))
        return overrides[field]
    lookup = {normalize(header): header for header in headers}
    for alias in aliases:
        if normalize(alias) in lookup:
            return lookup[normalize(alias)]
    return None


def parse_time(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit() and len(text) >= 9:
        try:
            return datetime.fromtimestamp(int(text), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    candidate = text.replace("Z", "+00:00")
    for parser in (
        lambda item: datetime.fromisoformat(item),
        lambda item: datetime.strptime(item, "%Y-%m-%d %H:%M:%S"),
        lambda item: datetime.strptime(item, "%Y-%m-%d"),
        lambda item: datetime.strptime(item, "%m/%d/%Y %H:%M"),
        lambda item: datetime.strptime(item, "%m/%d/%Y"),
    ):
        try:
            parsed = parser(candidate)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return None


def load_rows(path, overrides):
    try:
        with open(path, newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            headers = reader.fieldnames or []
            if not headers:
                raise ValueError("%s has no header row" % path)
            source_column = pick(headers, SOURCE_ALIASES, "source", overrides)
            time_column = pick(headers, TIME_ALIASES, "time", overrides)
            count_column = pick(headers, COUNT_ALIASES, "count", overrides)
            missing = [name for name, column in
                       (("source", source_column), ("time", time_column), ("count", count_column))
                       if column is None]
            if missing:
                raise ValueError("%s: cannot find %s column(s). Use --map. Columns found: %s"
                                 % (path, ", ".join(missing), ", ".join(headers)))
            rows = []
            skipped = 0
            for row in reader:
                when = parse_time(row.get(time_column))
                source = (row.get(source_column) or "").strip()
                raw_count = (row.get(count_column) or "").strip().replace(",", "")
                if when is None or not source:
                    skipped += 1
                    continue
                try:
                    count = int(float(raw_count))
                except ValueError:
                    skipped += 1
                    continue
                rows.append({"source": source, "time": when, "count": count})
    except OSError as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    return rows, skipped


def infer_interval(times):
    """Smallest gap between consecutive buckets across the whole file.

    Exports use one bucket size for every source, so the smallest gap is the
    bucket size. Taking the smallest (rather than the median) keeps a source
    that already has a hole from hiding the hole by skewing its own median.
    """
    ordered = sorted(set(times))
    if len(ordered) < 2:
        return None
    gaps = [(ordered[index + 1] - ordered[index]).total_seconds() for index in range(len(ordered) - 1)]
    gaps = [gap for gap in gaps if gap > 0]
    if not gaps:
        return None
    return timedelta(seconds=min(gaps))


def analyse(rows, drop_percent=50.0, spike_factor=3.0, interval_minutes=None):
    by_source = {}
    for row in rows:
        by_source.setdefault(row["source"], []).append(row)
    for source in by_source:
        by_source[source].sort(key=lambda item: item["time"])

    newest = max(row["time"] for row in rows)
    oldest = min(row["time"] for row in rows)
    global_interval = infer_interval([row["time"] for row in rows])
    results = []

    for source in sorted(by_source):
        items = by_source[source]
        times = [item["time"] for item in items]
        if interval_minutes:
            interval = timedelta(minutes=interval_minutes)
        else:
            interval = global_interval or (newest - oldest)
            if interval == timedelta(0):
                interval = timedelta(hours=1)

        counts = [item["count"] for item in items]
        median_count = statistics.median(counts) if counts else 0
        first, last = times[0], times[-1]

        expected = int(((last - first).total_seconds() // interval.total_seconds())) + 1
        present = len(set(times))
        missing = max(expected - present, 0)
        zeros = sum(1 for count in counts if count == 0)

        behind = newest - last
        status = OK
        problems = []

        if behind >= interval * 2:
            status = SILENT
            problems.append("no bucket for %s; newest bucket across all sources is %s"
                            % (_human(behind), _stamp(newest)))
        elif counts and median_count > 0:
            ratio = counts[-1] / median_count
            if ratio <= (1.0 - drop_percent / 100.0):
                status = DROP
                problems.append("last bucket %d is %.0f%% below the median of %d"
                                % (counts[-1], (1 - ratio) * 100, median_count))
            elif ratio >= spike_factor:
                status = SPIKE
                problems.append("last bucket %d is %.1fx the median of %d"
                                % (counts[-1], ratio, median_count))
        if missing > 0 and status in (OK, SPIKE):
            status = GAP
            problems.append("%d bucket(s) missing between %s and %s"
                            % (missing, _stamp(first), _stamp(last)))
        if zeros and status == OK:
            problems.append("%d bucket(s) with zero events" % zeros)

        results.append({
            "source": source,
            "status": status,
            "buckets": present,
            "expected_buckets": expected,
            "missing_buckets": missing,
            "zero_buckets": zeros,
            "first": first,
            "last": last,
            "latest_bucket_count": counts[-1] if counts else None,
            "median_count": median_count,
            "behind_seconds": behind.total_seconds(),
            "interval_seconds": interval.total_seconds(),
            "problems": problems,
        })
    return {
        "sources": results,
        "newest_bucket": newest,
        "oldest_bucket": oldest,
        "source_count": len(results),
    }


def _stamp(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _human(delta):
    seconds = int(delta.total_seconds())
    if seconds < 3600:
        return "%d minute(s)" % max(seconds // 60, 1)
    if seconds < 86400:
        return "%.1f hour(s)" % (seconds / 3600)
    return "%.1f day(s)" % (seconds / 86400)


def format_text(report):
    lines = [
        "%d source(s), newest bucket %s" % (report["source_count"], _stamp(report["newest_bucket"])),
        "",
    ]
    for item in report["sources"]:
        lines.append("%-24s %-7s %d/%d bucket(s), median %s events, last %s"
                     % (item["source"], item["status"].upper(), item["buckets"],
                        item["expected_buckets"], _number(item["median_count"]),
                        _number(item["latest_bucket_count"])))
        for problem in item["problems"]:
            lines.append("    - %s" % problem)
    problems = [item for item in report["sources"] if item["status"] in (SILENT, DROP)]
    lines.append("")
    if problems:
        lines.append("%d source(s) need a look: %s"
                     % (len(problems), ", ".join(item["source"] for item in problems)))
    else:
        lines.append("No source is silent or dropped. Gaps and zero buckets are listed above where they exist.")
    return "\n".join(lines)


def _number(value):
    if value is None:
        return "-"
    return "{:,}".format(int(value))


def to_json(report):
    payload = {
        "newest_bucket": report["newest_bucket"].isoformat(),
        "oldest_bucket": report["oldest_bucket"].isoformat(),
        "source_count": report["source_count"],
        "sources": [],
    }
    for item in report["sources"]:
        entry = dict(item)
        entry["first"] = item["first"].isoformat()
        entry["last"] = item["last"].isoformat()
        payload["sources"].append(entry)
    return payload


def main(argv):
    parser = argparse.ArgumentParser(
        description="Flag SIEM log sources that went silent, dropped or have gaps.",
        epilog="Example: python3 sourcehealth.py counts.csv --drop-percent 60",
    )
    parser.add_argument("path", help="CSV with one row per source per bucket")
    parser.add_argument("--drop-percent", type=float, default=50.0,
                        help="drop from the median that counts as a problem (default 50)")
    parser.add_argument("--spike-factor", type=float, default=3.0,
                        help="multiple of the median that counts as a spike (default 3)")
    parser.add_argument("--interval-minutes", type=int, default=None,
                        help="bucket size; by default it is inferred from the data")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--fail-on-problem", action="store_true",
                        help="exit 1 when a source is silent or dropped")
    parser.add_argument("--map", action="append", default=[], metavar="FIELD=COLUMN",
                        help="map source, time or count to a column name")
    args = parser.parse_args(argv)

    if not 0 < args.drop_percent < 100:
        sys.stderr.write("--drop-percent must be between 0 and 100\n")
        return 2
    if args.spike_factor <= 1:
        sys.stderr.write("--spike-factor must be above 1\n")
        return 2
    if args.interval_minutes is not None and args.interval_minutes <= 0:
        sys.stderr.write("--interval-minutes must be positive\n")
        return 2

    overrides = {}
    for item in args.map:
        if "=" not in item:
            sys.stderr.write("--map needs FIELD=COLUMN, got %s\n" % item)
            return 2
        field, _, column = item.partition("=")
        overrides[field.strip()] = column.strip()

    try:
        rows, skipped = load_rows(args.path, overrides)
    except ValueError as exc:
        sys.stderr.write("%s\n" % exc)
        return 2

    if not rows:
        sys.stderr.write("No usable rows in %s (%d skipped).\n" % (args.path, skipped))
        return 2

    report = analyse(rows, args.drop_percent, args.spike_factor, args.interval_minutes)
    if args.json:
        print(json.dumps(to_json(report), indent=2))
    else:
        print(format_text(report))
        if skipped:
            print("(%d row(s) skipped: no usable time, source or count)" % skipped)

    if args.fail_on_problem:
        if any(item["status"] in (SILENT, DROP) for item in report["sources"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# siem-source-health

Catch the log source that quietly stopped sending.

A SIEM is only as good as the feeds going into it, and a connector that dies does not raise anything: the table just gets emptier and the dashboards keep drawing. This reads a CSV of event counts per source per bucket and flags the sources that went silent, dropped off, spiked or have holes in them.

## What it reports

| Status | Meaning |
| --- | --- |
| `ok` | Sending at its usual rate |
| `silent` | No bucket for at least two bucket widths while other sources are still arriving |
| `drop` | Last bucket is at least 50% below the source's own median (the threshold is a flag) |
| `spike` | Last bucket is at least 3x the median (the threshold is a flag) |
| `gap` | Missing buckets between the source's first and last bucket |

Every row also reports the bucket count, the missing buckets, the zero buckets, the median volume, the last bucket count and how far behind the newest bucket the source is.

## Input

One row per source per bucket:

```csv
source,time,count
firewall-events,2026-12-30 20:00:00,1210
okta-signins,2026-12-30 20:00:00,410
```

- Columns are matched by common names (`source`/`name`/`connector`, `time`/`timestamp`/`day`, `count`/`events`/`volume`), and `--map` overrides any of them.
- Times can be ISO 8601, `YYYY-MM-DD HH:MM:SS`, `YYYY-MM-DD`, US dates, or a unix timestamp. Counts can contain thousands separators.
- **Bucket size is inferred** as the smallest gap between consecutive buckets across the file, which is the real bucket size when a source already has a hole. `--interval-minutes` overrides it.
- Hourly or daily data both work.

Build the file from whatever your SIEM can export. In Sentinel or Defender, one query per source, or a union:

```kql
union
  (SecurityEvent | summarize count() by source = "security-event", time = bin(TimeGenerated, 1h)),
  (SigninLogs    | summarize count() by source = "signin-logs",    time = bin(TimeGenerated, 1h))
| order by time asc
```

Export the result to CSV and point the script at it.

## Requirements

Python 3.8 or newer. Standard library only.

## Usage

```bash
python3 sourcehealth.py counts.csv
python3 sourcehealth.py counts.csv --drop-percent 60 --spike-factor 4
python3 sourcehealth.py counts.csv --interval-minutes 60
python3 sourcehealth.py counts.csv --json
python3 sourcehealth.py counts.csv --fail-on-problem
```

`--fail-on-problem` exits 1 when any source is `silent` or `drop`, so the check can run on a schedule and fail loudly. Without it the exit code is 0 whenever the file parsed.

Example run against the bundled sample:

```
$ python3 sourcehealth.py sample-counts.csv
3 source(s), newest bucket 2026-12-31 03:00 UTC

dns-queries              DROP    8/8 bucket(s), median 1,445 events, last 320
    - last bucket 320 is 78% below the median of 1445
firewall-events          OK      8/8 bucket(s), median 1,206 events, last 1,211
okta-signins             SILENT  5/5 bucket(s), median 395 events, last 371
    - no bucket for 3.0 hour(s); newest bucket across all sources is 2026-12-31 03:00 UTC

2 source(s) need a look: dns-queries, okta-signins
```

Read that as: the DNS feed is still arriving but at a fifth of its usual volume, and the Okta feed stopped three hours ago while everything else kept going. The second one is the failure that normally goes unnoticed for a week.

## What it does not do

- **It does not talk to your SIEM.** You export the counts, it reads the file. No API, no credentials, no queries.
- **It cannot tell a quiet period from a broken feed.** A source that is genuinely idle overnight looks exactly like one that stopped. The output says "check this", not "this is broken"; compare against the same hours on previous days before calling it.
- **It assumes one bucket size for the whole file.** If you mix hourly and daily sources in one export, split them or pass `--interval-minutes` per run.
- **It does not alert or remember.** No history, no state between runs, no notification. Run it from cron or a pipeline and let `--fail-on-problem` do the raising.
- **It only sees volume.** A connector that is still sending but sending garbage looks healthy here. Volume is the first check, not the only one.

## Tests

```bash
python3 -m unittest test_sourcehealth
```

22 unit tests, standard library only, with synthetic data built in the tests plus the bundled sample. Run on Python 3.10.12: 22 tests, all passing. The sample is invented: no real source names, no real volumes, and no SIEM was involved.

---

Written while doing security-operations work: https://www.fiverr.com/cloudshift360

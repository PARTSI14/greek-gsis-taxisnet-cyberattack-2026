#!/usr/bin/env python3
"""Find distributed credential-stuffing bursts in web access logs.

Officials described the GSIS attack as ~20,000 access attempts in 10 minutes from ~1,300 computers.
Per IP that is only ~15 attempts, so per-IP rate limits stay quiet. This tool looks at the login
endpoint as a whole, per time window:

  * total login POSTs and failures
  * distinct source IPs and the share that never succeeded
  * attempts per source (low and even = distributed tooling)
  * comparison with the median window, so a busy tax deadline does not look like an attack

It also lists sources that succeeded after failing in the same window (possible takeovers).

Input: Combined / common log format (nginx, Apache). Usernames are rarely in access logs, so this
works on sources and status codes only. Standard library only.

Usage:
  stuffing_detector.py access.log [more.log ...] --login-path /login --window 600
  stuffing_detector.py access.log --format json
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator

LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+'
)
TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
FAIL_STATUS = {200, 401, 403, 429}
SUCCESS_STATUS = {302, 303}


@dataclass
class Attempt:
    ts: datetime
    ip: str
    ok: bool


@dataclass
class Window:
    start: int
    attempts: int = 0
    failures: int = 0
    sources: dict = field(default_factory=lambda: defaultdict(lambda: [0, 0]))  # ip -> [fail, ok]

    def add(self, a: Attempt) -> None:
        self.attempts += 1
        if a.ok:
            self.sources[a.ip][1] += 1
        else:
            self.failures += 1
            self.sources[a.ip][0] += 1


def parse(lines: Iterable[str], login_path: str) -> Iterator[Attempt]:
    for line in lines:
        m = LOG_RE.match(line)
        if not m or m["method"] != "POST":
            continue
        if not m["path"].split("?", 1)[0].startswith(login_path):
            continue
        status = int(m["status"])
        if status not in FAIL_STATUS and status not in SUCCESS_STATUS:
            continue
        try:
            ts = datetime.strptime(m["ts"], TS_FORMAT)
        except ValueError:
            continue
        yield Attempt(ts, m["ip"], status in SUCCESS_STATUS)


def bucket(attempts: Iterable[Attempt], window: int) -> list[Window]:
    windows: dict[int, Window] = {}
    for a in attempts:
        key = int(a.ts.timestamp()) // window * window
        windows.setdefault(key, Window(key)).add(a)
    return [windows[k] for k in sorted(windows)]


def analyse(windows: list[Window], min_sources: int, min_failures: int, ratio: float) -> list[dict]:
    if not windows:
        return []
    median_fail = statistics.median(w.failures for w in windows) or 1
    findings = []
    for w in windows:
        n_src = len(w.sources)
        if n_src < min_sources or w.failures < min_failures or w.failures < ratio * median_fail:
            continue
        per_src = [f + s for f, s in w.sources.values()]
        never_ok = sum(1 for f, s in w.sources.values() if s == 0)
        takeovers = sorted(ip for ip, (f, s) in w.sources.items() if f >= 3 and s >= 1)
        findings.append({
            "window_start": datetime.fromtimestamp(w.start).astimezone().isoformat(),
            "attempts": w.attempts,
            "failures": w.failures,
            "sources": n_src,
            "never_succeeded_pct": round(100 * never_ok / n_src, 1),
            "attempts_per_source_mean": round(statistics.mean(per_src), 1),
            "attempts_per_source_max": max(per_src),
            "vs_median": round(w.failures / median_fail, 1),
            "possible_takeover_sources": takeovers,
        })
    return findings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("logs", nargs="+", help="access log files ('-' for stdin)")
    p.add_argument("--login-path", default="/login", help="path prefix of the login POST (default /login)")
    p.add_argument("--window", type=int, default=600, help="window in seconds (default 600)")
    p.add_argument("--min-sources", type=int, default=100, help="distinct IPs in a window (default 100)")
    p.add_argument("--min-failures", type=int, default=500, help="failures in a window (default 500)")
    p.add_argument("--ratio", type=float, default=5.0, help="failures vs median window (default 5)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    def lines() -> Iterator[str]:
        for path in args.logs:
            if path == "-":
                yield from sys.stdin
            else:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    yield from fh

    windows = bucket(parse(lines(), args.login_path), args.window)
    findings = analyse(windows, args.min_sources, args.min_failures, args.ratio)

    if args.format == "json":
        print(json.dumps({"windows_analysed": len(windows), "findings": findings}, indent=2))
    else:
        print(f"Windows analysed: {len(windows)}  Bursts found: {len(findings)}")
        for f in findings:
            print(f"\n[!] {f['window_start']}: {f['failures']} failures from {f['sources']} sources "
                  f"({f['vs_median']}x median), {f['attempts_per_source_mean']} attempts/source "
                  f"(max {f['attempts_per_source_max']}), {f['never_succeeded_pct']}% never succeeded")
            if f["possible_takeover_sources"]:
                print(f"    possible takeovers (failed >=3 then succeeded): {', '.join(f['possible_takeover_sources'][:20])}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())

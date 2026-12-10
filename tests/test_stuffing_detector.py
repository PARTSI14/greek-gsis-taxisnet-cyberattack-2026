"""Tests for stuffing_detector.py with synthetic access logs."""
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "stuffing_detector.py"
sys.path.insert(0, str(SCRIPT.parent))
import stuffing_detector as sd  # noqa: E402

T0 = datetime(2026, 12, 4, 9, 0, tzinfo=timezone(timedelta(hours=2)))


def line(ip, ts, status, path="/login", method="POST"):
    return f'{ip} - - [{ts.strftime(sd.TS_FORMAT)}] "{method} {path} HTTP/1.1" {status} 512 "-" "x"\n'


def normal_traffic(hours=6):
    """Quiet baseline: ~20 logins per 10 min, a few failures."""
    out = []
    for i in range(hours * 6 * 20):
        ts = T0 + timedelta(seconds=30 * i)
        out.append(line(f"198.51.100.{i % 200}", ts, 302 if i % 5 else 200))
    return out


def attack_burst(start, sources=1300, per_source=15):
    """~20k attempts in 10 minutes from 1,300 sources, mostly failures."""
    out = []
    n = 0
    for s in range(sources):
        ip = f"10.{s // 250}.{s % 250}.7"
        for k in range(per_source):
            ts = start + timedelta(seconds=(n % 600))
            n += 1
            ok = (s == 42 and k == per_source - 1)   # one takeover at the end
            out.append(line(ip, ts, 302 if ok else 401))
    return out


def test_parse_ignores_non_login_and_get():
    logs = [line("1.1.1.1", T0, 401, path="/static/x.css"),
            line("1.1.1.1", T0, 401, method="GET"),
            line("1.1.1.1", T0, 401),
            "garbage\n"]
    attempts = list(sd.parse(logs, "/login"))
    assert len(attempts) == 1 and not attempts[0].ok


def test_quiet_traffic_has_no_findings():
    w = sd.bucket(sd.parse(normal_traffic(), "/login"), 600)
    assert sd.analyse(w, 100, 500, 5.0) == []


def test_distributed_burst_is_found_with_takeover(tmp_path):
    logs = normal_traffic() + attack_burst(T0 + timedelta(hours=3))
    f = tmp_path / "access.log"
    f.write_text("".join(logs))
    r = subprocess.run([sys.executable, str(SCRIPT), str(f), "--format", "json"], capture_output=True, text=True)
    assert r.returncode == 1, r.stderr
    data = json.loads(r.stdout)
    assert len(data["findings"]) == 1
    hit = data["findings"][0]
    assert hit["sources"] >= 1300
    assert hit["failures"] > 19000
    assert hit["attempts_per_source_max"] <= 20
    assert "10.0.42.7" in hit["possible_takeover_sources"]


def test_clean_exit_code(tmp_path):
    f = tmp_path / "access.log"
    f.write_text("".join(normal_traffic()))
    r = subprocess.run([sys.executable, str(SCRIPT), str(f)], capture_output=True, text=True)
    assert r.returncode == 0
    assert "Bursts found: 0" in r.stdout

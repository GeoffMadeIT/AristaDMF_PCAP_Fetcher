"""End to end: job file -> windows + groups -> chunked queries -> mock recorder
-> merge -> RTP scoring. Verifies the union of chunked responses equals the
brute-force expected packet set, with nothing duplicated or missing."""

import json
import os
from datetime import datetime, timezone

import pytest

from dmfcap.cli import main
from dmfcap.pcapio import iter_packets
from tests import synth
from tests.mock_dmf import MockRecorder

T0 = int(datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc).timestamp()) * 10**9


def build_traffic():
    recs = []
    # Call 1: SBC 10.1.1.10 <-> carrier 203.0.113.5, 10:01 for 120 s, 2% loss toward the carrier
    recs += synth.rtp_stream("10.1.1.10", "203.0.113.5", 20000, 30000, T0 + 60 * 10**9, 120, ssrc=1,
                             drop=lambda i: i % 50 == 7)
    recs += synth.rtp_stream("203.0.113.5", "10.1.1.10", 30000, 20000, T0 + 60 * 10**9, 120, ssrc=2)
    # Call 2: 10.9.0.1 (third src entry) <-> 198.51.100.7 (second dst group entry), 10:06 for 60 s
    recs += synth.rtp_stream("10.9.0.1", "198.51.100.7", 20002, 30002, T0 + 360 * 10**9, 60, ssrc=3)
    recs += synth.rtp_stream("198.51.100.7", "10.9.0.1", 30002, 20002, T0 + 360 * 10**9, 60, ssrc=4)
    # Not in any group: must never be returned
    recs += synth.rtp_stream("192.168.9.9", "8.8.8.8", 4000, 4002, T0 + 100 * 10**9, 60, ssrc=5)
    # In the groups but outside the time window (11:00)
    recs += synth.rtp_stream("10.1.1.10", "203.0.113.5", 20010, 30010, T0 + 3600 * 10**9, 60, ssrc=6)
    return sorted(recs, key=lambda r: r[0])


def job_yaml(port, extra_chunking="", retries=0, limit=0, min_slice=30):
    return f"""
recorder:
  hosts: [127.0.0.1]
  port: {port}
  scheme: http
  retries: {retries}
  concurrency: 4
  limit_packets: {limit}
  min_slice_seconds: {min_slice}
timezone: UTC
ip_groups:
  sbc: [10.1.1.0/24, 10.1.2.0/24, 10.9.0.1]
  carrier: [203.0.113.0/28, 198.51.100.7]
queries:
  - {{name: sbc-carrier, src: [sbc], dst: [carrier]}}
chunking: {{max_terms_per_side: 1, max_slice_minutes: 5{extra_chunking}}}
time_windows:
  - type: between
    start: 2026-12-01T10:00:00
    end: "2026-12-01T10:10:00"
"""


def expected_count(traffic):
    n = 0
    for ts, data in traffic:
        ip = data[14:]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        in_src = src.startswith("10.1.1.") or src == "10.9.0.1" or src.startswith("203.0.113.") or src == "198.51.100.7"
        in_dst = dst.startswith("10.1.1.") or dst == "10.9.0.1" or dst.startswith("203.0.113.") or dst == "198.51.100.7"
        if in_src and in_dst and T0 <= ts < T0 + 600 * 10**9:
            n += 1
    return n


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("DMF_USER", "analyst")
    monkeypatch.setenv("DMF_PASSWORD", "s3cret")


def test_full_run_chunks_merges_and_scores(tmp_path, env, capsys):
    traffic = build_traffic()
    with MockRecorder(traffic, user="analyst", password="s3cret") as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port))
        out = tmp_path / "out"
        rc = main(["run", "-c", str(job), "-o", str(out), "--anchor", "2026-12-01T10:30:00"])
        assert rc == 0
        # 3 src terms x (2 dst terms) x 2 directions x 2 five-minute slices, every one unique
        assert len(mock.requests) == len(set(mock.requests)) > 12
        assert all(len(q) < 3000 for q in mock.requests)

    merged = list(iter_packets(str(out / "merged.pcap")))
    assert len(merged) == expected_count(traffic)
    assert len({(ts, d) for ts, _, _, d in merged}) == len(merged)
    assert [m[0] for m in merged] == sorted(m[0] for m in merged)

    report = json.loads((out / "report.json").read_text())
    assert report["summary"]["calls"] == 2
    by_start = sorted(report["calls"], key=lambda c: c["start"])
    lossy, clean = by_start
    assert lossy["mos"] < clean["mos"]
    leg = next(l for l in lossy["legs"] if l["src_ip"] == "10.1.1.10")
    assert leg["lost"] == 120 and leg["loss_pct"] == pytest.approx(2.0, abs=0.05)
    assert (out / "calls.csv").exists() and (out / "streams.csv").exists()
    assert not (out / "raw").exists()                      # removed after a clean merge
    text = capsys.readouterr().out
    assert "Merged" in text and "MOS" in text


def test_cli_src_dst_override_and_one_way(tmp_path, env):
    traffic = build_traffic()
    with MockRecorder(traffic) as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port))
        out = tmp_path / "out"
        rc = main(["capture", "-c", str(job), "-o", str(out), "--anchor", "2026-12-01T10:30:00",
                   "--src", "10.1.1.10", "--dst", "carrier", "--one-way", "--keep-raw"])
        assert rc == 0
    packets = list(iter_packets(str(out / "merged.pcap")))
    assert len(packets) == 5880                          # 120 s x 50 pps, minus the 120 dropped (2%)
    assert (out / "raw").exists()


def test_adaptive_split_after_server_errors(tmp_path, env):
    traffic = build_traffic()
    with MockRecorder(traffic, big_span_fails_s=120) as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port).replace("max_slice_minutes: 5", "max_slice_minutes: 10"))
        out = tmp_path / "out"
        rc = main(["capture", "-c", str(job), "-o", str(out), "--anchor", "2026-12-01T10:30:00"])
        assert rc == 0
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["splits"] > 0 and not manifest["failures"]
    assert len(list(iter_packets(str(out / "merged.pcap")))) == expected_count(traffic)


def test_adaptive_split_on_packet_limit(tmp_path, env):
    traffic = build_traffic()
    with MockRecorder(traffic) as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port, limit=1500, min_slice=5))
        out = tmp_path / "out"
        rc = main(["capture", "-c", str(job), "-o", str(out), "--anchor", "2026-12-01T10:30:00"])
        assert rc == 0
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["splits"] > 0
    assert len(list(iter_packets(str(out / "merged.pcap")))) == expected_count(traffic)


def test_transient_503_is_retried(tmp_path, env, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    traffic = build_traffic()
    with MockRecorder(traffic, fail_first=2) as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port, retries=3))
        rc = main(["capture", "-c", str(job), "-o", str(tmp_path / "o"), "--anchor", "2026-12-01T10:30:00"])
        assert rc == 0


def test_bad_credentials_fail_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DMF_USER", "analyst")
    monkeypatch.setenv("DMF_PASSWORD", "wrong")
    with MockRecorder(build_traffic(), user="analyst", password="right") as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port))
        rc = main(["capture", "-c", str(job), "-o", str(tmp_path / "o"), "--anchor", "2026-12-01T10:30:00"])
        assert rc == 3                                    # every request failed, nothing merged
    manifest = json.loads((tmp_path / "o" / "manifest.json").read_text())
    assert manifest["failures"] and "401" in manifest["failures"][0]["error"]


def test_two_recorders_with_overlap_are_deduplicated(tmp_path, env):
    traffic = build_traffic()
    with MockRecorder(traffic) as m1, MockRecorder(traffic) as m2:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(m1.port).replace("hosts: [127.0.0.1]", "hosts: [127.0.0.1]"))
        # second recorder on another port: pass via two jobs merged through `score` instead
        out1, out2 = tmp_path / "o1", tmp_path / "o2"
        main(["capture", "-c", str(job), "-o", str(out1), "--anchor", "2026-12-01T10:30:00"])
        job.write_text(job_yaml(m2.port))
        main(["capture", "-c", str(job), "-o", str(out2), "--anchor", "2026-12-01T10:30:00"])
    out = tmp_path / "scored"
    rc = main(["score", str(out1 / "merged.pcap"), str(out2 / "merged.pcap"), "-o", str(out)])
    assert rc == 0
    assert len(list(iter_packets(str(out / "merged.pcap")))) == expected_count(traffic)


def test_plan_and_invalid_window_handling(tmp_path, env, capsys):
    with MockRecorder([]) as mock:
        job = tmp_path / "job.yaml"
        text = job_yaml(mock.port) + "  - {type: relative, amount: 0, unit: hours}\n"
        job.write_text(text)
        assert main(["plan", "-c", str(job), "--anchor", "2026-12-01T10:30:00"]) == 2   # invalid entry aborts
        assert main(["plan", "-c", str(job), "--anchor", "2026-12-01T10:30:00", "--skip-invalid"]) == 0
    out = capsys.readouterr().out
    assert "Resolved windows" in out and "sbc:" in out and "carrier:" in out


def test_unsplittable_limit_hit_is_a_failure_not_a_silent_truncation(tmp_path, env):
    traffic = build_traffic()
    with MockRecorder(traffic) as mock:
        job = tmp_path / "job.yaml"
        job.write_text(job_yaml(mock.port, limit=200, min_slice=60))
        out = tmp_path / "out"
        assert main(["run", "-c", str(job), "-o", str(out), "--anchor", "2026-12-01T10:30:00"]) == 3
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["failures"] and "cannot be split further" in manifest["failures"][0]["error"]
    assert not (out / "report.json").exists()            # an incomplete capture is not scored

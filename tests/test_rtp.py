import os

import pytest

from dmfcap.pcapio import PcapWriter, iter_packets
from dmfcap.rtp import RtpConfig, RtpScanner, analyze, pair_calls
from tests import synth

T0 = 1_796_119_200 * 1_000_000_000      # 2026-12-01 10:00:00 UTC
A, B = "10.1.1.10", "203.0.113.5"


def run(records, cfg=None):
    records = sorted(records, key=lambda r: r[0])
    sc = RtpScanner()
    for ts, data in records:
        sc.feed(ts, 1, data)
    streams, skipped = analyze(sc, cfg or RtpConfig())
    return streams, skipped, sc


def one(records, cfg=None):
    streams, _, _ = run(records, cfg)
    assert len(streams) == 1, streams
    return streams[0]


def test_clean_g711_scores_high():
    s = one(synth.rtp_stream(A, B, 20000, 30000, T0, 30))
    assert s["codec"] == "PCMU" and s["ptime_ms"] == 20.0
    assert s["lost"] == 0 and s["loss_pct"] == 0 and s["packets"] == 1500
    assert s["mos"] > 4.3 and s["grade"] in ("Good", "Excellent")
    assert s["jitter_max_ms"] < 0.01


def test_random_loss_is_counted_exactly():
    s = one(synth.rtp_stream(A, B, 20000, 30000, T0, 30, drop=lambda i: i % 20 == 5))
    assert s["lost"] == 75 and s["packets_expected"] == 1500
    assert s["loss_pct"] == pytest.approx(5.0, abs=0.1)
    assert 3.3 < s["mos"] < 4.0
    assert s["burst_ratio"] == pytest.approx(1.0, abs=0.05)


def test_bursty_loss_scores_worse_than_random_loss_of_same_size():
    rnd = one(synth.rtp_stream(A, B, 20000, 30000, T0, 30, drop=lambda i: i % 20 == 5))
    burst_idx = {i for start in (100, 400, 700, 1000, 1300) for i in range(start, start + 15)}
    bur = one(synth.rtp_stream(A, B, 20000, 30000, T0, 30, drop=burst_idx))
    assert bur["lost"] == 75
    assert bur["mean_burst_len"] == pytest.approx(15)
    assert bur["burst_ratio"] > 5
    assert bur["mos"] < rnd["mos"]
    assert bur["worst_interval_mos"] < bur["mos"]       # the damage is concentrated in a few intervals
    assert bur["pct_intervals_poor"] > 0


def test_sequence_wraparound_is_not_loss():
    s = one(synth.rtp_stream(A, B, 20000, 30000, T0, 10, seq0=65400))
    assert s["lost"] == 0 and s["packets_expected"] == 500


def test_duplicates_and_reordering():
    recs = synth.rtp_stream(A, B, 20000, 30000, T0, 10)
    recs.append((recs[100][0] + 1000, recs[100][1]))                 # duplicate
    # swap arrival order of two packets
    (t1, f1), (t2, f2) = recs[200], recs[201]
    recs[200], recs[201] = (t1, f2), (t2, f1)
    s = one(recs)
    assert s["duplicates"] == 1 and s["reordered"] == 1 and s["lost"] == 0


def test_jitter_and_late_packet_emulation():
    recs = synth.rtp_stream(A, B, 20000, 30000, T0, 30, jitter_ms=40, seed=7)
    big = one(recs, RtpConfig(jitter_buffer_ms=300))
    small = one(recs, RtpConfig(jitter_buffer_ms=20))
    assert 5 < big["jitter_mean_ms"] < 40
    assert big["late"] == 0 and small["late"] > 0
    assert small["effective_loss_pct"] > big["effective_loss_pct"]
    assert small["mos"] < big["mos"]
    # lateness does not alter the network loss figure
    assert small["lost"] == big["lost"] == 0


def test_vlan_tagged_frames_decode():
    s = one(synth.rtp_stream(A, B, 20000, 30000, T0, 5, vlan=100))
    assert s["packets"] == 250


def test_sdp_names_dynamic_payload_and_call_id():
    sip = synth.sip_invite_with_sdp(A, B, "abc-123@pbx", A, 20000, B, 30000, T0 - 2_000_000_000)
    fwd = synth.rtp_stream(A, B, 20000, 30000, T0, 20, pt=96, clock=48000, ptime_ms=20)
    s = one(sip + fwd)
    assert s["codec"] == "OPUS" and s["clock_hz"] == 48000
    assert s["call_id"] == "abc-123@pbx"
    assert "codec_params_approximate" in s["flags"]


def test_unknown_dynamic_payload_is_estimated_and_flagged():
    s = one(synth.rtp_stream(A, B, 20000, 30000, T0, 20, pt=97, clock=16000))
    assert s["clock_hz"] == 16000
    assert {"codec_assumed", "clock_estimated"} <= set(s["flags"])


def test_calls_pair_and_one_way_audio_is_flagged():
    both = (synth.rtp_stream(A, B, 20000, 30000, T0, 20, ssrc=1)
            + synth.rtp_stream(B, A, 30000, 20000, T0 + 5_000_000, 20, ssrc=2, drop=lambda i: i % 10 == 3))
    streams, _, _ = run(both)
    calls = pair_calls(streams)
    assert len(calls) == 1 and len(calls[0]["legs"]) == 2
    assert calls[0]["mos"] == min(l["mos"] for l in calls[0]["legs"])
    assert calls[0]["worst_direction"].startswith(f"{B}:30000")
    assert "one_way_audio" not in calls[0]["flags"]

    oneway = synth.rtp_stream(A, B, 21000, 31000, T0, 20, ssrc=9)
    calls = pair_calls(run(oneway)[0])
    assert "one_way_audio" in calls[0]["flags"]


def test_sequential_calls_on_reused_ports_are_not_merged():
    first = synth.rtp_stream(A, B, 20000, 30000, T0, 10, ssrc=1) + synth.rtp_stream(B, A, 30000, 20000, T0, 10, ssrc=2)
    later = (synth.rtp_stream(A, B, 20000, 30000, T0 + 600 * 10**9, 10, ssrc=3)
             + synth.rtp_stream(B, A, 30000, 20000, T0 + 600 * 10**9, 10, ssrc=4))
    calls = pair_calls(run(first + later)[0])
    assert len(calls) == 2 and all(len(c["legs"]) == 2 for c in calls)


def test_non_rtp_udp_rtcp_and_short_flows_are_not_scored():
    import random
    rng = random.Random(3)
    noise = [(T0 + i * 10_000_000, synth.frame("10.5.5.5", "10.6.6.6", 4000, 4001,
                                               bytes([0x80]) + bytes(rng.randrange(256) for _ in range(60))))
             for i in range(200)]
    rtcp = [(T0 + i * 1_000_000_000, synth.frame(A, B, 20001, 30001, bytes([0x80, 200]) + b"\0" * 26)) for i in range(5)]
    short = synth.rtp_stream(A, B, 22000, 32000, T0, 0.4, ssrc=77)
    streams, skipped, sc = run(noise + rtcp + short)
    assert streams == []
    assert sc.rtcp_packets >= 5
    assert len(skipped) >= 1


def test_telephone_events_are_not_loss_and_not_codec():
    recs = synth.rtp_stream(A, B, 20000, 30000, T0, 10)
    # replace a few packets with DTMF (PT 101) keeping sequence numbers continuous
    out = []
    for i, (ts, data) in enumerate(recs):
        if 100 <= i < 105:
            payload = synth.rtp(101, 1000 + i, 100 * 160, 0x1234, 4)
            data = synth.frame(A, B, 20000, 30000, payload)
        out.append((ts, data))
    s = one(out)
    assert s["codec"] == "PCMU" and s["lost"] == 0


def test_merged_pcap_file_scores_same_as_in_memory(tmp_path):
    recs = sorted(synth.rtp_stream(A, B, 20000, 30000, T0, 10, drop={5, 6}), key=lambda r: r[0])
    p = tmp_path / "x.pcap"
    with PcapWriter(str(p), 1) as w:
        for ts, d in recs:
            w.write(ts, len(d), d)
    sc = RtpScanner()
    for ts, lt, _o, d in iter_packets(str(p)):
        sc.feed(ts, lt, d)
    streams, _ = analyze(sc)
    assert streams[0]["lost"] == 2

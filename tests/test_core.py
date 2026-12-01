import ipaddress
import os
import struct
from datetime import datetime, timedelta, timezone

import pytest

from dmfcap import emodel
from dmfcap.ipgroups import GroupError, IPGroups
from dmfcap.pcapio import PcapWriter, iter_packets, merge_pcaps
from dmfcap.queries import Chunking, QuerySpec, plan_queries
from dmfcap.time_windows import ingest_yaml_windows
from dmfcap.windows import Interval, merge_intervals, resolve_all, resolve_window


# ---------------------------------------------------------------- ip groups
def test_groups_nested_ranges_and_collapse():
    g = IPGroups({
        "a": ["10.0.0.0/25", "10.0.0.128/25"],
        "b": ["10.1.1.10-10.1.1.13", "a"],
        "v6": ["2001:db8::/32"],
    })
    nets = [str(n) for n in g.resolve(["b"])]
    assert nets == ["10.0.0.0/24", "10.1.1.10/31", "10.1.1.12/31"]
    assert [str(n) for n in g.resolve(["v6", "192.0.2.1"])] == ["192.0.2.1/32", "2001:db8::/32"]


def test_group_errors():
    with pytest.raises(GroupError, match="cycle"):
        IPGroups({"a": ["b"], "b": ["a"]})
    with pytest.raises(GroupError, match="neither"):
        IPGroups({"a": ["nosuch"]})
    with pytest.raises(GroupError, match="host bits"):
        IPGroups({"a": ["10.0.0.5/24"]})
    with pytest.raises(GroupError, match="looks like an IP"):
        IPGroups({"10.0.0.1": ["10.0.0.2"]})


# ------------------------------------------------------------------ windows
def _wins(yaml_text):
    rep = ingest_yaml_windows(yaml_text, [], mode="replace")
    assert rep.ok and not rep.invalid, rep
    return rep.windows


def test_window_resolution_and_merge():
    anchor = datetime(2026, 12, 1, 9, 50)          # a Tuesday
    ws = _wins("""
time_windows:
  - {type: between, start: "2026-12-01T08:00:00", end: "2026-12-01T09:00:00"}
  - {type: between, start: "2026-12-01T08:30:00", end: "2026-12-01T09:30:00"}
  - {type: relative, amount: 30, unit: hours}
  - {type: previous_business_day}
  - {type: business_week, weeks_back: 1}
""")
    ivs, problems = resolve_all(ws, anchor)
    assert not problems
    # relative 30h ends at the anchor and overlaps the 08:00-09:30 windows
    # and the previous business day (Mon 12-01 is not before Tue... it IS: anchor is Tue 12-01?).
    spans = [(i.start.isoformat(), i.end.isoformat()) for i in ivs]
    assert spans == sorted(spans)
    for a, b in zip(ivs, ivs[1:]):
        assert a.end < b.start           # merged windows are disjoint


def test_specific_window_types():
    anchor = datetime(2026, 12, 7, 9, 0)           # Monday
    assert resolve_window({"type": "previous_business_day"}, anchor) == Interval(
        datetime(2026, 12, 4), datetime(2026, 12, 5))                      # Friday
    assert resolve_window({"type": "business_week", "weeks_back": 1}, anchor) == Interval(
        datetime(2026, 11, 30), datetime(2026, 12, 5))
    this_week = resolve_window({"type": "business_week", "weeks_back": 0}, datetime(2026, 12, 2, 12))
    assert this_week == Interval(datetime(2026, 11, 30), datetime(2026, 12, 2, 12))
    assert resolve_window({"type": "relative", "amount": 3, "unit": "hours"}, anchor) == Interval(
        datetime(2026, 12, 7, 6), anchor)
    assert resolve_window({"type": "after", "timestamp": "2026-12-07T08:00:00"}, anchor).end == anchor


def test_merge_touching():
    a = Interval(datetime(2026, 1, 1, 0), datetime(2026, 1, 1, 1))
    b = Interval(datetime(2026, 1, 1, 1), datetime(2026, 1, 1, 2))
    assert merge_intervals([b, a]) == [Interval(a.start, b.end)]


# ------------------------------------------------------------------ queries
def test_chunking_covers_everything_exactly_once():
    g = IPGroups({"src": [f"10.0.{i * 2}.0/24" for i in range(1, 11)] + ["10.9.9.9"],
                  "dst": [f"172.16.{i}.0/28" for i in range(0, 40, 2)]})
    spec = QuerySpec("t", ("src",), ("dst",), bidirectional=False)
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 10, 20))]
    qs = plan_queries([spec], g, iv, "UTC", Chunking(max_terms_per_side=4, max_query_chars=3000,
                                                               max_slice_minutes=60))
    assert len(qs) == 3 * 5                       # 11 src terms -> 3 chunks; 20 dst terms -> 5 chunks
    covered = set()
    for q in qs:
        assert len(q.text) <= 3000
        for s in q.src_terms:
            for d in q.dst_terms:
                assert (s, d) not in covered
                covered.add((s, d))
    assert len(covered) == 11 * 20
    assert qs[0].text.startswith("(after 2026-12-01T10:00:00Z and before 2026-12-01T10:20:00Z) and udp and (")


def test_char_limit_forces_more_chunks_and_time_slicing_and_bidirectional():
    g = IPGroups({"a": [f"10.{i}.0.0/16" for i in range(60)], "b": ["192.0.2.0/24"]})
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 12, 30))]
    qs = plan_queries([QuerySpec("t", ("a",), ("b",))], g, iv, "UTC",
                      Chunking(max_terms_per_side=1000, max_query_chars=600, max_slice_minutes=60))
    assert all(len(q.text) <= 600 for q in qs)
    assert {q.direction for q in qs} == {"fwd", "rev"}
    slices = {(q.start_utc, q.end_utc) for q in qs}
    assert len(slices) == 3                                   # 60 + 60 + 30 minutes
    assert max(q.end_utc for q in qs) - min(q.start_utc for q in qs) == timedelta(minutes=150)


def test_same_group_both_ways_is_deduplicated():
    g = IPGroups({"x": ["10.0.0.0/24"]})
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 11))]
    qs = plan_queries([QuerySpec("t", ("x",), ("x",))], g, iv, "UTC")
    assert len(qs) == 1


def test_any_side_and_extra_and_time_zone_conversion():
    g = IPGroups({"x": ["10.0.0.1"]})
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 11))]
    q = plan_queries([QuerySpec("t", ("x",), (), bidirectional=False, extra="outer vlan 100")],
                     g, iv, "America/New_York")[0]
    assert q.text == ("(after 2026-12-01T15:00:00Z and before 2026-12-01T16:00:00Z) and udp "
                      "and src host 10.0.0.1 and (outer vlan 100)")


def test_relative_time_style():
    g = IPGroups({"x": ["10.0.0.1"]})
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 11))]
    q = plan_queries([QuerySpec("t", ("x",), (), bidirectional=False)], g, iv, "UTC",
                     time_style="relative", now_utc=now)[0]
    assert q.text.startswith("(after 120m ago and before 60m ago)")


def test_split_prefers_time_then_addresses():
    g = IPGroups({"a": ["10.0.0.1", "10.0.0.3", "10.0.0.5"], "b": ["192.0.2.1"]})
    iv = [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 10, 4))]
    q = plan_queries([QuerySpec("t", ("a",), ("b",), bidirectional=False)], g, iv, "UTC")[0]
    a, b = q.split(min_slice_s=60)
    assert a.end_utc == b.start_utc and (a.end_utc - a.start_utc) == timedelta(minutes=2)
    small = plan_queries([QuerySpec("t", ("a",), ("b",), bidirectional=False)], g,
                         [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 10, 1))], "UTC")[0]
    x, y = small.split(min_slice_s=60)
    assert len(x.src_terms) + len(y.src_terms) == 3 and x.start_utc == y.start_utc
    single = plan_queries([QuerySpec("t", ("b",), ("b",), bidirectional=False)], g,
                          [Interval(datetime(2026, 12, 1, 10), datetime(2026, 12, 1, 10, 1))], "UTC")[0]
    assert single.split(min_slice_s=60) is None


# --------------------------------------------------------------------- pcap
def _write(path, recs, linktype=1):
    with PcapWriter(path, linktype) as w:
        for ts, data in recs:
            w.write(ts, len(data), data)


def test_pcap_roundtrip_and_merge_order_and_dedup(tmp_path):
    a = [(1_000_000_000 + i * 10, b"A" * 20 + bytes([i])) for i in range(0, 100, 2)]
    b = [(1_000_000_000 + i * 10, b"B" * 20 + bytes([i])) for i in range(1, 100, 2)]
    shared = (1_000_000_000 + 5000, b"S" * 30)                 # same packet in both files
    # file a is mildly out of order
    a_scrambled = a[:10] + [a[11], a[10]] + a[12:]
    _write(tmp_path / "a.pcap", a_scrambled + [shared])
    _write(tmp_path / "b.pcap", b + [shared])
    stats = merge_pcaps([str(tmp_path / "a.pcap"), str(tmp_path / "b.pcap")], str(tmp_path / "m.pcap"))
    assert stats.packets_in == 102 and stats.packets_out == 101 and stats.duplicates_removed == 1
    assert stats.out_of_order_written == 0
    out = list(iter_packets(str(tmp_path / "m.pcap")))
    assert [r[0] for r in out] == sorted(r[0] for r in out)
    assert out[0][0] == 1_000_000_000


def test_reads_pcapng_and_microsecond_pcap(tmp_path):
    # classic big-endian microsecond pcap
    be = tmp_path / "be.pcap"
    with open(be, "wb") as f:
        f.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack(">IIII", 10, 250, 4, 4) + b"abcd")
    assert list(iter_packets(str(be))) == [(10_000_250_000, 1, 4, b"abcd")]

    # pcapng with if_tsresol = 9 (nanoseconds)
    def block(btype, body):
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return struct.pack("<II", btype, total) + body + b"\0" * pad + struct.pack("<I", total)
    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 1) + b"\x09" + b"\0" * 3
                + struct.pack("<HH", 0, 0))
    ts = 5_000_000_123
    epb = block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, 5, 5) + b"hello")
    ng = tmp_path / "x.pcapng"
    ng.write_bytes(shb + idb + epb)
    assert list(iter_packets(str(ng))) == [(5_000_000_123, 1, 5, b"hello")]


def test_truncated_file_is_flagged_not_fatal(tmp_path):
    p = tmp_path / "t.pcap"
    _write(p, [(1, b"x" * 50), (2, b"y" * 50)])
    p.write_bytes(p.read_bytes()[:-10])
    st = {}
    assert len(list(iter_packets(str(p), st))) == 1 and st["truncated"]


# ------------------------------------------------------------------- emodel
def test_emodel_reference_points():
    assert emodel.r_to_mos(93.2) == pytest.approx(4.409, abs=0.001)
    assert emodel.r_to_mos(80) == pytest.approx(4.024, abs=0.01)
    assert emodel.r_to_mos(0) == 1.0 and emodel.r_to_mos(100) == 4.5
    assert emodel.delay_impairment(100) == pytest.approx(2.4)
    assert emodel.delay_impairment(277.3) == pytest.approx(0.024 * 277.3 + 11.0, abs=0.01)
    g711 = emodel.CODECS["PCMU"]
    assert emodel.ie_eff(g711.ie, g711.bpl, 5, 1) == pytest.approx(95 * 5 / (5 + 25.1))
    r0, m0 = emodel.score(g711, 0, 1, 100)
    r5, m5 = emodel.score(g711, 5, 1, 100)
    rb, mb = emodel.score(g711, 5, 3, 100)
    assert m0 > m5 > mb
    assert emodel.score(emodel.CODECS["G729"], 0, 1, 100)[1] < m0       # codec impairment alone
    assert emodel.grade(91) == "Excellent" and emodel.grade(55) == "Bad"

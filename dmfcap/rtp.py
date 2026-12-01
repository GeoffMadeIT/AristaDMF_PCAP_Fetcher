"""RTP stream detection and call-quality scoring from a pcap.

Pipeline
    1. RtpScanner.feed() decodes each packet (Ethernet/VLAN/MPLS, SLL, raw IP;
       IPv4/IPv6; UDP) and records RTP packets per (src, dst, sport, dport, SSRC).
       SIP INVITE/200 messages carried over UDP are mined for SDP so dynamic
       payload types get real codec names and calls get a Call-ID.
    2. analyze() turns each stream into loss / burst / jitter / late-packet
       statistics and an E-model R-factor and MOS (see emodel.py), overall and
       per interval.
    3. pair_calls() joins the two directions of a call and flags one-way audio.

What a single capture point can and cannot tell you: loss, reordering and
jitter are measured from sequence numbers and arrival times. One-way network
delay is NOT measurable here, so the delay term uses configured assumptions
(rtp.assumed_network_delay_ms, ...). Late-packet discard is estimated with a
fixed jitter-buffer emulation (rtp.jitter_buffer_ms).
"""

import re
import socket
import statistics
from array import array
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import emodel

MAX_DROPOUT = 3000     # RFC 3550 A.1
MAX_MISORDER = 200
_SIP_PREFIXES = (b"INVITE", b"SIP/2.0", b"ACK ", b"PRACK", b"UPDATE")


@dataclass
class RtpConfig:
    min_packets: int = 50
    jitter_buffer_ms: float = 60.0           # 0 disables late-packet emulation
    assumed_network_delay_ms: float = 40.0
    assumed_endpoint_delay_ms: float = 20.0
    interval_s: float = 5.0
    poor_mos: float = 3.6
    include_video: bool = False
    codecs: dict = field(default_factory=dict)   # {"G729": {"ie": 11, "bpl": 19}}


# ---------------------------------------------------------------------------
# packet decoding
# ---------------------------------------------------------------------------

def decode_udp(linktype, data):
    """-> (src_ip_bytes, dst_ip_bytes, sport, dport, payload) or None."""
    try:
        if linktype == 1:                                   # Ethernet
            off = 14
            et = (data[12] << 8) | data[13]
            while et in (0x8100, 0x88A8, 0x9100, 0x9200):   # 802.1Q / QinQ
                et = (data[off + 2] << 8) | data[off + 3]
                off += 4
            if et in (0x8847, 0x8848):                      # MPLS
                while not data[off + 2] & 1:
                    off += 4
                off += 4
                et = 0x0800 if data[off] >> 4 == 4 else 0x86DD
        elif linktype in (101, 12, 228, 229):               # raw IP
            off = 0
            et = 0x0800 if data[0] >> 4 == 4 else 0x86DD
        elif linktype == 113:                               # Linux cooked
            off, et = 16, (data[14] << 8) | data[15]
        elif linktype == 276:                               # Linux cooked v2
            off, et = 20, (data[0] << 8) | data[1]
        else:
            return None

        if et == 0x0800:
            ihl = (data[off] & 0x0F) * 4
            if data[off + 9] != 17 or ((data[off + 6] & 0x1F) << 8 | data[off + 7]):
                return None
            src, dst = data[off + 12:off + 16], data[off + 16:off + 20]
            u = off + ihl
        elif et == 0x86DD:
            nh, p = data[off + 6], off + 40
            while nh in (0, 43, 60):
                nh, p = data[p], p + (data[p + 1] + 1) * 8
            if nh == 44:
                if ((data[p + 2] << 8 | data[p + 3]) >> 3) != 0:
                    return None
                nh, p = data[p], p + 8
            if nh != 17:
                return None
            src, dst = data[off + 8:off + 24], data[off + 24:off + 40]
            u = p
        else:
            return None
        sport = (data[u] << 8) | data[u + 1]
        dport = (data[u + 2] << 8) | data[u + 3]
        ulen = (data[u + 4] << 8) | data[u + 5]
        return src, dst, sport, dport, data[u + 8:u + ulen]
    except IndexError:
        return None


# ---------------------------------------------------------------------------
# scanning
# ---------------------------------------------------------------------------

class _Buf:
    __slots__ = ("ts", "seq", "rts", "pt", "plen")

    def __init__(self):
        self.ts = array("q")
        self.seq = array("H")
        self.rts = array("I")
        self.pt = array("B")
        self.plen = array("H")


@dataclass
class MediaInfo:
    call_id: str = ""
    media: str = "audio"
    rtpmap: dict = field(default_factory=dict)   # pt -> (name, rate)
    ptime: float = 0.0


_CALLID_RE = re.compile(r"^(?:call-id|i)\s*:\s*(\S+)", re.I | re.M)


def _parse_sdp(text, sdp_map):
    call = _CALLID_RE.search(text)
    call_id = call.group(1) if call else ""
    session_ip = None
    media = None
    entries = []          # (info, ip, port)
    for raw in text.replace("\r", "").split("\n"):
        line = raw.strip()
        if line.startswith("c=IN IP"):
            ip = line.split()[-1].split("/")[0]
            if media is None:
                session_ip = ip
            else:
                media[1] = ip
        elif line.startswith("m="):
            parts = line[2:].split()
            if len(parts) >= 4 and parts[0] in ("audio", "video"):
                try:
                    media = [MediaInfo(call_id=call_id, media=parts[0]), session_ip, int(parts[1])]
                except ValueError:
                    media = None
                    continue
                entries.append(media)
            else:
                media = None
        elif media is not None and line.startswith("a=rtpmap:"):
            m = re.match(r"a=rtpmap:(\d+)\s+([^/\s]+)/(\d+)", line)
            if m:
                media[0].rtpmap[int(m.group(1))] = (m.group(2), int(m.group(3)))
        elif media is not None and line.startswith("a=ptime:"):
            try:
                media[0].ptime = float(line.split(":")[1])
            except ValueError:
                pass
    for info, ip, port in entries:
        if ip and ip not in ("0.0.0.0", "::") and port:
            sdp_map[(ip, port)] = info


class RtpScanner:
    def __init__(self):
        self.streams = {}      # (src, dst, sport, dport, ssrc) -> _Buf
        self.sdp = {}          # (ip_str, port) -> MediaInfo
        self.udp_packets = 0
        self.rtcp_packets = 0
        self.first_ts = None
        self.last_ts = None

    def feed(self, ts_ns, linktype, data):
        pkt = decode_udp(linktype, data)
        if pkt is None:
            return
        self.udp_packets += 1
        if self.first_ts is None:
            self.first_ts = ts_ns
        self.last_ts = ts_ns
        src, dst, sport, dport, p = pkt
        n = len(p)
        if n >= 12 and (p[0] & 0xC0) == 0x80:
            if 192 <= p[1] <= 223:
                self.rtcp_packets += 1
                return
            hdr = 12 + 4 * (p[0] & 0x0F)
            if p[0] & 0x10:
                if n < hdr + 4:
                    return
                hdr += 4 + 4 * ((p[hdr + 2] << 8) | p[hdr + 3])
            end = n
            if p[0] & 0x20:
                end -= p[-1]
            if hdr > end:
                return
            key = (src, dst, sport, dport, bytes(p[8:12]))
            buf = self.streams.get(key)
            if buf is None:
                buf = self.streams[key] = _Buf()
            buf.ts.append(ts_ns)
            buf.seq.append((p[2] << 8) | p[3])
            buf.rts.append(int.from_bytes(p[4:8], "big"))
            buf.pt.append(p[1] & 0x7F)
            buf.plen.append(end - hdr)
        elif n > 40 and p.startswith(_SIP_PREFIXES) and (b"application/sdp" in p or b"\nv=0" in p):
            _parse_sdp(p.decode("latin-1"), self.sdp)

    def media_info(self, key):
        src, dst, sport, dport, _ = key
        for ip, port in ((dst, dport), (src, sport)):
            info = self.sdp.get((_ip_str(ip), port))
            if info:
                return info
        return None


def _ip_str(raw):
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------

def _split_segments(buf):
    """RFC 3550-style sequence unwrapping. Returns a list of segments, each
    (arrival_indices, extended_seqs); a sequence jump too big to be loss or
    reordering starts a new segment."""
    segments = []
    idxs, exts = array("I"), array("q")
    max_ext = None
    for i, seq in enumerate(buf.seq):
        if max_ext is None:
            max_ext = seq
            idxs.append(i); exts.append(seq)
            continue
        delta = (seq - (max_ext & 0xFFFF)) & 0xFFFF
        if delta < 0x8000:
            if delta > MAX_DROPOUT:
                segments.append((idxs, exts))
                idxs, exts = array("I", [i]), array("q", [seq])
                max_ext = seq
                continue
            ext = max_ext + delta
            max_ext = ext
        else:
            back = 0x10000 - delta
            if back > MAX_MISORDER:
                segments.append((idxs, exts))
                idxs, exts = array("I", [i]), array("q", [seq])
                max_ext = seq
                continue
            ext = max_ext - back
        idxs.append(i); exts.append(ext)
    if idxs:
        segments.append((idxs, exts))
    return segments


def _choose_codec(buf, info, cfg):
    """-> (codec, clock, audio_pts, flags, skip_reason)"""
    counts = Counter(buf.pt)
    flags = []
    audio, names = {}, {}
    for pt, n in counts.items():
        name = rate = None
        if info and pt in info.rtpmap:
            name, rate = info.rtpmap[pt]
        elif pt in emodel.STATIC_PT:
            name = emodel.STATIC_PT[pt]
        up = (name or "").upper()
        if up == "TELEPHONE-EVENT" or (name is None and pt == 101):
            continue
        if up == "CN" or pt == 13:
            continue
        audio[pt] = n
        names[pt] = (name, rate)
    if not audio:
        return None, None, set(), flags, "no audio payload (signalling/DTMF/CN only)"
    pt = max(audio, key=audio.get)
    name, rate = names[pt]
    if info and info.media == "video" and not cfg.include_video:
        return None, None, set(), flags, "video stream (from SDP)"
    codec = emodel.codec_for(name or "UNKNOWN", cfg.codecs)
    if name is None:
        flags.append("codec_assumed")
    elif codec.name == "UNKNOWN":
        flags.append("codec_assumed")
    if codec.approx:
        flags.append("codec_params_approximate")
    clock = rate or (codec.clock if name else None)
    if clock is None:
        clock = _estimate_clock(buf, set(audio))
        flags.append("clock_estimated")
        if clock is None:
            return None, None, set(), flags, "cannot determine RTP clock rate"
    if clock == 90000 and not cfg.include_video:
        return None, None, set(), flags, "90 kHz clock - looks like video"
    return codec, clock, set(audio), flags, None


def _estimate_clock(buf, pts):
    ratios = []
    for i in range(1, len(buf.seq)):
        if buf.pt[i] in pts and buf.pt[i - 1] in pts and ((buf.seq[i] - buf.seq[i - 1]) & 0xFFFF) == 1:
            da = (buf.ts[i] - buf.ts[i - 1]) / 1e9
            dts = (buf.rts[i] - buf.rts[i - 1]) & 0xFFFFFFFF
            if 0.005 < da < 0.2 and 0 < dts < 100000:
                ratios.append(dts / da)
        if len(ratios) >= 400:
            break
    if len(ratios) < 10:
        return None
    est = statistics.median(ratios)
    return min((8000, 12000, 16000, 24000, 32000, 44100, 48000, 90000), key=lambda c: abs(c - est))


def _runs(lossmap):
    return [m.end() - m.start() for m in re.finditer(rb"\x01+", bytes(lossmap))]


def _burst_ratio(runs, expected, lost):
    if not runs or lost == 0 or lost >= expected:
        return 1.0, 0.0
    mean_burst = sum(runs) / len(runs)
    p = lost / expected
    return max(1.0, mean_burst * (1 - p)), mean_burst   # observed / (1/(1-p))


def _iso(ts_ns, tz):
    if tz is None:      # machine-local zone, DST-correct
        return datetime.fromtimestamp(ts_ns / 1e9).astimezone().isoformat(timespec="milliseconds")
    return datetime.fromtimestamp(ts_ns / 1e9, tz).isoformat(timespec="milliseconds")


def analyze(scanner, cfg=None, tz=None):
    """-> (streams, skipped). `streams` is a list of dicts sorted by start
    time; `skipped` lists (flow, reason) for UDP flows that looked like RTP
    but were not scored."""
    cfg = cfg or RtpConfig()
    results, skipped = [], []
    for key, buf in scanner.streams.items():
        src, dst, sport, dport, ssrc = key
        flow = f"{_ip_str(src)}:{sport} -> {_ip_str(dst)}:{dport} ssrc={ssrc.hex()}"
        if len(buf.seq) < cfg.min_packets:
            skipped.append((flow, f"only {len(buf.seq)} packets (< min_packets={cfg.min_packets})"))
            continue
        info = scanner.media_info(key)
        codec, clock, audio_pts, flags, reason = _choose_codec(buf, info, cfg)
        if reason:
            skipped.append((flow, reason))
            continue
        segments = _split_segments(buf)
        # A real RTP stream has overwhelmingly in-order, small sequence steps.
        biggest = max(len(s[0]) for s in segments)
        if biggest < cfg.min_packets or biggest / len(buf.seq) < 0.8:
            skipped.append((flow, "sequence numbers are not RTP-like (probably not RTP)"))
            continue
        for n, (idxs, exts) in enumerate(segments, 1):
            if len(idxs) < cfg.min_packets:
                continue
            res = _analyze_segment(buf, idxs, exts, codec, clock, audio_pts, info, cfg, tz)
            res.update({
                "src_ip": _ip_str(src), "dst_ip": _ip_str(dst), "src_port": sport, "dst_port": dport,
                "ssrc": ssrc.hex(), "segment": n if len(segments) > 1 else 1,
                "call_id": info.call_id if info else "",
                "flags": sorted(set(flags + (["sequence_discontinuity"] if len(segments) > 1 else []))),
            })
            results.append(res)
    results.sort(key=lambda r: r["start_ns"])
    return results, skipped


def _analyze_segment(buf, idxs, exts, codec, clock, audio_pts, info, cfg, tz):
    base = min(exts)
    expected = max(exts) - base + 1
    seen = bytearray(expected)
    late = bytearray(expected)

    # packetisation time from consecutive audio packets' RTP timestamps
    steps = []
    for k in range(1, min(len(idxs), 600)):
        a, b = idxs[k - 1], idxs[k]
        if exts[k] - exts[k - 1] == 1 and buf.pt[a] in audio_pts and buf.pt[b] in audio_pts:
            dts = (buf.rts[b] - buf.rts[a]) & 0xFFFFFFFF
            if 0 < dts < clock:
                steps.append(dts / clock * 1000)
    ptime = statistics.median(steps) if steps else (info.ptime if info and info.ptime else 20.0)
    if not 5 <= ptime <= 200:
        ptime = 20.0
    window = max(10, round(cfg.interval_s * 1000 / ptime))
    jb = cfg.jitter_buffer_ms / 1000.0

    recv = dups = reordered = 0
    max_ext = None
    prev = None
    jitter = 0.0
    jmax = 0.0
    jvals = array("f")
    jsum, jcnt = {}, {}
    win_first = {}
    transit_q = deque()
    n_audio = 0
    first_ts = last_ts = None
    a0 = rts0 = rts_ext = None
    payload_bytes = 0

    for i, ext in zip(idxs, exts):
        pos = ext - base
        if seen[pos]:
            dups += 1
            continue
        seen[pos] = 1
        recv += 1
        ts_ns = buf.ts[i]
        first_ts = ts_ns if first_ts is None else min(first_ts, ts_ns)
        last_ts = ts_ns if last_ts is None else max(last_ts, ts_ns)
        if max_ext is not None and ext < max_ext:
            reordered += 1
        max_ext = ext if max_ext is None else max(max_ext, ext)
        w = pos // window
        if w not in win_first or ts_ns < win_first[w]:
            win_first[w] = ts_ns
        if buf.pt[i] not in audio_pts:
            continue
        payload_bytes += buf.plen[i]
        a = ts_ns / 1e9
        rts = buf.rts[i]
        if prev is None:
            a0, rts0, rts_ext = a, rts, rts
        else:
            dts = (rts - prev[1]) & 0xFFFFFFFF
            if dts >= 0x80000000:
                dts -= 0x100000000
            rts_ext += dts
            if abs(dts / clock) < 5:
                d = (a - prev[0]) - dts / clock
                jitter += (abs(d) - jitter) / 16
        prev = (a, rts)
        transit = (a - a0) - (rts_ext - rts0) / clock
        n_audio += 1
        while transit_q and transit_q[-1][1] >= transit:
            transit_q.pop()
        transit_q.append((n_audio, transit))
        while transit_q[0][0] <= n_audio - 500:
            transit_q.popleft()
        if jb > 0 and transit - transit_q[0][1] > jb:
            late[pos] = 1
        jmax = max(jmax, jitter)
        jvals.append(jitter)
        jsum[w] = jsum.get(w, 0.0) + jitter
        jcnt[w] = jcnt.get(w, 0) + 1

    lossmap = bytearray(0 if (s and not l) else 1 for s, l in zip(seen, late))
    lost_net = expected - recv
    late_n = sum(1 for s, l in zip(seen, late) if s and l)
    eff_lost = lost_net + late_n
    loss_pct = 100.0 * lost_net / expected
    eff_pct = 100.0 * eff_lost / expected
    burst_r, mean_burst = _burst_ratio(_runs(lossmap), expected, eff_lost)

    jb_ms = cfg.jitter_buffer_ms if cfg.jitter_buffer_ms > 0 else 40.0
    ta = (cfg.assumed_network_delay_ms + cfg.assumed_endpoint_delay_ms
          + codec.algo_delay_ms + ptime + jb_ms)
    r, mos = emodel.score(codec, eff_pct, burst_r, ta)

    # per-interval scores
    starts = list(range(0, expected, window))
    if len(starts) > 1 and expected - starts[-1] < window / 2:
        starts.pop()
    intervals = []
    for k, s in enumerate(starts):
        e = starts[k + 1] if k + 1 < len(starts) else expected
        seg = lossmap[s:e]
        w_exp, w_lost = e - s, seg.count(1)
        w_runs = _runs(seg)
        w_br, _ = _burst_ratio(w_runs, w_exp, w_lost)
        wj = [jsum[x] / jcnt[x] for x in range(s // window, (e - 1) // window + 1) if jcnt.get(x)]
        wr, wm = emodel.score(codec, 100.0 * w_lost / w_exp, w_br, ta)
        t0 = win_first.get(s // window)
        if t0 is None:
            t0 = first_ts + int(s * ptime * 1e6)
        intervals.append({"start": _iso(t0, tz), "packets_expected": w_exp,
                          "loss_pct": round(100.0 * w_lost / w_exp, 2),
                          "jitter_ms": round(1000 * statistics.fmean(wj), 2) if wj else None,
                          "r_factor": round(wr, 1), "mos": round(wm, 2)})
    worst = min(intervals, key=lambda x: x["mos"])
    below = sum(1 for x in intervals if x["mos"] < cfg.poor_mos)
    duration = (last_ts - first_ts) / 1e9
    return {
        "start_ns": first_ts, "start": _iso(first_ts, tz), "end": _iso(last_ts, tz),
        "duration_s": round(duration, 2),
        "codec": codec.name, "clock_hz": clock, "ptime_ms": round(ptime, 1),
        "packets": recv, "packets_expected": expected, "lost": lost_net,
        "loss_pct": round(loss_pct, 3), "late": late_n, "late_pct": round(100.0 * late_n / expected, 3),
        "effective_loss_pct": round(eff_pct, 3),
        "duplicates": dups, "reordered": reordered,
        "mean_burst_len": round(mean_burst, 2), "burst_ratio": round(burst_r, 2),
        "jitter_mean_ms": round(1000 * (sum(jvals) / len(jvals)), 2) if jvals else 0.0,
        "jitter_p95_ms": round(1000 * sorted(jvals)[int(0.95 * (len(jvals) - 1))], 2) if jvals else 0.0,
        "jitter_max_ms": round(1000 * jmax, 2),
        "bitrate_kbps": round(payload_bytes * 8 / duration / 1000, 1) if duration > 0 else 0.0,
        "assumed_delay_ms": round(ta, 1),
        "r_factor": round(r, 1), "mos": round(mos, 2), "grade": emodel.grade(r),
        "worst_interval_mos": worst["mos"], "worst_interval_start": worst["start"],
        "pct_intervals_poor": round(100.0 * below / len(intervals), 1),
        "intervals": intervals,
    }


# ---------------------------------------------------------------------------
# calls
# ---------------------------------------------------------------------------

def _overlap(a, b):
    lo = max(a["start_ns"], b["start_ns"])
    hi = min(a["start_ns"] + a["duration_s"] * 1e9, b["start_ns"] + b["duration_s"] * 1e9)
    return hi - lo


def pair_calls(streams):
    """Join the two directions of each call. Streams between the same two
    endpoints in opposite directions with overlapping time are one call; a
    stream with no partner is reported as a one-way-audio call."""
    def ends(s):
        return (s["src_ip"], s["src_port"]), (s["dst_ip"], s["dst_port"])

    unmatched = list(streams)
    calls = []
    while unmatched:
        s = unmatched.pop(0)
        a, b = ends(s)
        best, best_ov = None, 0
        for t in unmatched:
            if ends(t) == (b, a):
                ov = _overlap(s, t)
                if ov > best_ov:
                    best, best_ov = t, ov
        legs = [s]
        if best is not None:
            unmatched.remove(best)
            legs.append(best)
        worst = min(legs, key=lambda x: x["mos"])
        flags = sorted({f for leg in legs for f in leg["flags"]} | ({"one_way_audio"} if len(legs) == 1 else set()))
        calls.append({
            "start": min(l["start"] for l in legs), "start_ns": min(l["start_ns"] for l in legs),
            "duration_s": max(l["duration_s"] for l in legs),
            "endpoint_a": f"{a[0]}:{a[1]}", "endpoint_b": f"{b[0]}:{b[1]}",
            "call_id": next((l["call_id"] for l in legs if l["call_id"]), ""),
            "codec": legs[0]["codec"],
            "mos": worst["mos"], "r_factor": worst["r_factor"], "grade": worst["grade"],
            "worst_direction": f"{worst['src_ip']}:{worst['src_port']} -> {worst['dst_ip']}:{worst['dst_port']}",
            "legs": legs, "flags": flags,
        })
    calls.sort(key=lambda c: c["start_ns"])
    return calls

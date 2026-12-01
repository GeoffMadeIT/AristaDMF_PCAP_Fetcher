"""Output: console text, JSON and CSV."""

import csv
import json
from collections import Counter

STREAM_COLUMNS = [
    "start", "end", "duration_s", "src_ip", "src_port", "dst_ip", "dst_port", "ssrc", "call_id",
    "codec", "ptime_ms", "packets", "packets_expected", "lost", "loss_pct", "late", "late_pct",
    "effective_loss_pct", "duplicates", "reordered", "burst_ratio", "jitter_mean_ms",
    "jitter_p95_ms", "jitter_max_ms", "bitrate_kbps", "assumed_delay_ms", "r_factor", "mos",
    "grade", "worst_interval_mos", "worst_interval_start", "pct_intervals_poor", "flags",
]
CALL_COLUMNS = ["start", "duration_s", "endpoint_a", "endpoint_b", "call_id", "codec", "mos",
                "r_factor", "grade", "worst_direction", "flags"]


def summarize(calls, streams, skipped, scanner):
    moses = [c["mos"] for c in calls]
    return {
        "udp_packets": scanner.udp_packets,
        "rtcp_packets": scanner.rtcp_packets,
        "rtp_streams_scored": len(streams),
        "calls": len(calls),
        "one_way_audio_calls": sum(1 for c in calls if "one_way_audio" in c["flags"]),
        "flows_skipped": len(skipped),
        "mos_min": min(moses) if moses else None,
        "mos_mean": round(sum(moses) / len(moses), 2) if moses else None,
        "grades": dict(Counter(c["grade"] for c in calls)),
    }


def write_json(path, summary, calls, skipped, extra=None):
    payload = {"summary": summary, "calls": calls,
               "skipped_flows": [{"flow": f, "reason": r} for f, r in skipped]}
    if extra:
        payload.update(extra)
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2, default=str)


def _flat(row, columns):
    out = {}
    for c in columns:
        v = row.get(c, "")
        out[c] = ";".join(v) if isinstance(v, list) else v
    return out


def write_streams_csv(path, streams):
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, STREAM_COLUMNS)
        w.writeheader()
        for s in streams:
            w.writerow(_flat(s, STREAM_COLUMNS))


def write_calls_csv(path, calls):
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, CALL_COLUMNS)
        w.writeheader()
        for c in calls:
            w.writerow(_flat(c, CALL_COLUMNS))


def format_text(summary, calls, skipped, top=25):
    lines = []
    lines.append(f"UDP packets decoded: {summary['udp_packets']}   RTCP: {summary['rtcp_packets']}")
    lines.append(f"RTP streams scored: {summary['rtp_streams_scored']}   calls: {summary['calls']}   "
                 f"one-way-audio: {summary['one_way_audio_calls']}   flows skipped: {summary['flows_skipped']}")
    if summary["calls"]:
        grades = "  ".join(f"{g}={n}" for g, n in sorted(summary["grades"].items()))
        lines.append(f"MOS min {summary['mos_min']}  mean {summary['mos_mean']}   {grades}")
        lines.append("")
        lines.append(f"{'start':<24} {'dur(s)':>7} {'codec':<7} {'loss%':>6} {'late%':>6} {'jit(ms)':>7} "
                     f"{'MOS':>5} {'R':>5} {'grade':<9} endpoints")
        shown = sorted(calls, key=lambda c: c["mos"])[:top]
        for c in shown:
            legs = c["legs"]
            loss = max(l["effective_loss_pct"] for l in legs)
            late = max(l["late_pct"] for l in legs)
            jit = max(l["jitter_mean_ms"] for l in legs)
            flags = f"  [{','.join(c['flags'])}]" if c["flags"] else ""
            lines.append(f"{c['start'][:23]:<24} {c['duration_s']:>7.1f} {c['codec']:<7} {loss:>6.2f} "
                         f"{late:>6.2f} {jit:>7.2f} {c['mos']:>5.2f} {c['r_factor']:>5.1f} {c['grade']:<9} "
                         f"{c['endpoint_a']} <-> {c['endpoint_b']}{flags}")
        if len(calls) > top:
            lines.append(f"... {len(calls) - top} more call(s) in the reports (showing the {top} worst)")
    else:
        lines.append("No RTP calls found.")
    if skipped:
        lines.append("")
        lines.append(f"Skipped {len(skipped)} flow(s):")
        for flow, reason in skipped[:10]:
            lines.append(f"  {flow}: {reason}")
        if len(skipped) > 10:
            lines.append(f"  ... {len(skipped) - 10} more (see report.json)")
    return "\n".join(lines)

"""Command line: plan | check | capture | score | run"""

import argparse
import getpass
import logging
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone

from . import report as rpt
from .client import DMFClient, DMFError
from .config import ConfigError, Job, QuerySpec, load_job
from .fetch import Fetcher, write_manifest
from .ipgroups import GroupError
from .pcapio import iter_packets, merge_pcaps
from .queries import plan_queries
from .rtp import RtpScanner, analyze, pair_calls
from .time_windows import WindowError, ingest_yaml_windows, parse_timestamp_value
from .windows import resolve_all

log = logging.getLogger("dmfcap")


class UsageError(Exception):
    pass


# --------------------------------------------------------------------------
# shared setup
# --------------------------------------------------------------------------

def _add_job_args(p):
    p.add_argument("-c", "--config", required=True, help="job YAML file")
    p.add_argument("--windows", help="YAML file with time_windows (use - for stdin); overrides the job file's")
    p.add_argument("--anchor", help="analysis anchor time, local wall clock ISO 8601 (default: now)")
    p.add_argument("--src", action="append", help="source group/IP (repeatable); replaces the job's queries")
    p.add_argument("--dst", action="append", help="destination group/IP (repeatable)")
    p.add_argument("--one-way", action="store_true", help="with --src/--dst: do not also query the reverse direction")
    p.add_argument("--skip-invalid", action="store_true", help="ignore invalid window entries instead of aborting")
    p.add_argument("--hosts", nargs="+", help="recorder node host(s); overrides the job file")
    p.add_argument("--insecure", action="store_true", help="do not verify the recorder TLS certificate")


def build_parser():
    ap = argparse.ArgumentParser(prog="dmfcap", description=__doc__)
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("plan", help="show resolved windows and the requests that would be sent")
    _add_job_args(p)
    p.add_argument("--show", type=int, default=5, help="how many query strings to print")

    p = sub.add_parser("check", help="test connectivity, credentials and the absolute-time query format")
    _add_job_args(p)

    for name, help_ in (("capture", "pull and merge packet captures"),
                        ("run", "capture, merge and score RTP call quality")):
        p = sub.add_parser(name, help=help_)
        _add_job_args(p)
        p.add_argument("-o", "--out", help="output directory (default ./dmf_out/<timestamp>)")
        p.add_argument("--keep-raw", action="store_true", help="keep per-request pcaps after merging")
        p.add_argument("--no-dedup", action="store_true", help="keep identical duplicate packets")
        p.add_argument("--allow-partial", action="store_true", help="continue even if some requests failed")
        p.add_argument("--max-requests", type=int, default=2000, help="refuse to run more requests than this")
        if name == "run":
            p.add_argument("--top", type=int, default=25)

    p = sub.add_parser("score", help="score RTP quality in existing pcap file(s)")
    p.add_argument("pcaps", nargs="+")
    p.add_argument("-c", "--config", help="job YAML (for rtp: settings and timezone)")
    p.add_argument("-o", "--out", help="output directory (default ./dmf_out/<timestamp>)")
    p.add_argument("--top", type=int, default=25)
    return ap


def _tz(job):
    if job is None or not job.timezone or job.timezone == "local":
        return None
    from zoneinfo import ZoneInfo
    return ZoneInfo(job.timezone)


def _anchor(args, job):
    if args.anchor:
        return parse_timestamp_value(args.anchor, "--anchor")
    tz = _tz(job)
    return (datetime.now(tz) if tz else datetime.now()).replace(tzinfo=None, microsecond=0)


def _load_windows(args, job):
    if args.windows:
        text = sys.stdin.read() if args.windows == "-" else open(args.windows).read()
    else:
        text = job.text
    rep = ingest_yaml_windows(text, [], mode="replace")
    if not rep.ok:
        raise UsageError(rep.fatal_error)
    for note in rep.notes:
        log.warning("window note: %s", note)
    for w in rep.duplicates:
        log.info("duplicate window ignored: %s", w)
    if rep.invalid:
        for desc, msg in rep.invalid:
            log.error("invalid window %s: %s", desc, msg)
        if not args.skip_invalid:
            raise UsageError("invalid window definition(s); fix them or pass --skip-invalid")
    if not rep.windows:
        raise UsageError("no usable time windows")
    return rep.windows


def _prepare(args):
    job = load_job(args.config)
    if args.hosts:
        job.recorder.hosts = args.hosts
    if args.insecure:
        job.recorder.verify = False
    if args.src or args.dst:
        job.queries = [QuerySpec("cli", tuple(args.src or ()), tuple(args.dst or ()),
                                 bidirectional=not args.one_way)]
    if not job.queries:
        raise UsageError("no queries: define 'queries:' in the job file or pass --src/--dst")
    windows = _load_windows(args, job)
    anchor = _anchor(args, job)
    intervals, problems = resolve_all(windows, anchor, timedelta(hours=job.before_lookback_hours))
    for w, msg in problems:
        log.error("window %s: %s", w, msg)
    if problems and not args.skip_invalid:
        raise UsageError("window(s) could not be resolved; fix them or pass --skip-invalid")
    if not intervals:
        raise UsageError("no time windows resolved")
    queries = plan_queries(job.queries, job.groups, intervals, job.timezone, job.chunking, job.time_style)
    return job, anchor, intervals, queries


def _clients(job):
    rec = job.recorder
    if not rec.hosts:
        raise UsageError("no recorder hosts: set recorder.hosts in the job file or pass --hosts")
    user, password, token = rec.credentials()
    if not token and not user:
        if sys.stdin.isatty():
            user = input(f"DMF username (or set {rec.user_env}/{rec.token_env}): ")
        if not user:
            raise UsageError(f"no credentials: set {rec.user_env} and {rec.password_env}, or {rec.token_env}")
    if user and not token and password is None:
        password = getpass.getpass("DMF password: ") if sys.stdin.isatty() else ""
    return [DMFClient(h, rec.port, rec.scheme, user, password, token, rec.verify, rec.connect_timeout,
                      rec.read_timeout, rec.retries, rec.limit_packets, rec.limit_bytes)
            for h in rec.hosts]


def _outdir(args):
    out = args.out or os.path.join("dmf_out", datetime.now().strftime("%Y%m%d-%H%M%S"))
    os.makedirs(out, exist_ok=True)
    return out


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def cmd_plan(args):
    job, anchor, intervals, queries = _prepare(args)
    print(f"Anchor time: {anchor.isoformat()} (timezone: {job.timezone or 'machine local'})")
    print("Resolved windows (merged):")
    for iv in intervals:
        print(f"  {iv.start.isoformat()} -> {iv.end.isoformat()}  ({iv.seconds / 60:.0f} min)")
    print("IP groups:")
    for line in job.groups.describe():
        print("  " + line)
    print(f"{len(queries)} request(s) per recorder x {len(job.recorder.hosts) or 1} recorder(s)")
    for q in queries[:args.show]:
        print(f"  [{q.spec_name}/{q.direction}] {q.text}")
    if len(queries) > args.show:
        print(f"  ... {len(queries) - args.show} more")
    return 0


def cmd_check(args):
    job, anchor, intervals, queries = _prepare(args)
    clients = _clients(job)
    rc = 0
    for c in clients:
        try:
            status, body = c.ready()
            print(f"{c.host}: /ready -> HTTP {status} {body[:80]}")
        except DMFError as exc:
            print(f"{c.host}: UNREACHABLE: {exc}")
            rc = 1
            continue
        # One real query with the SAME time syntax the job will use, limited to a single packet.
        probe = queries[0]
        c.limit_packets = 1
        with tempfile.TemporaryDirectory() as tmp:
            try:
                dl = c.query_packet(probe.text, os.path.join(tmp, "probe.pcap"))
                print(f"{c.host}: probe query accepted ({'no packets' if dl.empty else str(dl.bytes) + ' bytes'}): {probe.text[:160]}")
            except DMFError as exc:
                print(f"{c.host}: probe query FAILED: {exc}\n  query: {probe.text[:300]}")
                print("  If the time syntax is rejected, set time_style: relative in the job file.")
                rc = 1
    return rc


def _capture(args):
    job, anchor, intervals, queries = _prepare(args)
    if len(queries) * max(1, len(job.recorder.hosts)) > args.max_requests:
        raise UsageError(f"{len(queries)} requests exceeds --max-requests {args.max_requests}; "
                         f"narrow the windows/groups or raise the limit")
    out = _outdir(args)
    clients = _clients(job)
    raw = os.path.join(out, "raw")
    fetcher = Fetcher(clients, raw, job.recorder.concurrency, job.recorder.min_slice_seconds,
                      job.recorder.limit_packets)
    result = fetcher.run(queries)
    write_manifest(result, os.path.join(out, "manifest.json"))
    merged = os.path.join(out, "merged.pcap")
    stats = None
    if result.files:
        stats = merge_pcaps(result.files, merged, dedup=not args.no_dedup)
        print(f"Merged {stats.inputs} file(s): {stats.packets_in} packets in, "
              f"{stats.duplicates_removed} duplicate(s) removed, {stats.packets_out} written -> {merged}")
        for f in stats.truncated_files:
            log.warning("truncated download: %s", f)
        for f, why in stats.unreadable_files:
            log.error("unreadable capture %s: %s", f, why)
        if stats.out_of_order_written:
            log.warning("%d packet(s) were out of order beyond the reorder window", stats.out_of_order_written)
    else:
        print("The recorder returned no packets for these windows/groups.")
    if result.failures:
        print(f"{len(result.failures)} request(s) FAILED (see manifest.json) - the capture is incomplete.")
    if not args.keep_raw and not result.failures and not (stats and (stats.unreadable_files or stats.truncated_files)):
        shutil.rmtree(raw, ignore_errors=True)
    return out, merged, stats, result


def cmd_capture(args):
    out, merged, stats, result = _capture(args)
    if result.failures and not args.allow_partial:
        return 3
    return 0 if stats and stats.packets_out else 4


def _score_file(path, job, out, top):
    cfg = job.rtp if job else None
    tz = _tz(job)
    scanner = RtpScanner()
    stats = {}
    for ts, lt, _orig, data in iter_packets(path, stats):
        scanner.feed(ts, lt, data)
    if stats.get("truncated"):
        log.warning("%s ends mid-packet; the last packet was ignored", path)
    streams, skipped = analyze(scanner, cfg, tz)
    calls = pair_calls(streams)
    summary = rpt.summarize(calls, streams, skipped, scanner)
    rpt.write_json(os.path.join(out, "report.json"), summary, calls, skipped)
    rpt.write_calls_csv(os.path.join(out, "calls.csv"), calls)
    rpt.write_streams_csv(os.path.join(out, "streams.csv"), streams)
    print(rpt.format_text(summary, calls, skipped, top))
    print(f"\nReports: {out}/report.json, calls.csv, streams.csv")
    return summary


def cmd_run(args):
    out, merged, stats, result = _capture(args)
    if result.failures and not args.allow_partial:
        print("Not scoring an incomplete capture (use --allow-partial to score anyway).")
        return 3
    if not stats or not stats.packets_out:
        return 4
    job = load_job(args.config)
    print()
    _score_file(merged, job, out, args.top)
    return 0


def cmd_score(args):
    job = load_job(args.config) if args.config else None
    out = _outdir(args)
    path = args.pcaps[0]
    if len(args.pcaps) > 1:
        path = os.path.join(out, "merged.pcap")
        stats = merge_pcaps(args.pcaps, path)
        print(f"Merged {stats.inputs} file(s) -> {stats.packets_out} packets "
              f"({stats.duplicates_removed} duplicates removed)")
    _score_file(path, job, out, args.top)
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    handler = {"plan": cmd_plan, "check": cmd_check, "capture": cmd_capture,
               "run": cmd_run, "score": cmd_score}[args.cmd]
    try:
        return handler(args)
    except (UsageError, ConfigError, GroupError, WindowError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except DMFError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

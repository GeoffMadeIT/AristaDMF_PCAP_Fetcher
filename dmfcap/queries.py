"""Builds Stenographer query strings for the DMF Recorder Node and breaks them
into as many requests as needed.

A QuerySpec says WHAT to fetch (source group(s), destination group(s),
protocol). Planning combines it with time intervals and splits it:

  * by TIME     - long intervals are cut into slices of at most
                  max_slice_minutes;
  * by ADDRESS  - each side's networks are cut into chunks of at most
                  max_terms_per_side terms, and the query string is kept under
                  max_query_chars; every (src chunk x dst chunk) pair is its
                  own request.

The chunks are disjoint, so the union of all responses is exactly what one
giant query would have returned. A request that later fails or hits a
response limit can be halved again with PlannedQuery.split().
"""

import math
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from itertools import product

from .ipgroups import IPGroups


@dataclass(frozen=True)
class QuerySpec:
    name: str
    src: tuple = ()          # group names / literals; empty = any source
    dst: tuple = ()          # empty = any destination
    bidirectional: bool = True
    protocol: str = "udp"    # "udp", "tcp", "any" or "" (no protocol clause)
    extra: str = ""          # raw Stenographer text AND-ed in, e.g. "outer vlan 100"


@dataclass(frozen=True)
class Chunking:
    max_terms_per_side: int = 16
    max_query_chars: int = 3000
    max_slice_minutes: int = 60


@dataclass(frozen=True)
class PlannedQuery:
    spec_name: str
    direction: str                 # "fwd" or "rev"
    start_utc: datetime
    end_utc: datetime
    src_terms: tuple               # ("src host 1.2.3.4", "src net 10.0.0.0/24")
    dst_terms: tuple
    protocol: str = "udp"
    extra: str = ""
    time_style: str = "rfc3339"    # or "relative"
    now_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def text(self):
        parts = [_time_clause(self.start_utc, self.end_utc, self.time_style, self.now_utc)]
        if self.protocol and self.protocol != "any":
            parts.append(self.protocol)
        if self.src_terms:
            parts.append(_or_group(self.src_terms))
        if self.dst_terms:
            parts.append(_or_group(self.dst_terms))
        if self.extra:
            parts.append(f"({self.extra})")
        return " and ".join(parts)

    def split(self, min_slice_s=60):
        """Halve this query: by time if each half would still be at least
        min_slice_s long, otherwise by address terms. Returns (a, b) or None
        if it cannot be split any further."""
        span = (self.end_utc - self.start_utc).total_seconds()
        if span / 2 >= min_slice_s:
            mid = self.start_utc + timedelta(seconds=span / 2)
            mid = mid.replace(microsecond=0) + timedelta(seconds=1 if mid.microsecond else 0)
            if self.start_utc < mid < self.end_utc:
                return (replace(self, end_utc=mid), replace(self, start_utc=mid))
        for attr in ("src_terms", "dst_terms"):
            terms = getattr(self, attr)
            if len(terms) > 1:
                half = len(terms) // 2
                return (replace(self, **{attr: terms[:half]}),
                        replace(self, **{attr: terms[half:]}))
        return None


# --------------------------------------------------------------------------
# string building
# --------------------------------------------------------------------------

def net_term(side, net):
    if net.num_addresses == 1:
        return f"{side} host {net.network_address}"
    return f"{side} net {net.network_address}/{net.prefixlen}"


def _or_group(terms):
    return terms[0] if len(terms) == 1 else "(" + " or ".join(terms) + ")"


def _rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time_clause(start, end, style, now):
    if style == "rfc3339":
        return f"(after {_rfc3339(start)} and before {_rfc3339(end)})"
    if style == "relative":
        # Whole minutes; start rounds outward (earlier), end rounds inward.
        start_m = max(1, math.ceil((now - start).total_seconds() / 60))
        clause = f"after {start_m}m ago"
        end_m = math.floor((now - end).total_seconds() / 60)
        if end_m > 0:
            clause += f" and before {end_m}m ago"
        return f"({clause})"
    raise ValueError(f"unknown time_style {style!r} (use 'rfc3339' or 'relative')")


def _chunk_terms(terms, max_terms, max_chars):
    chunks, current, size = [], [], 0
    for term in terms:
        cost = len(term) + 4  # " or "
        if current and (len(current) >= max_terms or size + cost > max_chars):
            chunks.append(tuple(current))
            current, size = [], 0
        current.append(term)
        size += cost
    if current:
        chunks.append(tuple(current))
    return chunks


def _local_to_utc(naive, tz):
    """Naive local wall clock -> aware UTC. tz is an IANA name, or None/'local'
    for the machine's own zone."""
    if tz in (None, "", "local"):
        return naive.astimezone(timezone.utc)
    from zoneinfo import ZoneInfo
    return naive.replace(tzinfo=ZoneInfo(tz)).astimezone(timezone.utc)


# --------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------

def plan_queries(specs, groups: IPGroups, intervals, tz=None, chunking=Chunking(),
                 time_style="rfc3339", now_utc=None):
    """specs x intervals -> list of PlannedQuery (identical ones collapsed)."""
    now_utc = now_utc or datetime.now(timezone.utc)
    slices = []
    for iv in intervals:
        start, end = _local_to_utc(iv.start, tz), _local_to_utc(iv.end, tz)
        step = timedelta(minutes=chunking.max_slice_minutes) if chunking.max_slice_minutes > 0 else None
        cur = start
        while cur < end:
            nxt = min(end, cur + step) if step else end
            slices.append((cur, nxt))
            cur = nxt

    planned, seen = [], set()
    for spec in specs:
        src_nets = groups.resolve(list(spec.src)) if spec.src else []
        dst_nets = groups.resolve(list(spec.dst)) if spec.dst else []
        if spec.src and not src_nets or spec.dst and not dst_nets:
            raise ValueError(f"query {spec.name!r}: a group resolved to no addresses")
        orientations = [("fwd", src_nets, dst_nets)]
        if spec.bidirectional and (src_nets or dst_nets):
            orientations.append(("rev", dst_nets, src_nets))
        for direction, a_nets, b_nets in orientations:
            a_terms = [net_term("src", n) for n in a_nets]
            b_terms = [net_term("dst", n) for n in b_nets]
            for s, e in slices:
                overhead = len(_time_clause(s, e, time_style, now_utc)) + len(spec.protocol) + len(spec.extra) + 40
                budget = max(60, (chunking.max_query_chars - overhead) // 2)
                a_chunks = _chunk_terms(a_terms, chunking.max_terms_per_side, budget) or [()]
                b_chunks = _chunk_terms(b_terms, chunking.max_terms_per_side, budget) or [()]
                for ac, bc in product(a_chunks, b_chunks):
                    q = PlannedQuery(spec.name, direction, s, e, ac, bc, spec.protocol,
                                     spec.extra, time_style, now_utc)
                    if len(q.text) > chunking.max_query_chars:
                        raise ValueError(
                            f"query {spec.name!r}: one request is {len(q.text)} chars, over "
                            f"max_query_chars={chunking.max_query_chars}; lower max_terms_per_side "
                            f"or raise max_query_chars")
                    if q.text not in seen:
                        seen.add(q.text)
                        planned.append(q)
    return planned

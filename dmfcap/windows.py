"""Turns canonical windows (from time_windows.normalize_window) into concrete
[start, end) wall-clock intervals and merges overlaps.

All datetimes here are NAIVE local wall-clock values, matching the contract
in time_windows.py. Conversion to UTC for the recorder happens in queries.py.
"""

from dataclasses import dataclass
from datetime import datetime, time, timedelta

from .time_windows import WindowError


@dataclass(frozen=True)
class Interval:
    start: datetime
    end: datetime

    @property
    def seconds(self):
        return (self.end - self.start).total_seconds()


def resolve_window(window, anchor, before_lookback=timedelta(hours=24)):
    """One canonical window -> Interval.

    * before:   [timestamp - before_lookback, timestamp)   (open-ended in the
                spec, but an unbounded recorder query is never wanted)
    * after:    [timestamp, anchor)
    * relative: [anchor - amount, anchor)
    * previous_business_day: the last Mon-Fri date before the anchor's date,
                00:00 to the following midnight
    * business_week: Monday 00:00 .. Saturday 00:00 (== Friday 23:59:59 +1s,
                so the final second is not lost); weeks_back=0 is capped at
                the anchor.
    """
    wtype = window["type"]
    if wtype == "between":
        return Interval(datetime.fromisoformat(window["start"]),
                        datetime.fromisoformat(window["end"]))
    if wtype == "before":
        ts = datetime.fromisoformat(window["timestamp"])
        return Interval(ts - before_lookback, ts)
    if wtype == "after":
        ts = datetime.fromisoformat(window["timestamp"])
        if ts >= anchor:
            raise WindowError(
                f"'after' {ts.isoformat()} is not before the anchor time {anchor.isoformat()}")
        return Interval(ts, anchor)
    if wtype == "relative":
        delta = (timedelta(hours=window["amount"]) if window["unit"] == "hours"
                 else timedelta(days=window["amount"]))
        return Interval(anchor - delta, anchor)
    if wtype == "previous_business_day":
        day = anchor.date() - timedelta(days=1)
        while day.weekday() >= 5:
            day -= timedelta(days=1)
        start = datetime.combine(day, time.min)
        return Interval(start, start + timedelta(days=1))
    if wtype == "business_week":
        monday = (anchor.date() - timedelta(days=anchor.weekday())
                  - timedelta(weeks=window["weeks_back"]))
        start = datetime.combine(monday, time.min)
        end = min(start + timedelta(days=5), anchor)
        if end <= start:
            raise WindowError("business_week resolves to an empty period (anchor is at the very start of the week)")
        return Interval(start, end)
    raise WindowError(f"cannot resolve window type {wtype!r}")


def merge_intervals(intervals):
    """Union of overlapping or touching intervals, sorted."""
    merged = []
    for iv in sorted(intervals, key=lambda i: (i.start, i.end)):
        if merged and iv.start <= merged[-1].end:
            if iv.end > merged[-1].end:
                merged[-1] = Interval(merged[-1].start, iv.end)
        else:
            merged.append(iv)
    return merged


def resolve_all(windows, anchor, before_lookback=timedelta(hours=24)):
    """Resolve + merge. Returns (merged_intervals, problems) where problems is
    a list of (window, message) for windows that could not be resolved."""
    resolved, problems = [], []
    for w in windows:
        try:
            resolved.append(resolve_window(w, anchor, before_lookback))
        except WindowError as exc:
            problems.append((w, str(exc)))
    return merge_intervals(resolved), problems

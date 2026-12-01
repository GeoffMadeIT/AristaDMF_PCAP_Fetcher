"""Runs planned queries against one or more recorder nodes in parallel,
splitting any request that fails or hits a response limit."""

import json
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .client import DMFQueryError, DMFTransientError
from .pcapio import count_packets

logger = logging.getLogger("dmfcap.fetch")


@dataclass
class FetchResult:
    files: list = field(default_factory=list)
    failures: list = field(default_factory=list)     # dicts: query, host, error
    manifest: list = field(default_factory=list)     # one dict per completed request
    splits: int = 0


class Fetcher:
    def __init__(self, clients, raw_dir, concurrency=3, min_slice_s=60,
                 limit_packets=0, max_depth=10):
        self.clients = clients
        self.raw_dir = raw_dir
        self.concurrency = max(1, concurrency)
        self.min_slice_s = min_slice_s
        self.limit_packets = limit_packets
        self.max_depth = max_depth
        self._lock = threading.Lock()
        self._done = 0
        self.result = FetchResult()
        os.makedirs(raw_dir, exist_ok=True)

    def run(self, queries):
        jobs = [(i, q, c) for i, q in enumerate(queries, 1) for c in self.clients]
        total = len(jobs)
        logger.info("%d request(s) across %d recorder(s), concurrency %d",
                    total, len(self.clients), self.concurrency)
        with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futures = [pool.submit(self._run_job, f"q{i:04d}_{c.host}", q, c, 0) for i, q, c in jobs]
            for fut in as_completed(futures):
                fut.result()
                with self._lock:
                    self._done += 1
                    logger.info("progress: %d/%d top-level requests finished", self._done, total)
        self.result.files.sort()
        return self.result

    def _record(self, **entry):
        with self._lock:
            self.result.manifest.append(entry)
            if entry.get("file"):
                self.result.files.append(entry["file"])

    def _fail(self, query, client, error):
        logger.error("FAILED %s on %s: %s", query.text[:120], client.host, error)
        with self._lock:
            self.result.failures.append({"query": query.text, "host": client.host, "error": str(error)})

    def _split_and_run(self, tag, query, client, depth, reason):
        halves = query.split(self.min_slice_s) if depth < self.max_depth else None
        if not halves:
            return False
        logger.info("splitting %s (%s)", tag, reason)
        with self._lock:
            self.result.splits += 1
        for suffix, half in zip("ab", halves):
            self._run_job(tag + suffix, half, client, depth + 1)
        return True

    def _run_job(self, tag, query, client, depth):
        path = os.path.join(self.raw_dir, tag + ".pcap")
        try:
            dl = client.query_packet(query.text, path)
        except DMFQueryError as exc:
            self._fail(query, client, exc)
            return
        except DMFTransientError as exc:
            if not self._split_and_run(tag, query, client, depth, f"error: {exc}"):
                self._fail(query, client, exc)
            return

        packets = None
        if self.limit_packets and not dl.empty:
            packets = count_packets(path)
            if packets >= self.limit_packets:
                if self._split_and_run(tag, query, client, depth, f"hit Steno-Limit-Packets={self.limit_packets}"):
                    os.remove(path)
                    return
                # A truncated capture would be scored as packet loss, so this is a
                # failure, not a warning.
                self._fail(query, client,
                           f"returned {packets} packets = Steno-Limit-Packets ({self.limit_packets}) and cannot be "
                           f"split further, so it may be truncated; raise recorder.limit_packets or lower "
                           f"recorder.min_slice_seconds")
        self._record(tag=tag, host=client.host, query=query.text, bytes=dl.bytes,
                     seconds=round(dl.seconds, 2), packets=packets,
                     file=None if dl.empty else path)
        logger.debug("%s: %d bytes in %.1fs", tag, dl.bytes, dl.seconds)


def write_manifest(result, path):
    with open(path, "w") as fh:
        json.dump({"requests": sorted(result.manifest, key=lambda e: e["tag"]),
                   "failures": result.failures, "splits": result.splits}, fh, indent=2)

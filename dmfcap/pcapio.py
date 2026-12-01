"""Minimal, dependency-free pcap / pcapng reader and writer, plus a streaming
time-ordered merge with de-duplication.

Records are tuples: (ts_ns, linktype, orig_len, data)
"""

import heapq
import struct
from dataclasses import dataclass, field

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),   # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),      # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_MAX_CAPLEN = 0x4000000


class PcapFormatError(ValueError):
    pass


def iter_packets(path, stats=None):
    """Yield (ts_ns, linktype, orig_len, data). If `stats` (a dict) is given,
    it gets stats["truncated"]=True when the file ends mid-record."""
    stats = stats if stats is not None else {}
    stats.setdefault("truncated", False)
    with open(path, "rb", buffering=1 << 20) as f:
        magic = f.read(4)
        if not magic:
            return
        if magic in _PCAP_MAGIC:
            yield from _iter_pcap(f, magic, stats)
        elif magic == _PCAPNG_SHB:
            yield from _iter_pcapng(f, stats)
        else:
            raise PcapFormatError(f"{path}: not a pcap/pcapng file (starts with {magic!r})")


def _iter_pcap(f, magic, stats):
    endian, mult = _PCAP_MAGIC[magic]
    head = f.read(20)
    if len(head) < 20:
        stats["truncated"] = True
        return
    _, _, _, _, _, network = struct.unpack(endian + "HHiIII", head)
    linktype = network & 0x0FFFFFFF
    rec = struct.Struct(endian + "IIII")
    read = f.read
    while True:
        hdr = read(16)
        if len(hdr) < 16:
            if hdr:
                stats["truncated"] = True
            return
        sec, frac, caplen, origlen = rec.unpack(hdr)
        if caplen > _MAX_CAPLEN:
            stats["truncated"] = True
            return
        data = read(caplen)
        if len(data) < caplen:
            stats["truncated"] = True
            return
        yield (sec * 1_000_000_000 + frac * mult, linktype, origlen, data)


def _iter_pcapng(f, stats):
    endian = "<"
    ifaces = []     # (linktype, units_per_second)
    first = True
    while True:
        if first:
            btype_raw = _PCAPNG_SHB
            first = False
        else:
            btype_raw = f.read(4)
            if len(btype_raw) < 4:
                if btype_raw:
                    stats["truncated"] = True
                return
        lenraw = f.read(4)
        if len(lenraw) < 4:
            stats["truncated"] = True
            return
        if btype_raw == _PCAPNG_SHB:
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            (blen,) = struct.unpack(endian + "I", lenraw)
            rest = f.read(max(0, blen - 12))
            if len(rest) < blen - 12:
                stats["truncated"] = True
                return
            ifaces = []
            continue
        (btype,) = struct.unpack(endian + "I", btype_raw)
        (blen,) = struct.unpack(endian + "I", lenraw)
        if blen < 12 or blen > _MAX_CAPLEN:
            stats["truncated"] = True
            return
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            stats["truncated"] = True
            return
        body = body[:-4]
        if btype == 1:      # Interface Description Block
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            upsec = 1_000_000
            pos = 8
            while pos + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, pos)
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[pos + 4]
                    upsec = (1 << (v & 0x7F)) if v & 0x80 else 10 ** v
                pos += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, upsec))
        elif btype == 6:    # Enhanced Packet Block
            if len(body) < 20:
                continue
            iface, tshi, tslo, caplen, origlen = struct.unpack_from(endian + "IIIII", body, 0)
            if iface >= len(ifaces):
                continue
            linktype, upsec = ifaces[iface]
            ts = ((tshi << 32) | tslo) * 1_000_000_000 // upsec
            yield (ts, linktype, origlen, body[20:20 + caplen])
        # Simple Packet Blocks carry no timestamp and are ignored.


def count_packets(path):
    return sum(1 for _ in iter_packets(path))


class PcapWriter:
    """Writes a nanosecond-resolution classic pcap."""

    def __init__(self, path, linktype=1, snaplen=262144):
        self.path = path
        self.linktype = linktype
        self._f = open(path, "wb", buffering=1 << 20)
        self._f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, snaplen, linktype))
        self._rec = struct.Struct("<IIII")
        self.count = 0

    def write(self, ts_ns, orig_len, data):
        sec, nsec = divmod(ts_ns, 1_000_000_000)
        self._f.write(self._rec.pack(sec, nsec, len(data), orig_len))
        self._f.write(data)
        self.count += 1

    def close(self):
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --------------------------------------------------------------------------
# merge
# --------------------------------------------------------------------------

@dataclass
class MergeStats:
    inputs: int = 0
    packets_in: int = 0
    packets_out: int = 0
    duplicates_removed: int = 0
    skipped_linktype: int = 0
    out_of_order_written: int = 0
    truncated_files: list = field(default_factory=list)
    unreadable_files: list = field(default_factory=list)
    first_ts_ns: int = 0
    last_ts_ns: int = 0
    linktype: int = 0


def _reordered(iterable, window):
    """Fixes mild disorder inside one input with a bounded priority queue."""
    heap, n = [], 0
    for rec in iterable:
        heapq.heappush(heap, (rec[0], n, rec))
        n += 1
        if len(heap) > window:
            yield heapq.heappop(heap)[2]
    while heap:
        yield heapq.heappop(heap)[2]


def merge_pcaps(inputs, out_path, dedup=True, reorder_window=2048):
    """Merge pcap/pcapng files into one time-ordered pcap.

    Memory use is bounded (reorder_window records per input). `dedup` removes
    packets with identical timestamp AND bytes - the overlap you get when the
    same packet is returned by two requests or two recorder nodes.
    Unreadable inputs are recorded in stats, not fatal."""
    stats = MergeStats()
    per_file_stats = {}

    def source(path):
        st = per_file_stats.setdefault(path, {})
        try:
            yield from _reordered(iter_packets(path, st), reorder_window)
        except (PcapFormatError, OSError, struct.error) as exc:
            stats.unreadable_files.append((str(path), str(exc)))

    sources = [source(p) for p in inputs]
    stats.inputs = len(sources)
    writer = None
    last_ts = None
    seen_at_ts = set()
    try:
        for rec in heapq.merge(*sources, key=lambda r: r[0]):
            stats.packets_in += 1
            ts, linktype, orig_len, data = rec
            if writer is None:
                stats.linktype = linktype
                writer = PcapWriter(out_path, linktype)
                stats.first_ts_ns = ts
            elif linktype != stats.linktype:
                stats.skipped_linktype += 1
                continue
            if dedup:
                if ts != last_ts:
                    seen_at_ts.clear()
                key = (len(data), hash(data))
                if key in seen_at_ts:
                    stats.duplicates_removed += 1
                    continue
                seen_at_ts.add(key)
            if last_ts is not None and ts < last_ts:
                stats.out_of_order_written += 1
            last_ts = ts
            writer.write(ts, orig_len, data)
            stats.packets_out += 1
        stats.last_ts_ns = last_ts or 0
    finally:
        if writer is not None:
            writer.close()
    stats.truncated_files = [str(p) for p, st in per_file_stats.items() if st.get("truncated")]
    return stats

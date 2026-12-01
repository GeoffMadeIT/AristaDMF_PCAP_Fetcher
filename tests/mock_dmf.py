"""A fake DMF Recorder Node: serves POST /query/packet from an in-memory packet
list by evaluating the Stenographer query text the tool generates. Supports
after/before (RFC3339), src/dst host, src/dst net, udp/tcp, and/or/parens, and
the Steno-Limit-Packets header. Failure injection is available for tests.
"""

import ipaddress
import io
import re
import struct
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dmfcap.pcapio import PcapWriter

_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_.:/\-]+")


def parse_query(text):
    tokens = _TOKEN.findall(text)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def eat():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def atom():
        t = eat()
        if t == "(":
            node = expr()
            assert eat() == ")"
            return node
        if t in ("after", "before"):
            dt = datetime.strptime(eat(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            ns = int(dt.timestamp()) * 1_000_000_000
            return ("after", ns) if t == "after" else ("before", ns)
        if t in ("src", "dst"):
            kind = eat()
            val = eat()
            if kind == "host":
                return (t, ipaddress.ip_network(val))
            if kind == "net":
                return (t, ipaddress.ip_network(val))
            raise ValueError(f"bad predicate {t} {kind}")
        if t in ("udp", "tcp"):
            return ("proto", 17 if t == "udp" else 6)
        raise ValueError(f"unsupported token {t!r}")

    def and_expr():
        node = atom()
        while peek() == "and":
            eat()
            node = ("and", node, atom())
        return node

    def expr():
        node = and_expr()
        while peek() == "or":
            eat()
            node = ("or", node, and_expr())
        return node

    tree = expr()
    if pos != len(tokens):
        raise ValueError("trailing tokens")
    return tree


def evaluate(node, pkt):
    ts, src, dst, proto = pkt["ts"], pkt["src"], pkt["dst"], pkt["proto"]
    kind = node[0]
    if kind == "and":
        return evaluate(node[1], pkt) and evaluate(node[2], pkt)
    if kind == "or":
        return evaluate(node[1], pkt) or evaluate(node[2], pkt)
    if kind == "after":
        return ts >= node[1]
    if kind == "before":
        return ts < node[1]
    if kind == "src":
        return src in node[1]
    if kind == "dst":
        return dst in node[1]
    if kind == "proto":
        return proto == node[1]
    raise ValueError(kind)


def index_packets(records):
    """records: [(ts_ns, frame_bytes)] -> list of dicts the evaluator needs."""
    out = []
    for ts, data in records:
        ip = data[14:] if data[12:14] == b"\x08\x00" else data[18:]
        out.append({"ts": ts, "src": ipaddress.ip_address(ip[12:16]), "dst": ipaddress.ip_address(ip[16:20]),
                    "proto": ip[9], "data": data})
    return out


class MockRecorder:
    def __init__(self, records, fail_first=0, token=None, user=None, password=None, big_span_fails_s=None):
        self.packets = index_packets(records)
        self.requests = []                 # query texts received
        self.fail_first = fail_first       # first N requests answer HTTP 503
        self.big_span_fails_s = big_span_fails_s   # requests spanning more than this many seconds -> 500
        self.token, self.user, self.password = token, user, password
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _auth_ok(self):
                if owner.token:
                    return self.headers.get("Cookie") == owner.token
                if owner.user:
                    import base64
                    return self.headers.get("Authorization") == "Basic " + base64.b64encode(
                        f"{owner.user}:{owner.password}".encode()).decode()
                return True

            def do_GET(self):
                if self.path == "/ready":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                if not self._auth_ok():
                    self.send_response(401)
                    self.end_headers()
                    return
                with owner._lock:
                    owner.requests.append(body)
                    n = len(owner.requests)
                if n <= owner.fail_first:
                    self.send_response(503)
                    self.end_headers()
                    return
                try:
                    tree = parse_query(body)
                except Exception as exc:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(f"bad query: {exc}".encode())
                    return
                if owner.big_span_fails_s:
                    m = re.findall(r"(?:after|before) (\d{4}-\d\d-\d\dT[\d:]+Z)", body)
                    if len(m) == 2:
                        a, b = (datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ") for x in m)
                        if abs((b - a).total_seconds()) > owner.big_span_fails_s:
                            self.send_response(500)
                            self.end_headers()
                            return
                limit = int(self.headers.get("Steno-Limit-Packets", 0) or 0)
                matches = [p for p in owner.packets if evaluate(tree, p)]
                if limit:
                    matches = matches[:limit]
                import tempfile, os
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    path = tmp.name
                with PcapWriter(path, 1) as w:
                    for p in matches:
                        w.write(p["ts"], len(p["data"]), p["data"])
                payload = open(path, "rb").read()
                os.remove(path)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

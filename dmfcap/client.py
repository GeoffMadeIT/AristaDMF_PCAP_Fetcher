"""HTTP client for the DMF Recorder Node REST API.

Documented endpoints used (Arista "DMF Recorder Node REST API"):
    GET  /ready          - health
    POST /query/packet   - body is a Stenographer query string; the response
                           is a pcap (application/vnd.tcpdump.pcap)
Auth is HTTP Basic (DMF Controller credentials) or an auth token sent in the
Cookie header. Optional request headers Steno-Limit-Packets / Steno-Limit-Bytes
cap the size of a response.
"""

import logging
import os
import threading
import time
from dataclasses import dataclass

import requests

logger = logging.getLogger("dmfcap.client")

_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
                b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


class DMFError(Exception):
    pass


class DMFQueryError(DMFError):
    """The recorder rejected the request (HTTP 4xx). Retrying will not help."""

    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status = status


class DMFTransientError(DMFError):
    """Timeouts, connection problems, 5xx. Retried; if it persists the caller
    may split the query into smaller pieces."""


@dataclass
class Download:
    path: str
    bytes: int
    seconds: float
    empty: bool


class DMFClient:
    def __init__(self, host, port=443, scheme="https", user=None, password=None,
                 token=None, verify=True, connect_timeout=15, read_timeout=600,
                 retries=3, limit_packets=0, limit_bytes=0):
        self.host, self.port, self.scheme = host, port, scheme
        self.base = f"{scheme}://{host}:{port}"
        self.user, self.password, self.token = user, password, token
        self.verify = verify
        self.timeout = (connect_timeout, read_timeout)
        self.retries = retries
        self.limit_packets, self.limit_bytes = limit_packets, limit_bytes
        self._local = threading.local()

    def __repr__(self):  # never include credentials
        return f"DMFClient({self.base})"

    def _session(self):
        s = getattr(self._local, "session", None)
        if s is None:
            s = requests.Session()
            s.verify = self.verify
            if self.token:
                s.headers["Cookie"] = self.token
            elif self.user:
                s.auth = (self.user, self.password or "")
            self._local.session = s
        return s

    def ready(self):
        try:
            r = self._session().get(self.base + "/ready", timeout=self.timeout)
        except requests.RequestException as exc:
            raise DMFTransientError(f"{self.host}: {exc.__class__.__name__}: {exc}") from None
        return r.status_code, r.text.strip()

    def query_packet(self, query_text, dest_path):
        """POST the query and stream the pcap to dest_path. Returns Download."""
        headers = {"Content-Type": "text/plain"}
        if self.limit_packets:
            headers["Steno-Limit-Packets"] = str(self.limit_packets)
        if self.limit_bytes:
            headers["Steno-Limit-Bytes"] = str(self.limit_bytes)
        last_error = None
        for attempt in range(1, self.retries + 2):
            started = time.monotonic()
            part = dest_path + ".part"
            try:
                with self._session().post(self.base + "/query/packet", data=query_text.encode(),
                                          headers=headers, timeout=self.timeout, stream=True) as r:
                    if r.status_code == 200:
                        size = 0
                        with open(part, "wb") as out:
                            for chunk in r.iter_content(1 << 20):
                                out.write(chunk)
                                size += len(chunk)
                        if size:
                            with open(part, "rb") as fh:
                                head = fh.read(200)
                            if head[:4] not in _PCAP_MAGICS:
                                os.remove(part)
                                raise DMFQueryError(200, f"response is not a pcap: {head.decode('latin-1', 'replace')!r}")
                        if size == 0:
                            os.remove(part)
                            return Download(dest_path, 0, time.monotonic() - started, True)
                        os.replace(part, dest_path)
                        return Download(dest_path, size, time.monotonic() - started, False)
                    body = r.text
                    if 400 <= r.status_code < 500 and r.status_code != 408:
                        raise DMFQueryError(r.status_code, body)
                    last_error = f"HTTP {r.status_code}: {body[:200]}"
            except requests.RequestException as exc:
                last_error = f"{exc.__class__.__name__}: {exc}"
            finally:
                if os.path.exists(part):
                    os.remove(part)
            if attempt <= self.retries:
                delay = min(30, 2 ** attempt)
                logger.warning("%s: attempt %d failed (%s); retrying in %ds", self.host, attempt, last_error, delay)
                time.sleep(delay)
        raise DMFTransientError(f"{self.host}: {last_error}")

"""Synthetic traffic: Ethernet/IPv4/UDP frames carrying RTP and SIP/SDP."""

import ipaddress
import random
import struct


def _ip_checksum(hdr):
    s = sum(struct.unpack("!10H", hdr))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(src, dst, sport, dport, payload, vlan=None):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                      ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    hdr = hdr[:10] + struct.pack("!H", _ip_checksum(hdr)) + hdr[12:]
    eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02"
    if vlan:
        eth += struct.pack("!HH", 0x8100, vlan)
    eth += struct.pack("!H", 0x0800)
    return eth + hdr + udp


def rtp(pt, seq, ts, ssrc, payload_len=160, marker=0):
    return struct.pack("!BBHII", 0x80, (marker << 7) | pt, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + b"\x55" * payload_len


def rtp_stream(src, dst, sport, dport, start_ns, seconds, pt=0, ssrc=0x1234, ptime_ms=20,
               clock=8000, drop=None, jitter_ms=0.0, seed=1, seq0=1000, payload_len=160, vlan=None):
    """-> [(arrival_ns, frame)]. `drop` is a set of packet indexes (or callable)
    to omit; jitter_ms adds uniform +-jitter_ms to arrival times."""
    rng = random.Random(seed)
    out = []
    n = int(seconds * 1000 / ptime_ms)
    for i in range(n):
        if drop is not None and (i in drop if not callable(drop) else drop(i)):
            continue
        t = start_ns + int(i * ptime_ms * 1e6) + int(rng.uniform(-jitter_ms, jitter_ms) * 1e6)
        payload = rtp(pt, seq0 + i, i * ptime_ms * clock // 1000, ssrc, payload_len)
        out.append((t, frame(src, dst, sport, dport, payload, vlan)))
    return out


def sip_invite_with_sdp(src, dst, call_id, a_ip, a_port, b_ip, b_port, ts_ns, dyn_pt=96, codec="opus/48000/2"):
    """A pair of packets (INVITE offer, 200 OK answer) with an SDP that maps a
    dynamic payload type to `codec`."""
    def msg(first_line, ip, port):
        sdp = (f"v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n"
               f"m=audio {port} RTP/AVP {dyn_pt} 101\r\na=rtpmap:{dyn_pt} {codec}\r\n"
               f"a=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n")
        head = (f"{first_line}\r\nCall-ID: {call_id}\r\nContent-Type: application/sdp\r\n"
                f"Content-Length: {len(sdp)}\r\n\r\n")
        return (head + sdp).encode()
    return [(ts_ns, frame(src, dst, 5060, 5060, msg(f"INVITE sip:x@{dst} SIP/2.0", a_ip, a_port))),
            (ts_ns + 1_000_000, frame(dst, src, 5060, 5060, msg("SIP/2.0 200 OK", b_ip, b_port)))]

"""Simplified ITU-T G.107 E-model: R-factor and MOS-CQE estimates.

    R = Ro - Is - Id - Ie_eff + A     with the G.107 default Ro - Is = 93.2, A = 0
    Id      = delay impairment (Cole & Rosenbluth simplification of G.107)
    Ie_eff  = Ie + (95 - Ie) * Ppl / (Ppl / BurstR + Bpl)      (G.107 sec. 3.5, 7.x)

Ie (equipment impairment) and Bpl (packet-loss robustness) come from the
codec table below. Entries marked approx=False are the widely published
ITU-T G.113 Appendix I values; entries marked approx=True are rough
stand-ins - override them in the job file under rtp.codecs if you have
numbers you trust. This is a NARROWBAND-scale estimate: wideband codecs
(G.722, Opus, AMR-WB) are scored on the same scale, so compare them with
each other, not with a wideband listening test.
"""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Codec:
    name: str
    clock: int
    ie: float
    bpl: float
    algo_delay_ms: float = 0.0
    approx: bool = False
    audio: bool = True


CODECS = {
    "PCMU":  Codec("PCMU", 8000, 0, 25.1, 0.125),
    "PCMA":  Codec("PCMA", 8000, 0, 25.1, 0.125),
    "G729":  Codec("G729", 8000, 11, 19.0, 15),
    "G723":  Codec("G723", 8000, 15, 16.1, 37.5),
    "GSM":   Codec("GSM", 8000, 20, 10.0, 20),
    "G722":  Codec("G722", 8000, 0, 25.1, 1.5, approx=True),     # RTP clock is 8000 for G.722
    "OPUS":  Codec("OPUS", 48000, 5, 20.0, 26.5, approx=True),
    "AMR":   Codec("AMR", 8000, 5, 10.0, 25, approx=True),
    "AMR-WB": Codec("AMR-WB", 16000, 5, 10.0, 25, approx=True),
    "ILBC":  Codec("ILBC", 8000, 11, 25.1, 40, approx=True),
    "SPEEX": Codec("SPEEX", 8000, 8, 15.0, 30, approx=True),
    "G726":  Codec("G726", 8000, 7, 25.1, 1, approx=True),
    "UNKNOWN": Codec("UNKNOWN", 8000, 0, 25.1, 0, approx=True),
}
# Non-speech / signalling payloads, excluded from jitter and codec choice.
NON_AUDIO = {"CN", "TELEPHONE-EVENT"}

STATIC_PT = {
    0: "PCMU", 3: "GSM", 4: "G723", 8: "PCMA", 9: "G722", 13: "CN", 18: "G729",
}
# 'G.729' / 'G729A' / 'g729' style names from SDP rtpmap
_ALIASES = {"G729A": "G729", "G729B": "G729", "G729AB": "G729", "G723.1": "G723",
            "GSM-FR": "GSM", "G.711U": "PCMU", "G.711A": "PCMA", "PCM": "PCMU",
            "AMR-NB": "AMR", "AMRWB": "AMR-WB", "SPEEX-NB": "SPEEX", "G.722": "G722",
            "G.729": "G729"}


def canonical_name(name):
    n = name.strip().upper()
    return _ALIASES.get(n, n)


def codec_for(name, overrides=None):
    base = CODECS.get(canonical_name(name))
    if base is None:
        base = CODECS["UNKNOWN"]
    ov = (overrides or {}).get(base.name)
    if ov:
        base = replace(base, **{k: v for k, v in ov.items() if k in ("ie", "bpl", "algo_delay_ms")}, approx=False)
    return base


def delay_impairment(ta_ms):
    """Id for one-way mouth-to-ear delay Ta (ms)."""
    x = ta_ms - 177.3
    return 0.024 * ta_ms + (0.11 * x if x > 0 else 0.0)


def ie_eff(ie, bpl, ppl_pct, burst_r=1.0):
    if ppl_pct <= 0:
        return float(ie)
    return ie + (95 - ie) * ppl_pct / (ppl_pct / max(burst_r, 1.0) + bpl)


def r_to_mos(r):
    if r <= 0:
        return 1.0
    if r >= 100:
        return 4.5
    return 1 + 0.035 * r + r * (r - 60) * (100 - r) * 7e-6


def grade(r):
    """G.109 user-satisfaction bands."""
    if r >= 90:
        return "Excellent"
    if r >= 80:
        return "Good"
    if r >= 70:
        return "Fair"
    if r >= 60:
        return "Poor"
    return "Bad"


def score(codec, loss_pct, burst_r, ta_ms):
    """-> (R, MOS) for the given effective packet loss, burst ratio and delay."""
    r = 93.2 - delay_impairment(ta_ms) - ie_eff(codec.ie, codec.bpl, loss_pct, burst_r)
    r = max(0.0, min(100.0, r))
    return r, r_to_mos(r)

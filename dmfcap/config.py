"""Job file loading. One YAML file holds the recorder connection, IP groups,
queries, chunking limits, RTP scoring assumptions and (optionally) the
time_windows block in the format defined by time_windows.py."""

import os
from dataclasses import dataclass, field, fields

import yaml

from .ipgroups import IPGroups
from .queries import Chunking, QuerySpec
from .rtp import RtpConfig


class ConfigError(ValueError):
    pass


@dataclass
class RecorderCfg:
    hosts: list = field(default_factory=list)
    port: int = 443
    scheme: str = "https"
    verify: object = True              # True, False, or path to a CA bundle
    connect_timeout: int = 15
    read_timeout: int = 600
    retries: int = 3
    concurrency: int = 3
    limit_packets: int = 0             # Steno-Limit-Packets; 0 = unset
    limit_bytes: int = 0               # Steno-Limit-Bytes;   0 = unset
    min_slice_seconds: int = 60        # smallest slice a failing request is split into
    user_env: str = "DMF_USER"
    password_env: str = "DMF_PASSWORD"
    token_env: str = "DMF_TOKEN"

    def credentials(self):
        return (os.environ.get(self.user_env), os.environ.get(self.password_env),
                os.environ.get(self.token_env))


@dataclass
class Job:
    recorder: RecorderCfg
    timezone: str = None
    groups: IPGroups = None
    queries: list = field(default_factory=list)
    chunking: Chunking = field(default_factory=Chunking)
    time_style: str = "rfc3339"
    before_lookback_hours: float = 24.0
    rtp: RtpConfig = field(default_factory=RtpConfig)
    text: str = ""                      # raw YAML, also handed to the window parser


def _only(cls, data, where):
    allowed = {f.name for f in fields(cls)}
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}; allowed: {sorted(allowed)}")
    return cls(**data)


def _as_list(value):
    if value is None:
        return ()
    if isinstance(value, (str, int)):
        return (str(value),)
    return tuple(str(v) for v in value)


def parse_query(item, index):
    if not isinstance(item, dict):
        raise ConfigError(f"queries[{index}] must be a mapping")
    unknown = set(item) - {"name", "src", "dst", "bidirectional", "protocol", "extra"}
    if unknown:
        raise ConfigError(f"queries[{index}]: unknown key(s) {sorted(unknown)}")
    return QuerySpec(name=str(item.get("name", f"query{index + 1}")),
                     src=_as_list(item.get("src")), dst=_as_list(item.get("dst")),
                     bidirectional=bool(item.get("bidirectional", True)),
                     protocol=str(item.get("protocol", "udp")).lower(),
                     extra=str(item.get("extra", "")).strip())


def load_job(path):
    try:
        with open(path) as fh:
            text = fh.read()
        data = yaml.safe_load(text) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read job file {path}: {exc}")
    if not isinstance(data, dict):
        raise ConfigError("job file must be a YAML mapping")

    known = {"recorder", "timezone", "ip_groups", "queries", "chunking", "time_style",
             "before_lookback_hours", "rtp", "time_windows"}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"unknown top-level key(s) {sorted(unknown)}; allowed: {sorted(known)}")

    rec = _only(RecorderCfg, data.get("recorder") or {}, "recorder")
    if isinstance(rec.hosts, str):
        rec.hosts = [rec.hosts]
    job = Job(recorder=rec, timezone=data.get("timezone"), text=text)
    job.groups = IPGroups(data.get("ip_groups") or {})
    job.queries = [parse_query(q, i) for i, q in enumerate(data.get("queries") or [])]
    job.chunking = _only(Chunking, data.get("chunking") or {}, "chunking")
    job.time_style = data.get("time_style", "rfc3339")
    job.before_lookback_hours = float(data.get("before_lookback_hours", 24))
    job.rtp = _only(RtpConfig, data.get("rtp") or {}, "rtp")
    return job

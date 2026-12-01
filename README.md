# dmfcap

Pull packet captures from Arista DMF Recorder Nodes for the time windows in a YAML file
(`time_windows.py` format), restricted to **named IP groups**, join them into one pcap, and
**score RTP call quality** (loss, burst, jitter, late packets -> E-model R-factor and MOS).

Requires Python 3.9+, `requests`, `pyyaml`. Nothing else (pcap/pcapng/RTP parsing is built in).

## Quick start

    export DMF_USER=analyst DMF_PASSWORD=...        # or: export DMF_TOKEN=<recorder auth token>
    cp example_job.yaml job.yaml                    # edit hosts, groups, queries, windows

    python -m dmfcap plan  -c job.yaml              # no network: windows, groups, the exact requests
    python -m dmfcap check -c job.yaml              # /ready + one real probe query (validates time syntax)
    python -m dmfcap run   -c job.yaml -o out/      # capture -> merge -> score

Other commands: `capture` (stop after merging), `score file.pcap [more.pcap] -o out/` (any pcap).

Quick ad-hoc runs without editing `queries:`:

    python -m dmfcap run -c job.yaml --src sbc --dst carrier_a carrier_b      # groups or literal IPs
    python -m dmfcap run -c job.yaml --windows windows.yaml --anchor 2026-12-01T09:50:00
    some-agent | python -m dmfcap run -c job.yaml --windows -                  # windows on stdin

## What it does

1. **Windows.** `time_windows` (in the job file or `--windows`) is parsed by `dmfcap/time_windows.py`
   unchanged. All six types resolve against `--anchor` (default: now) to concrete intervals, then
   overlapping/adjacent ones are merged. Invalid entries abort the run (`--skip-invalid` to ignore them).
2. **IP groups.** `ip_groups` entries are addresses, CIDRs, ranges (`a-b`) or other groups; v4 and v6.
   Each is collapsed to the fewest CIDRs, so queries stay short.
3. **Request splitting.** Each query's source and destination networks are cut into chunks
   (`max_terms_per_side`, `max_query_chars`) and the windows into slices (`max_slice_minutes`).
   Every (src chunk x dst chunk x slice x direction x recorder) is one `POST /query/packet`.
   A request that errors out, or returns as many packets as `limit_packets`, is automatically
   halved (time first, then addresses) down to `min_slice_seconds`.
4. **Merge.** Streaming, memory-bounded, time-ordered, exact-duplicate removal (same timestamp and bytes;
   covers overlapping requests and multiple recorders). Output is a nanosecond pcap.
5. **Score.** RTP is detected by structure (no port assumptions); SIP/SDP over UDP is mined for codec
   names of dynamic payload types and Call-IDs. Both directions are paired into a call; the call's MOS is
   its worst direction; a call with only one direction is flagged `one_way_audio`.

Outputs in the `-o` directory: `merged.pcap`, `report.json` (full detail incl. per-interval scores),
`calls.csv`, `streams.csv`, `manifest.json` (every request, retries, splits, failures).
Exit codes: 0 ok, 2 usage/config error, 3 some requests failed (capture incomplete, not scored unless
`--allow-partial`), 4 no packets returned.

## Things to know (please read)

* **Not yet run against a real Recorder Node.** It is tested against a mock that implements the
  documented `POST /query/packet` behaviour. Run `check` first.
* **Absolute time syntax is the main unverified point.** Arista's Stenographer reference only shows
  relative times (`after 5m ago`). The tool sends RFC 3339 (`after 2026-12-01T13:50:00Z`), which is what
  upstream Stenographer accepts. If your recorder rejects it, set `time_style: relative`.
* **Time zone.** Window times are wall-clock in `timezone:` (default: this machine) and converted to UTC.
* **`before` windows** need a start, so they cover `before_lookback_hours` (default 24) back.
  `previous_business_day` and `business_week` end at the following midnight (so 23:59:59 is not lost);
  `business_week` with `weeks_back: 0` is capped at the anchor.
* **A limit hit that cannot be split further is a failure**, not a warning: a truncated capture would
  otherwise be scored as packet loss.
* **MOS is an estimate.** Loss, reordering and jitter are measured; one-way delay cannot be measured from
  one capture point, so the delay term uses `rtp.assumed_*` values. Late-packet discard uses a fixed
  jitter-buffer emulation (`rtp.jitter_buffer_ms`). G.711, G.729, G.723.1 and GSM-FR use the published
  G.113 impairment values; Opus, AMR, G.722, iLBC etc. are rough stand-ins flagged
  `codec_params_approximate` (override under `rtp.codecs`). Scores use the narrowband E-model scale.
* **Not decoded:** tunnels (GRE/ERSPAN/VXLAN), SIP over TCP/TLS (so no SDP learning there; unknown dynamic
  payload types fall back to clock-rate estimation and are flagged `codec_assumed`). SRTP is fine: RTP
  headers are readable, which is all scoring needs.
* Recorder nodes are queried directly. The DMF Controller's central multi-recorder query API and the
  controller-only `policy` / `filter-interface` / `event` predicates are not used (put raw clauses in a
  query's `extra:` if you need others, e.g. `outer vlan 100`).

## Vendored `time_windows.py`

`dmfcap/time_windows.py` is a verbatim copy of `time_windows.py` from the private
VPNLogAssistant repo, which remains the only place it is developed. Do not edit the copy: a test
fails if it changes. Provenance (upstream commit + hash) is in `dmfcap/time_windows.upstream.json`.

    python scripts/sync_time_windows.py              # offline integrity check
    python scripts/sync_time_windows.py --upstream   # is upstream newer? (needs GITHUB_TOKEN or gh)
    python scripts/sync_time_windows.py --update     # pull upstream's version and record its commit

## Tests

    python -m pytest tests -q

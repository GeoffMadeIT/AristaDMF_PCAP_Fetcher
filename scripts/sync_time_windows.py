#!/usr/bin/env python3
"""Keeps dmfcap/time_windows.py identical to its upstream in VPNLogAssistant.

That file is developed upstream; this repo only holds a verbatim copy. NEVER edit
the copy here - change it upstream, then run:

    python scripts/sync_time_windows.py            # offline: copy still matches the recorded hash?
    python scripts/sync_time_windows.py --upstream # also compare with upstream's current version
    python scripts/sync_time_windows.py --update   # pull upstream's version and record its commit

--upstream / --update read the (private) upstream repo, so they need a GitHub
token with read access in GITHUB_TOKEN or GH_TOKEN (or an authenticated `gh` CLI).
Exit codes: 0 in sync, 1 differs, 2 could not reach upstream.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPY = os.path.join(ROOT, "dmfcap", "time_windows.py")
LOCK = os.path.join(ROOT, "dmfcap", "time_windows.upstream.json")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def api(path, raw=False):
    url = f"https://api.github.com/{path}"
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read()
        except urllib.error.URLError as exc:
            raise RuntimeError(f"GitHub request failed: {exc}")
    try:
        cmd = ["gh", "api", path] + (["-H", "Accept: application/vnd.github.raw+json"] if raw else [])
        return subprocess.run(cmd, check=True, capture_output=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError("no GITHUB_TOKEN/GH_TOKEN and `gh api` failed - cannot read the private upstream repo") from exc


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream", action="store_true", help="compare with upstream's current file")
    ap.add_argument("--update", action="store_true", help="overwrite the copy with upstream's current file")
    args = ap.parse_args()

    lock = json.load(open(LOCK))
    local = open(COPY, "rb").read()

    if args.update:
        try:
            ref = f"{lock['repo']}"
            commit = json.loads(api(f"repos/{ref}/commits/{lock['ref']}"))["sha"]
            data = api(f"repos/{ref}/contents/{lock['path']}?ref={commit}", raw=True)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        with open(COPY, "wb") as fh:
            fh.write(data)
        lock.update(commit=commit, sha256=sha256(data))
        with open(LOCK, "w") as fh:
            json.dump(lock, fh, indent=2)
            fh.write("\n")
        print(f"updated from {lock['repo']}@{commit[:10]}" + ("" if data != local else " (no change)"))
        return 0

    if sha256(local) != lock["sha256"]:
        print("DIFFERS: dmfcap/time_windows.py was edited locally. Do not modify the copy;\n"
              "make the change in VPNLogAssistant and run --update (or `git checkout` this file).")
        return 1
    if args.upstream:
        try:
            upstream = api(f"repos/{lock['repo']}/contents/{lock['path']}?ref={lock['ref']}", raw=True)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if sha256(upstream) != lock["sha256"]:
            print(f"BEHIND: upstream {lock['repo']}@{lock['ref']} has changed since {lock['commit'][:10]}. "
                  f"Run: python scripts/sync_time_windows.py --update")
            return 1
    print("in sync" + (" with upstream" if args.upstream else f" with recorded upstream {lock['commit'][:10]}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

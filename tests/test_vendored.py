import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_vendored_time_windows_is_unmodified():
    """The copy must stay byte-identical to the recorded upstream version.
    Edit it in VPNLogAssistant, then run scripts/sync_time_windows.py --update."""
    lock = json.load(open(os.path.join(ROOT, "dmfcap", "time_windows.upstream.json")))
    data = open(os.path.join(ROOT, "dmfcap", "time_windows.py"), "rb").read()
    assert hashlib.sha256(data).hexdigest() == lock["sha256"]

"""
Keeps a local record of past scans per domain, so a re-scan can show
you what's new since last time instead of just dumping the same list
again. Stored under the user's home directory, nothing leaves the
machine because of this file.
"""

import json
from pathlib import Path

HISTORY_DIR = Path.home() / ".spy-xray"
HISTORY_FILE = HISTORY_DIR / "scan_history.json"


def _load_all() -> dict:
    if not HISTORY_FILE.exists():
        return {}
    try:
        return json.loads(HISTORY_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def get_last_scan(domain: str) -> dict:
    return _load_all().get(domain)


def save_scan(domain: str, findings_dicts: list, score: int, scanned_at: str) -> None:
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    data = _load_all()
    data[domain] = {
        "scanned_at": scanned_at,
        "score": score,
        "findings": findings_dicts,
    }
    HISTORY_FILE.write_text(json.dumps(data, indent=2))


def diff_findings(previous: list, current: list) -> set:
    """Returns the set of (category, location) pairs that are new since the previous scan."""
    if not previous:
        return set()
    prev_keys = {(f["category"], f["location"]) for f in previous}
    return {(f["category"], f["location"]) for f in current} - prev_keys

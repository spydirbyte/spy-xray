"""
Local web server for SPY-XRAY. Serves the dashboard and runs scans in a
background thread, streaming progress back to the browser live via
Server-Sent Events instead of making you wait on a blank screen.

Meant to run on your own machine. No auth, no rate limiting, don't
expose this to the open internet.
"""

import json
import queue
import threading
from dataclasses import asdict
from datetime import datetime, timezone

from flask import Flask, Response, request, send_from_directory

import history
from scanner import check_domain, exposure_score

app = Flask(__name__, static_folder="static", static_url_path="")


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/scan")
def scan():
    domain = request.args.get("domain", "").strip().lower()
    domain = domain.removeprefix("https://").removeprefix("http://").rstrip("/")
    deep = request.args.get("deep") == "1"

    if not domain or "." not in domain:
        def error_stream():
            yield f"data: {json.dumps({'type': 'error', 'message': 'enter a real domain, like example.com'})}\n\n"
        return Response(error_stream(), mimetype="text/event-stream")

    previous = history.get_last_scan(domain)
    previous_keys = (
        {(f["category"], f["location"]) for f in previous["findings"]} if previous else set()
    )
    events: queue.Queue = queue.Queue()

    def run_scan():
        def on_step(msg, extra):
            events.put({"type": "step", "message": msg, **extra})

        def on_finding(finding):
            fdict = asdict(finding)
            fdict["is_new"] = bool(previous) and (finding.category, finding.location) not in previous_keys
            events.put({"type": "finding", "finding": fdict})

        try:
            findings = check_domain(domain, on_step=on_step, on_finding=on_finding, deep=deep)
            findings_dicts = [asdict(f) for f in findings]
            score = exposure_score(findings)

            new_keys = history.diff_findings(
                previous["findings"] if previous else [], findings_dicts
            )

            history.save_scan(
                domain, findings_dicts, score, datetime.now(timezone.utc).isoformat()
            )

            events.put({
                "type": "done",
                "score": score,
                "previous_score": previous["score"] if previous else None,
                "previous_scanned_at": previous["scanned_at"] if previous else None,
                "new_finding_count": len(new_keys),
            })
        except Exception as exc:  # noqa: BLE001
            events.put({"type": "error", "message": f"scan failed: {exc}"})

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    def stream():
        while True:
            event = events.get()
            yield f"data: {json.dumps(event)}\n\n"
            if event["type"] in ("done", "error"):
                break

    return Response(stream(), mimetype="text/event-stream")


if __name__ == "__main__":
    print("\nSPY-XRAY running at http://localhost:5000\n")
    app.run(port=5000, debug=False, threaded=True)

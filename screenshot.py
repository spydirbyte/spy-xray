"""
Captures a screenshot of whatever's actually being served at a
confirmed exposed IP, using wkhtmltoimage if it's installed. This is a
rendered view of the same HTTP(S) response origin_verify.py already
fetches with a plain GET, nothing beyond that, no interaction with the
page, no script injection.

wkhtmltoimage isn't a Python dependency, it's a separate binary. Debian
and Ubuntu (including Kali): apt install wkhtmltopdf. macOS: brew
install wkhtmltopdf. If it's not found, screenshot capture is silently
skipped, everything else in the scan still runs.
"""

import base64
import os
import shutil
import subprocess
import tempfile


def wkhtmltoimage_available() -> bool:
    return shutil.which("wkhtmltoimage") is not None


def capture_screenshot(ip: str, host_header: str) -> str:
    """Returns a base64-encoded PNG, or an empty string if unavailable or it failed."""
    binary = shutil.which("wkhtmltoimage")
    if not binary:
        return ""

    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = os.path.join(tmpdir, "shot.png")
        for scheme in ("https", "http"):
            try:
                subprocess.run(
                    [
                        binary,
                        "--width", "1024",
                        "--height", "700",
                        "--load-error-handling", "ignore",
                        "--load-media-error-handling", "ignore",
                        "--custom-header", "Host", host_header,
                        "--custom-header-propagation",
                        f"{scheme}://{ip}/",
                        out_path,
                    ],
                    timeout=20,
                    capture_output=True,
                    check=False,
                )
            except Exception:
                continue

            if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                with open(out_path, "rb") as f:
                    return base64.b64encode(f.read()).decode("ascii")

        return ""

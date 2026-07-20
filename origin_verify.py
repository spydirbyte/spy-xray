"""
Confirms whether a candidate origin IP is actually serving the target
site, rather than just flagging any non-Cloudflare IP as a finding.
Hits the IP directly over HTTP(S) with the real Host header set, and
compares what comes back against what the real (Cloudflare-fronted)
site returns. A page title match, or a response that at least looks
like the same application, turns "this IP resolved and isn't
Cloudflare" into "this IP resolved, isn't Cloudflare, AND is actually
serving this site", a much stronger claim.

This makes one plain HTTP(S) GET request per candidate IP. Nothing
beyond that, no scanning, no probing for other services.
"""

import re

import requests

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _fetch(url: str, host_header: str, verify_tls: bool) -> tuple:
    try:
        resp = requests.get(
            url,
            headers={"Host": host_header, "User-Agent": "spy-xray, by spydirbyte"},
            timeout=8,
            verify=verify_tls,
            allow_redirects=False,
        )
        title_match = TITLE_RE.search(resp.text or "")
        title = title_match.group(1).strip() if title_match else ""
        return resp.status_code, title, len(resp.content)
    except requests.RequestException:
        return None, None, None


def verify_origin(domain: str, candidate_ip: str) -> dict:
    """
    Returns a dict with a confidence level and supporting evidence.
    confidence is one of: "confirmed", "likely", "unconfirmed".
    """
    real_status, real_title, real_len = _fetch(f"https://{domain}", domain, verify_tls=True)
    if real_status is None:
        real_status, real_title, real_len = _fetch(f"http://{domain}", domain, verify_tls=True)

    candidate_status, candidate_title, candidate_len = _fetch(
        f"https://{candidate_ip}", domain, verify_tls=False
    )
    if candidate_status is None:
        candidate_status, candidate_title, candidate_len = _fetch(
            f"http://{candidate_ip}", domain, verify_tls=False
        )

    if candidate_status is None:
        return {
            "confidence": "unconfirmed",
            "detail": "IP did not respond to a direct HTTP(S) request, exposure is DNS-level only.",
        }

    if real_title and candidate_title and real_title == candidate_title:
        return {
            "confidence": "confirmed",
            "detail": f"Direct request to the IP returned the same page title as {domain}: \"{real_title}\".",
        }

    if real_status is not None and candidate_status == real_status:
        return {
            "confidence": "likely",
            "detail": (
                f"IP responded with HTTP {candidate_status}, matching {domain}'s response "
                "code, though the page title didn't match or couldn't be compared."
            ),
        }

    return {
        "confidence": "unconfirmed",
        "detail": f"IP responded to HTTP requests (status {candidate_status}), but content didn't clearly match {domain}.",
    }

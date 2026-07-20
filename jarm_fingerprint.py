"""
Compares the TLS fingerprint (JARM) of your real domain against a
candidate origin IP. JARM sends a series of specially crafted TLS
Client Hello messages and hashes how the server responds, servers
running the same software and configuration produce the same
fingerprint even on different IPs. If your domain and a candidate IP
share a JARM fingerprint, that's strong independent evidence they're
the same server, on top of whatever the page-title check already
found. Purely a TLS handshake, nothing beyond that.

Uses the pyjarm library: pip install pyjarm
"""

try:
    from jarm.scanner.scanner import Scanner

    JARM_AVAILABLE = True
except ImportError:
    JARM_AVAILABLE = False


def get_jarm(host: str, port: int = 443) -> str:
    if not JARM_AVAILABLE:
        return ""
    try:
        fingerprint, _, _ = Scanner.scan(host, port)
        if fingerprint and fingerprint != "0" * 62:
            return fingerprint
    except Exception:
        pass
    return ""


def compare_jarm(domain: str, ip: str) -> dict:
    """
    Returns a dict describing whether the domain and candidate IP share
    a JARM fingerprint. Silently returns an empty result if pyjarm
    isn't installed or either handshake fails, this is a bonus signal,
    not required for the rest of the scan to work.
    """
    if not JARM_AVAILABLE:
        return {}

    domain_jarm = get_jarm(domain)
    ip_jarm = get_jarm(ip)

    if not domain_jarm or not ip_jarm:
        return {}

    return {
        "domain_jarm": domain_jarm,
        "ip_jarm": ip_jarm,
        "match": domain_jarm == ip_jarm,
    }

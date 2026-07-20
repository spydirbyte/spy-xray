"""
Resolves domains and pulls TXT/SPF records. Mail servers are frequently
run on the same box as the web origin, and SPF records list authorized
sending IPs in plain text, so they're a common, easy way for an origin
IP to leak even when the main website is properly proxied.
"""

import dns.resolver

COMMON_SUBDOMAINS = [
    "direct", "origin", "origin-www", "server", "host", "backend",
    "ftp", "sftp", "cpanel", "webmail", "mail", "smtp", "pop", "imap",
    "dev", "staging", "test", "old", "legacy", "beta", "admin",
    "portal", "vpn", "remote", "ns1", "ns2", "dns1", "dns2",
    "api-direct", "app", "cdn-origin",
]


def resolve_a_record(hostname: str) -> list:
    try:
        answers = dns.resolver.resolve(hostname, "A", lifetime=8)
        return [str(a) for a in answers]
    except Exception:
        return []


def resolve_cname_chain(hostname: str) -> list:
    chain = []
    current = hostname
    for _ in range(8):
        try:
            answers = dns.resolver.resolve(current, "CNAME", lifetime=8)
            target = str(answers[0].target).rstrip(".")
            chain.append(target)
            current = target
        except Exception:
            break
    return chain


def get_spf_ips(domain: str) -> list:
    ips = []
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=8)
        for record in answers:
            text = b"".join(record.strings).decode("utf-8", errors="ignore")
            if "v=spf1" in text:
                for token in text.split():
                    if token.startswith("ip4:"):
                        ips.append(token[4:])
                    elif token.startswith("ip6:"):
                        ips.append(token[4:])
    except Exception:
        pass
    return ips

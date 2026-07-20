"""
Fetches Cloudflare's published IP ranges and checks whether a given IP
falls inside them. An IP that resolves for your domain but ISN'T in
these ranges means that traffic isn't going through Cloudflare's proxy,
which is exactly what you don't want if you're relying on Cloudflare
for DDoS protection, WAF rules, or rate limiting.
"""

import ipaddress

import requests

CF_IPV4_URL = "https://www.cloudflare.com/ips-v4"
CF_IPV6_URL = "https://www.cloudflare.com/ips-v6"

# Fallback list in case the live fetch fails or is unreachable. Cloudflare
# updates these occasionally, the live fetch above is the source of
# truth, this is just a safety net so the tool still works offline.
FALLBACK_IPV4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
FALLBACK_IPV6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]


def fetch_cloudflare_ranges() -> tuple[list, list]:
    try:
        v4_text = requests.get(CF_IPV4_URL, timeout=10).text.strip().splitlines()
        v6_text = requests.get(CF_IPV6_URL, timeout=10).text.strip().splitlines()
        v4 = [ipaddress.ip_network(line.strip()) for line in v4_text if line.strip()]
        v6 = [ipaddress.ip_network(line.strip()) for line in v6_text if line.strip()]
        if v4 and v6:
            return v4, v6
    except Exception:
        pass
    return (
        [ipaddress.ip_network(c) for c in FALLBACK_IPV4],
        [ipaddress.ip_network(c) for c in FALLBACK_IPV6],
    )


def is_cloudflare_ip(ip_str: str, v4_ranges: list, v6_ranges: list) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    ranges = v6_ranges if ip.version == 6 else v4_ranges
    return any(ip in net for net in ranges)

"""
Queries crt.sh, a public certificate transparency log search engine, for
every SSL certificate ever issued for a domain. Every subdomain that's
ever had a cert issued shows up here, including ones you forgot exist,
old staging boxes, direct-access subdomains, anything. This is public
record, not a vulnerability in itself, but it's often the fastest way to
find a subdomain that was never put behind Cloudflare's proxy.
"""

import requests

CRTSH_URL = "https://crt.sh/"


def find_subdomains_via_ct(domain: str) -> set:
    try:
        resp = requests.get(
            CRTSH_URL,
            params={"q": f"%.{domain}", "output": "json"},
            timeout=20,
            headers={"User-Agent": "spydirbyte-spy-xray"},
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return set()

    subdomains = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower()
            if name.startswith("*."):
                name = name[2:]
            if name.endswith(domain):
                subdomains.add(name)
    return subdomains

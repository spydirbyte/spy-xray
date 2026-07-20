"""
Looks up which hosting provider/ASN owns a given IP, plus roughly where
it's physically located. Purely contextual, helps you recognize your
own infrastructure at a glance and see where an exposed origin actually
sits in the world. Uses ip-api.com's free tier, no key required.
"""

import requests

IP_API_URL = "http://ip-api.com/json/{ip}"


def lookup_ip_info(ip: str) -> dict:
    try:
        resp = requests.get(
            IP_API_URL.format(ip=ip),
            params={"fields": "status,isp,org,as,lat,lon,city,country,countryCode"},
            timeout=8,
        )
        data = resp.json()
        if data.get("status") != "success":
            return {}
        org = data.get("org") or data.get("isp") or ""
        asn = data.get("as", "")
        provider = f"{org} ({asn})" if org and asn else (org or asn)
        return {
            "provider": provider,
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "city": data.get("city", ""),
            "country": data.get("country", ""),
            "country_code": data.get("countryCode", ""),
        }
    except Exception:
        return {}


def lookup_hosting_provider(ip: str) -> str:
    return lookup_ip_info(ip).get("provider", "")

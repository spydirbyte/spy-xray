"""
Shared scanning engine. The CLI (cli.py) and the local web dashboard
(server.py) both call check_domain() here, same logic, two front ends.
"""

import sys
from dataclasses import dataclass, field

from asn_lookup import lookup_ip_info
from cert_transparency import find_subdomains_via_ct
from cf_ranges import fetch_cloudflare_ranges, is_cloudflare_ip
from dns_checks import COMMON_SUBDOMAINS, get_spf_ips, resolve_a_record, resolve_cname_chain
from jarm_fingerprint import JARM_AVAILABLE, compare_jarm
from origin_verify import verify_origin
from port_check import check_open_ports
from screenshot import capture_screenshot, wkhtmltoimage_available
from wildcard_check import has_wildcard_dns


@dataclass
class Finding:
    category: str
    location: str
    evidence: str
    severity: str
    remediation: str
    confidence: str = "info"
    hosting_provider: str = ""
    cname_chain: list = field(default_factory=list)
    ip: str = ""
    lat: float = None
    lon: float = None
    city: str = ""
    country: str = ""
    screenshot_b64: str = ""
    jarm_match: bool = None
    open_ports: list = field(default_factory=list)


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_SCORE = {"high": 30, "medium": 12, "low": 3, "info": 1}
CONFIDENCE_MULTIPLIER = {"confirmed": 1.5, "likely": 1.15, "unconfirmed": 0.8, "info": 1.0}
RISKY_NAME_HINTS = ["direct", "origin", "server", "backend", "old", "legacy", "host"]


def exposure_score(findings: list) -> int:
    """Rolls every finding up into one 0-100 exposure score."""
    if not findings:
        return 0
    raw = sum(
        SEVERITY_SCORE.get(f.severity, 0) * CONFIDENCE_MULTIPLIER.get(f.confidence, 1.0)
        for f in findings
    )
    return min(100, round(raw))


def check_domain(
    domain: str, verbose: bool = False, on_step=None, on_finding=None, deep: bool = False
) -> list[Finding]:
    """
    on_step, if given, is called with a short status string before each
    phase. on_finding, if given, is called with each Finding as soon as
    it's discovered, instead of only handing back the full list at the
    end. deep, if True, adds screenshot capture, JARM TLS fingerprint
    comparison, and a limited port check on every confirmed exposed IP,
    all slower, all optional, all skipped gracefully if a dependency
    (wkhtmltoimage, pyjarm) isn't installed.
    """

    def step(msg: str, **extra):
        if on_step:
            on_step(msg, extra)
        if verbose:
            print(f"  {msg}", file=sys.stderr)

    def emit(finding: Finding):
        findings.append(finding)
        if on_finding:
            on_finding(finding)

    findings: list[Finding] = []

    step("fetching Cloudflare's published IP ranges", phase="setup")
    v4_ranges, v6_ranges = fetch_cloudflare_ranges()

    step("checking for wildcard DNS", phase="setup")
    wildcard = has_wildcard_dns(domain)
    if wildcard:
        step("wildcard DNS detected, subdomain guesses will be treated as lower confidence", phase="setup")

    step("searching certificate transparency logs", phase="setup")
    ct_subdomains = find_subdomains_via_ct(domain)

    candidates = set(f"{sub}.{domain}" for sub in COMMON_SUBDOMAINS)
    candidates.update(ct_subdomains)
    candidates.add(domain)
    candidates.add(f"www.{domain}")

    sorted_candidates = sorted(candidates)
    step(f"checking {len(sorted_candidates)} hostnames against Cloudflare's ranges", phase="setup", total=len(sorted_candidates))

    if deep:
        if not wkhtmltoimage_available():
            step("deep scan: wkhtmltoimage not found, screenshots will be skipped", phase="setup")
        if not JARM_AVAILABLE:
            step("deep scan: pyjarm not installed, TLS fingerprint comparison will be skipped", phase="setup")

    for hostname in sorted_candidates:
        step(f"resolving {hostname}", phase="probe", hostname=hostname)
        ips = resolve_a_record(hostname)
        for ip in ips:
            if is_cloudflare_ip(ip, v4_ranges, v6_ranges):
                step(f"{hostname} is behind Cloudflare", phase="clear", hostname=hostname)
                continue

            name_part = hostname.replace(f".{domain}", "")
            is_risky_name = any(hint in name_part.lower() for hint in RISKY_NAME_HINTS)

            step(f"verifying whether {ip} actually serves {domain}", phase="verify", hostname=hostname)
            verification = verify_origin(domain, ip)

            step(f"looking up hosting and location for {ip}", phase="verify", hostname=hostname)
            geo = lookup_ip_info(ip)

            cname_chain = resolve_cname_chain(hostname)

            severity = "high" if is_risky_name or verification["confidence"] == "confirmed" else "medium"
            if wildcard and hostname not in ct_subdomains and hostname not in (domain, f"www.{domain}"):
                severity = "low"

            evidence = (
                f"Resolves to {ip}, which is not in Cloudflare's published IP ranges. "
                f"{verification['detail']}"
            )

            screenshot_b64 = ""
            jarm_match = None
            open_ports = []

            if deep and verification["confidence"] in ("confirmed", "likely"):
                step(f"capturing a screenshot of {ip}", phase="deep", hostname=hostname)
                screenshot_b64 = capture_screenshot(ip, domain)

                step(f"comparing TLS fingerprint between {domain} and {ip}", phase="deep", hostname=hostname)
                jarm_result = compare_jarm(domain, ip)
                if jarm_result:
                    jarm_match = jarm_result["match"]
                    if jarm_match:
                        evidence += " TLS fingerprint (JARM) also matches your domain, independent confirmation."
                        if severity != "high":
                            severity = "high"

                step(f"checking common ports on {ip}", phase="deep", hostname=hostname)
                open_ports = check_open_ports(ip)

            emit(
                Finding(
                    category="origin-ip-exposure",
                    location=hostname,
                    evidence=evidence,
                    severity=severity,
                    confidence=verification["confidence"],
                    hosting_provider=geo.get("provider", ""),
                    cname_chain=cname_chain,
                    ip=ip,
                    lat=geo.get("lat"),
                    lon=geo.get("lon"),
                    city=geo.get("city", ""),
                    country=geo.get("country", ""),
                    screenshot_b64=screenshot_b64,
                    jarm_match=jarm_match,
                    open_ports=open_ports,
                    remediation=(
                        f"If {hostname} should be public, enable Cloudflare proxying for it "
                        "(orange cloud, not grey) in your DNS dashboard. If it shouldn't be "
                        "public at all, consider removing the DNS record or restricting it "
                        "with a firewall rule that only accepts traffic from Cloudflare's IPs."
                    ),
                )
            )

    step("checking SPF record", phase="setup")
    spf_ips = get_spf_ips(domain)
    for ip in spf_ips:
        step(f"looking up hosting and location for {ip}", phase="verify")
        geo = lookup_ip_info(ip)
        emit(
            Finding(
                category="origin-ip-in-spf",
                location=f"{domain} TXT record (SPF)",
                evidence=f"SPF record lists {ip} as an authorized sender.",
                severity="medium",
                confidence="info",
                hosting_provider=geo.get("provider", ""),
                ip=ip,
                lat=geo.get("lat"),
                lon=geo.get("lon"),
                city=geo.get("city", ""),
                country=geo.get("country", ""),
                remediation=(
                    "If this mail server shares infrastructure with your web origin, that IP "
                    "can be used to bypass Cloudflare entirely. Consider moving mail to a "
                    "separate host, or confirm this IP doesn't also serve your website."
                ),
            )
        )

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    return findings

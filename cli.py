#!/usr/bin/env python3
"""
spy-xray CLI, by spydirbyte

Checks whether a domain behind Cloudflare has its real origin server IP
exposed through subdomains, certificate transparency logs, or SPF
records, and verifies whether exposed IPs actually serve the site
before calling them a finding. Disclosure only, it reports what's
exposed and how to fix it, nothing more.

Run it against domains you own or have permission to test.
"""

import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone

from scanner import check_domain


def print_report(domain: str, findings) -> None:
    print(f"\nspy-xray report for {domain}")
    print(f"generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n")

    if not findings:
        print("no exposed origin IPs found across checked subdomains, certificate")
        print("transparency logs, or SPF records. that's a good sign, but this tool")
        print("only checks common patterns, it isn't a guarantee.\n")
        return

    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    low = sum(1 for f in findings if f.severity == "low")
    print(f"{len(findings)} finding(s): {high} high, {medium} medium, {low} low\n")

    for f in findings:
        print(f"[{f.severity.upper()}] {f.category} (confidence: {f.confidence})")
        print(f"  location:    {f.location}")
        print(f"  evidence:    {f.evidence}")
        if f.hosting_provider:
            print(f"  hosted by:   {f.hosting_provider}")
        if f.cname_chain:
            print(f"  cname chain: {' -> '.join(f.cname_chain)}")
        if f.jarm_match is not None:
            print(f"  jarm match:  {'yes' if f.jarm_match else 'no'}")
        if f.open_ports:
            ports = ", ".join(f"{p['port']}/{p['service']}" for p in f.open_ports)
            print(f"  open ports:  {ports}")
        if f.screenshot_b64:
            print("  screenshot:  captured (see JSON output to extract it)")
        print(f"  fix:         {f.remediation}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="Check whether a domain behind Cloudflare leaks its origin server IP."
    )
    parser.add_argument("domain", help="the domain to check, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="output findings as JSON instead of text")
    parser.add_argument("--quiet", action="store_true", help="suppress progress messages")
    parser.add_argument(
        "--deep",
        action="store_true",
        help="also capture screenshots, compare TLS fingerprints, and check common ports on confirmed exposed IPs, slower",
    )
    args = parser.parse_args()

    findings = check_domain(args.domain, verbose=not args.quiet and not args.json, deep=args.deep)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print_report(args.domain, findings)


if __name__ == "__main__":
    main()

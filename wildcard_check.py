"""
Wildcard DNS detection. Some domains resolve literally any subdomain to
the same IP (a catch-all DNS record), which would make every guess in
the common-subdomain list look like a "finding" even though nothing is
actually exposed. Checking for this up front keeps the results honest.
"""

import random
import string

from dns_checks import resolve_a_record


def has_wildcard_dns(domain: str) -> bool:
    probe = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
    probe_hostname = f"{probe}.{domain}"
    return len(resolve_a_record(probe_hostname)) > 0

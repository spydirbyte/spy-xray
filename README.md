<p align="center">
  <img src="assets/banner.svg" width="100%" alt="SPY-XRAY, a Cloudflare origin exposure checker by spydirbyte">
</p>

**Developed by SPYDIRBYTE**

![Python](https://img.shields.io/badge/python-3.10%2B-0b101c?style=flat-square&labelColor=050810)
![Flask](https://img.shields.io/badge/flask-dashboard-0b101c?style=flat-square&labelColor=050810)
![License](https://img.shields.io/badge/license-MIT-00e5ff?style=flat-square&labelColor=050810)

Sees through Cloudflare to whatever's actually sitting behind it.

---

### What it does

If your site's real server IP is discoverable despite sitting behind
Cloudflare, anyone can skip the proxy entirely and hit your origin
directly. No WAF, no DDoS protection, no rate limiting, none of it
applies once they're talking straight to the box. SPY-XRAY finds that
gap before someone else does.

Run it against domains you own or have explicit permission to test.

### What makes this more than a subdomain guesser

Most tools in this space stop at "this subdomain resolves to a
non-Cloudflare IP, ship it as a finding." That's noisy and half the
time wrong. SPY-XRAY goes further:

- **Verifies the IP actually serves your site.** Every candidate gets a
  direct HTTP(S) request with your domain in the Host header. If the
  page title matches what your real site returns, that finding gets
  marked `confirmed`, not just "resolved to something."
- **Detects wildcard DNS before it lies to you.** Some domains resolve
  literally anything to the same IP. Without checking for that first,
  every guessed subdomain looks like a hit. SPY-XRAY probes for this up
  front and downgrades findings that only exist because of it.
- **Tells you who's hosting the leak, and where.** Every exposed IP
  gets a hosting-provider/ASN lookup plus a rough geolocation, so
  instead of staring at a bare IP you get "DigitalOcean, LLC (AS14061),
  Frankfurt, Germany," plotted on a live map.
- **Follows the CNAME chain.** Shows you the full redirect path, not
  just the final IP.
- **Scores overall exposure.** Every scan rolls up into a single 0-100
  score, weighted by severity and confidence, so you can watch it move
  over time instead of just reading a list.
- **Remembers your last scan.** Re-scan a domain and it tells you
  what's new since last time, plus whether your exposure score went up
  or down, stored locally under `~/.spy-xray/`.

### The dashboard itself

The local dashboard isn't just a form and a list. While a scan runs:

- A **live network graph** builds out from your domain in the center,
  each candidate hostname lighting up as it's checked, going green if
  it's properly behind Cloudflare or red if it's exposed
- An **animated exposure gauge** fills in as the score comes together,
  color-shifting from cyan to orange to red depending on how bad it is
- A **world map** plots exactly where every exposed IP physically sits,
  the moment it's confirmed
- **New findings get a pulsing badge** if they weren't there last time
  you scanned the same domain

### Batch scanning

Checking more than one domain, switch to the **batch** tab. Upload a
`.txt` file (one domain per line) or just paste a list straight in.
Lines starting with `#` are treated as comments and skipped, duplicates
get filtered automatically.

Each domain runs through the exact same engine, one at a time, with its
own live status in a results table: clear, exposed, or error, plus its
score. Click any row to expand it and see the full findings for that
domain, same detail you'd get scanning it individually. Cancel a batch
partway through if you need to, and export whatever's finished as a CSV
whenever you're ready, no need to wait for the whole list.

### Deep scan

Check the **deep scan** box (single domain or batch) for a heavier pass
on anything confirmed or likely exposed:

- **Screenshot capture**: renders what's actually being served at the
  exposed IP, right in the finding, so you're looking at a picture of
  your undefended server instead of just a hostname
- **TLS fingerprint comparison (JARM)**: an independent signal on top
  of the page-title check, if your domain and the candidate IP produce
  the same JARM fingerprint, that's strong evidence they're the same
  server regardless of what the page itself looks like
- **Common port check**: a plain TCP connect (nothing more, no banner
  grabbing, no service interaction) against a short list of common
  ports, only on IPs already confirmed exposed, never a general sweep

Deep scan is slower, each confirmed exposure adds a few seconds for the
screenshot and TLS handshake. Regular scanning stays fast, this is
opt-in.

**Screenshot capture needs `wkhtmltoimage` installed separately**,
it's not a Python package:

```bash
# Debian, Ubuntu, Kali
sudo apt install wkhtmltopdf

# macOS
brew install wkhtmltopdf
```

If it's not installed, screenshot capture is skipped automatically,
everything else in deep scan still runs.

### Two ways to run it

**A local dashboard**, live findings streaming in as they're found, a
radar sweep visual, the whole thing:

```bash
pip install -r requirements.txt
python server.py
```

Then open `http://localhost:5000`. It's local only, no auth, don't
expose it to the open internet.

**Or the plain CLI**, if you want a quick check or want to pipe JSON
somewhere:

```bash
python cli.py example.com
python cli.py example.com --json
python cli.py example.com --deep
```

Both run the exact same scanning engine (`scanner.py`), same findings,
two front ends.

### What it checks

- **Certificate transparency logs** (crt.sh), every SSL cert ever
  issued for your domain is public record, including subdomains you
  might've forgotten aren't proxied
- **Common subdomain patterns**, things like `direct.`, `origin.`,
  `ftp.`, `cpanel.`, `dev.`, `staging.`, checked against DNS
- **SPF/TXT records**, mail servers often share infrastructure with the
  web origin, and SPF records list authorized sending IPs in plain text

Every resolved IP gets compared against Cloudflare's own published IP
ranges. Anything outside those ranges gets a direct verification
request and a hosting lookup before it's reported as a finding.

### What this doesn't do

This is a disclosure tool, not an attack tool. It finds and reports
exposed IPs, it doesn't scan them for open ports, connect to any
service beyond a plain HTTP(S) request, or do anything with them beyond
telling you they exist. Nothing here bypasses or defeats Cloudflare's
protections on a live target, it only checks your own domain's
configuration for gaps.

### Fixing what it finds

- **Subdomain should be public**: turn on Cloudflare proxying for it
  (orange cloud in the DNS dashboard, not grey/DNS-only)
- **Subdomain shouldn't be public at all**: remove the DNS record, or
  lock down the origin server's firewall to only accept connections
  from Cloudflare's published IP ranges
- **Mail server sharing the origin's IP**: move mail to separate
  infrastructure, or accept that IP is effectively public and make sure
  the web server on it isn't also reachable there

### Structure

```
.
├── scanner.py             # shared scanning engine, exposure scoring
├── cf_ranges.py           # Cloudflare IP range fetching + matching
├── cert_transparency.py   # crt.sh certificate transparency lookups
├── dns_checks.py          # DNS resolution, CNAME chains, SPF parsing
├── wildcard_check.py      # wildcard DNS detection
├── origin_verify.py       # direct HTTP verification of candidate IPs
├── asn_lookup.py          # hosting provider / ASN / geolocation lookup
├── screenshot.py          # deep scan: screenshot capture
├── jarm_fingerprint.py    # deep scan: TLS fingerprint comparison
├── port_check.py          # deep scan: limited port check
├── history.py             # local scan history + diffing
├── cli.py                 # terminal front end
├── server.py               # local web dashboard (Flask + SSE streaming)
├── static/                # dashboard HTML/CSS/JS, network graph, gauge, map
└── requirements.txt
```

### Limits worth knowing

- It only catches what's discoverable through certs, common subdomain
  guesses, and SPF, a determined attacker with more time (full port
  scans, deeper OSINT) might find things this doesn't
- A clean report means "nothing obvious found," not "definitely not
  exposed", it's a good first pass, not a guarantee
- The hosting-provider and geolocation lookups depend on a free
  third-party API, if it's unreachable those fields just come back
  empty, the rest of the finding still stands
- Scan history is stored locally at `~/.spy-xray/scan_history.json`, so
  you can see what's new on a re-scan. It's just findings, IPs, and
  timestamps, no credentials, but delete it if you'd rather not keep it
  around
- Deep scan screenshots are embedded directly in the finding and saved
  into scan history too, if the exposed server happens to be showing
  something sensitive (an admin panel, internal data), that's now
  sitting in your local history file as an image. Same handling as
  everything else here, it's local only, but worth knowing

### License

MIT

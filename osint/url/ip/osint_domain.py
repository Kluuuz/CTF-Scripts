#!/usr/bin/env python3
"""
osint_domain.py - simple passive OSINT recon for a domain.

Sources (all passive / public):
  - DNS records (A, AAAA, MX, NS, TXT)
  - Subdomains from certificate transparency logs (crt.sh)
  - HTTP(S) response headers
  - WHOIS data over RDAP (rdap.org)

Install:  pip install requests dnspython
Usage:    python3 osint_domain.py example.com
          python3 osint_domain.py example.com -o report.json

Only use on domains you own or are authorized to assess.
"""

import argparse
import json
import re
import sys

import dns.resolver
import requests

TIMEOUT = 10
HEADERS = {"User-Agent": "osint-domain-script/1.0"}


def dns_records(domain):
    results = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=TIMEOUT)
            results[rtype] = [r.to_text() for r in answers]
        except Exception:
            results[rtype] = []
    return results


def subdomains_crtsh(domain):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, headers=HEADERS, timeout=30)
        r.raise_for_status()
        names = set()
        for entry in r.json():
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    names.add(name)
        return sorted(names)
    except Exception as e:
        return [f"error: {e}"]


def http_headers(domain):
    out = {}
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", headers=HEADERS,
                             timeout=TIMEOUT, allow_redirects=True)
            out[scheme] = {
                "status": r.status_code,
                "final_url": r.url,
                "server": r.headers.get("Server"),
                "powered_by": r.headers.get("X-Powered-By"),
                "security_headers": {
                    h: r.headers.get(h)
                    for h in (
                        "Strict-Transport-Security",
                        "Content-Security-Policy",
                        "X-Frame-Options",
                        "X-Content-Type-Options",
                        "Referrer-Policy",
                    )
                },
            }
        except Exception as e:
            out[scheme] = {"error": str(e)}
    return out


def rdap_whois(domain):
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}",
                         headers=HEADERS, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
        events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
        return {
            "registrar": next(
                (
                    v[3]
                    for ent in data.get("entities", [])
                    if "registrar" in ent.get("roles", [])
                    for v in ent.get("vcardArray", [None, []])[1]
                    if v[0] == "fn"
                ),
                None,
            ),
            "nameservers": [n["ldhName"] for n in data.get("nameservers", [])],
            "status": data.get("status", []),
            "events": events,
        }
    except Exception as e:
        return {"error": str(e)}


def main():
    parser = argparse.ArgumentParser(description="Simple passive domain OSINT")
    parser.add_argument("domain", help="target domain, e.g. example.com")
    parser.add_argument("-o", "--output", help="save results to a JSON file")
    args = parser.parse_args()

    domain = args.domain.lower().strip()
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        sys.exit("Invalid domain.")

    print(f"[*] Gathering info on {domain}\n")
    report = {"domain": domain}

    print("[+] DNS records")
    report["dns"] = dns_records(domain)
    for rtype, vals in report["dns"].items():
        for v in vals:
            print(f"    {rtype:5} {v}")

    print("\n[+] WHOIS (RDAP)")
    report["whois"] = rdap_whois(domain)
    print(json.dumps(report["whois"], indent=4))

    print("\n[+] Subdomains (crt.sh)")
    report["subdomains"] = subdomains_crtsh(domain)
    for s in report["subdomains"]:
        print(f"    {s}")
    print(f"    ({len(report['subdomains'])} found)")

    print("\n[+] HTTP headers")
    report["http"] = http_headers(domain)
    print(json.dumps(report["http"], indent=4))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] Saved to {args.output}")


if __name__ == "__main__":
    main()
"""DNS lookups and defensive posture checks for domains supplied by the user.

This module checks only domains explicitly entered in the local dashboard. It is
not a passive network sniffer, a threat-intelligence service, or a guarantee that
any domain is safe or malicious.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

QUERY_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA")
MAX_DOMAIN_LENGTH = 253


def normalize_domain(value: str) -> str:
    """Accept a hostname or http(s) URL and return an ASCII IDNA hostname."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Enter a domain name, for example example.com.")
    if len(raw) > 2048:
        raise ValueError("The input is too long.")

    # Accept either example.com or https://example.com/path.
    candidate = raw if "://" in raw else "//" + raw
    parsed = urlsplit(candidate)
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only domain names and http/https URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Do not include a username or password in the URL.")

    host = parsed.hostname
    if not host:
        raise ValueError("Could not find a hostname in that input.")
    host = host.rstrip(".")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a domain name, not an IP address.")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("That domain name contains invalid international characters.") from exc

    if len(ascii_host) > MAX_DOMAIN_LENGTH:
        raise ValueError("The domain name is longer than the DNS limit.")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ValueError("Enter a fully qualified domain such as example.com.")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("The domain contains an invalid label.")
    return ascii_host


def get_resolver_info() -> dict:
    """Return the OS-configured resolver addresses dnspython will use."""
    try:
        resolver = dns.resolver.Resolver()
        nameservers = [str(item) for item in resolver.nameservers]
        return {
            "nameservers": nameservers,
            "source": "System-configured DNS resolver",
            "note": "Queries use the resolver configuration available to Python on this Mac.",
        }
    except Exception:
        return {
            "nameservers": [],
            "source": "System resolver unavailable",
            "note": "Check your Mac's network and DNS settings.",
        }


def _query_record(domain: str, record_type: str) -> dict:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.5
    resolver.lifetime = 2.5
    try:
        answer = resolver.resolve(domain, record_type, search=False, raise_on_no_answer=False)
        if answer.rrset is None:
            return {"records": [], "ttl": None, "state": "No answer"}
        records = [str(item) for item in answer]
        return {
            "records": records,
            "ttl": int(answer.rrset.ttl) if answer.rrset else None,
            "state": "Found" if records else "No answer",
        }
    except dns.resolver.NXDOMAIN:
        return {"records": [], "ttl": None, "state": "Name does not exist"}
    except dns.resolver.NoNameservers:
        return {"records": [], "ttl": None, "state": "No responding nameserver"}
    except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
        return {"records": [], "ttl": None, "state": "Timed out"}
    except dns.resolver.NoAnswer:
        return {"records": [], "ttl": None, "state": "No answer"}
    except Exception as exc:
        return {"records": [], "ttl": None, "state": f"Query error: {type(exc).__name__}"}


def _make_findings(domain: str, records: dict) -> list[dict]:
    findings: list[dict] = []
    labels = domain.split(".")

    if any(label.startswith("xn--") for label in labels):
        findings.append({
            "severity": "warning",
            "title": "Internationalized domain encoding",
            "detail": "This hostname contains a Punycode label. This can be legitimate, but carefully verify the spelling and intended brand before trusting it.",
        })

    if len(labels) > 5:
        findings.append({
            "severity": "info",
            "title": "Many subdomain labels",
            "detail": f"This hostname has {len(labels)} labels. Long subdomain chains can be legitimate; confirm the complete hostname is expected.",
        })

    if len(domain) > 60:
        findings.append({
            "severity": "info",
            "title": "Unusually long hostname",
            "detail": "The hostname is longer than 60 characters. Length alone does not indicate malicious activity.",
        })

    addresses = records.get("A", {}).get("records", []) + records.get("AAAA", {}).get("records", [])
    if not addresses:
        states = {records.get("A", {}).get("state"), records.get("AAAA", {}).get("state")}
        if "Name does not exist" in states:
            findings.append({
                "severity": "warning",
                "title": "Domain did not resolve",
                "detail": "The configured resolver reported that this name does not exist. Check the spelling or try again later.",
            })
        elif "Timed out" in states or "No responding nameserver" in states:
            findings.append({
                "severity": "info",
                "title": "Address lookup incomplete",
                "detail": "The resolver did not return an A or AAAA answer. This may be temporary or caused by the network's DNS configuration.",
            })
        else:
            findings.append({
                "severity": "info",
                "title": "No A or AAAA records returned",
                "detail": "No IPv4 or IPv6 address record was returned. Some valid domains are used only for other DNS services.",
            })

    mx_records = records.get("MX", {}).get("records", [])
    txt_records = records.get("TXT", {}).get("records", [])
    dmarc_records = records.get("DMARC", {}).get("records", [])
    has_spf = any("v=spf1" in item.lower() for item in txt_records)
    has_dmarc = any("v=dmarc1" in item.lower() for item in dmarc_records)

    if mx_records and not has_spf:
        findings.append({
            "severity": "warning",
            "title": "SPF record not detected",
            "detail": "The domain publishes MX records but the queried TXT answers did not include an SPF policy. Review the domain's email-sending configuration.",
        })

    if mx_records and not has_dmarc:
        findings.append({
            "severity": "warning",
            "title": "DMARC record not detected",
            "detail": "No DMARC policy was found at _dmarc for a domain with MX records. Review email authentication and anti-spoofing configuration.",
        })

    if not records.get("CAA", {}).get("records", []):
        findings.append({
            "severity": "info",
            "title": "No CAA record detected",
            "detail": "No CAA record was returned. CAA records can restrict which certificate authorities may issue certificates, but they are optional.",
        })

    if not findings:
        findings.append({
            "severity": "success",
            "title": "No basic DNS posture indicators found",
            "detail": "The checks did not find the specific indicators this beginner tool looks for. This is not a reputation check and does not prove the domain is safe.",
        })
    return findings


def analyze_domain(domain: str) -> dict:
    canonical = normalize_domain(domain)
    records = {record_type: _query_record(canonical, record_type) for record_type in QUERY_TYPES}
    dmarc_name = f"_dmarc.{canonical}"
    records["DMARC"] = _query_record(dmarc_name, "TXT")
    findings = _make_findings(canonical, records)
    warnings = sum(1 for finding in findings if finding["severity"] == "warning")
    if warnings:
        summary = "Review recommended"
    elif any(finding["severity"] == "info" for finding in findings):
        summary = "Informational findings"
    else:
        summary = "No basic indicators found"

    resolver_info = get_resolver_info()
    return {
        "domain": canonical,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summary,
        "warning_count": warnings,
        "resolver": resolver_info.get("nameservers", []),
        "records": records,
        "findings": findings,
    }

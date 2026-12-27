"""
Engines 4 & 5 — IP Intelligence + Domain Intelligence

IP Intelligence:  geolocation, ASN, hosting provider, VPN/proxy detection, reputation
Domain Intelligence:  WHOIS/age, DNS checks, lookalike/typosquat detection

For the prototype, we use mock/fallback data when external APIs (IPinfo, AbuseIPDB,
VirusTotal) are unavailable. The architecture is designed so real API integrations
can be swapped in without changing the schema or callers.
"""

import re
from typing import Optional, List
from datetime import datetime, timezone

import dns.resolver
import dns.exception

from backend.schemas.intel import IPIntel, DomainIntel


# ═══════════════════════════════════════════════════════════════════════════════
#  ENGINE 4 — IP Intelligence
# ═══════════════════════════════════════════════════════════════════════════════

# Known suspicious IP ranges (simplified for prototype)
_SUSPICIOUS_RANGES = [
    ("103.0.0.0", "103.255.255.255"),   # common bulletproof hosting
    ("185.0.0.0", "185.255.255.255"),   # frequently abused Eastern EU ranges
]

_PRIVATE_RANGES = [
    ("10.0.0.0", "10.255.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("127.0.0.0", "127.255.255.255"),
]


def _ip_to_int(ip: str) -> int:
    parts = ip.split(".")
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def _in_range(ip: str, start: str, end: str) -> bool:
    ip_int = _ip_to_int(ip)
    return _ip_to_int(start) <= ip_int <= _ip_to_int(end)


def _is_private(ip: str) -> bool:
    return any(_in_range(ip, s, e) for s, e in _PRIVATE_RANGES)


import requests
import os

VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY")

def lookup_ip(ip: str) -> IPIntel:
    """
    Enriches an IP address with geolocation, ASN, and reputation data.
    Uses ip-api.com for geolocation.
    """
    if not ip or not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip):
        return IPIntel(ip=ip or "unknown", risk_level="LOW")

    # Private IPs — trusted internal infrastructure
    if _is_private(ip):
        return IPIntel(
            ip=ip,
            country="Internal",
            isp="Private Network",
            risk_level="LOW",
            reputation_score=0.0,
        )

    # Check if IP falls in suspicious ranges
    is_suspicious = any(_in_range(ip, s, e) for s, e in _SUSPICIOUS_RANGES)

    geo = {"country": "Unknown", "region": "Unknown", "city": "Unknown", "asn": "Unknown", "isp": "Unknown", "lat": 0.0, "lon": 0.0}
    try:
        # Live IP-API integration
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                geo["country"] = data.get("countryCode", "Unknown")
                geo["region"] = data.get("regionName", "Unknown")
                geo["city"] = data.get("city", "Unknown")
                geo["asn"] = data.get("as", "Unknown").split(' ')[0] if data.get("as") else "Unknown"
                geo["isp"] = data.get("isp", "Unknown")
                geo["lat"] = data.get("lat", 0.0)
                geo["lon"] = data.get("lon", 0.0)
    except Exception as e:
        print(f"IP-API lookup failed: {e}")

    rep_score = 60.0 if is_suspicious else 10.0
    risk = "HIGH" if is_suspicious else "LOW"

    return IPIntel(
        ip=ip,
        country=geo["country"],
        region=geo["region"],
        city=geo["city"],
        asn=geo["asn"],
        isp=geo["isp"],
        is_proxy_vpn=is_suspicious,
        reputation_score=rep_score,
        risk_level=risk,
        lat=geo["lat"],
        lon=geo["lon"],
    )


def _mock_geolocation(first_octet: int) -> dict:
    """Heuristic mock geolocation for prototype demonstration."""
    if first_octet in range(1, 50):
        return {"country": "US", "region": "Virginia", "city": "Ashburn",
                "asn": "AS14618", "isp": "Amazon Web Services", "lat": 39.0438, "lon": -77.4874}
    elif first_octet in range(50, 100):
        return {"country": "DE", "region": "Hessen", "city": "Frankfurt",
                "asn": "AS8560", "isp": "1&1 Internet AG", "lat": 50.1109, "lon": 8.6821}
    elif first_octet in range(100, 130):
        return {"country": "RU", "region": "Moscow", "city": "Moscow",
                "asn": "AS12389", "isp": "Rostelecom", "lat": 55.7558, "lon": 37.6173}
    elif first_octet in range(130, 170):
        return {"country": "CN", "region": "Beijing", "city": "Beijing",
                "asn": "AS4808", "isp": "China Unicom", "lat": 39.9042, "lon": 116.4074}
    elif first_octet in range(170, 200):
        return {"country": "NL", "region": "North Holland", "city": "Amsterdam",
                "asn": "AS60781", "isp": "LeaseWeb", "lat": 52.3676, "lon": 4.9041}
    else:
        return {"country": "BR", "region": "São Paulo", "city": "São Paulo",
                "asn": "AS28573", "isp": "Claro S.A.", "lat": -23.5505, "lon": -46.6333}


# ═══════════════════════════════════════════════════════════════════════════════
#  ENGINE 5 — Domain Intelligence
# ═══════════════════════════════════════════════════════════════════════════════

# Curated high-value brands for lookalike detection
BRAND_DOMAINS = [
    "microsoft.com", "google.com", "apple.com", "amazon.com",
    "paypal.com", "facebook.com", "netflix.com", "linkedin.com",
    "github.com", "dropbox.com", "adobe.com", "zoom.us",
    "sbi.co.in", "hdfcbank.com", "icicibank.com", "onlinesbi.com",
    "gov.in", "nic.in", "irctc.co.in",
]


def lookup_domain(domain: str, vt_key: str = None) -> DomainIntel:
    """
    Enriches a domain with DNS checks, age estimation, and lookalike detection.
    Uses VirusTotal API if VIRUSTOTAL_API_KEY is configured.
    """
    if not domain:
        return DomainIntel(domain="unknown")

    # Strip any wrapping angle brackets or whitespace
    domain = domain.strip().strip("<>").lower()

    # DNS checks
    has_spf = _check_dns_txt(domain, "v=spf1")
    has_dmarc = _check_dns_txt(f"_dmarc.{domain}", "v=DMARC1")
    dns_ok = _check_dns_a(domain)

    lookalike_of = None
    similarity = None
    risk_level = "LOW"
    
    key_to_use = vt_key or VIRUSTOTAL_API_KEY
    if key_to_use:
        try:
            # VirusTotal API v3 domain report
            headers = {"x-apikey": key_to_use}
            response = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers, timeout=5)
            if response.status_code == 200:
                data = response.json().get("data", {}).get("attributes", {})
                last_analysis_stats = data.get("last_analysis_stats", {})
                malicious_votes = last_analysis_stats.get("malicious", 0) + last_analysis_stats.get("suspicious", 0)
                
                if malicious_votes > 0:
                    risk_level = "HIGH"
                elif not has_spf or not has_dmarc:
                    risk_level = "MEDIUM"
                    
                # Continue to use local lookalike detection
                lookalike_of, similarity = _detect_lookalike(domain)
        except Exception as e:
            print(f"VirusTotal lookup failed: {e}")
            lookalike_of, similarity = _detect_lookalike(domain)
    else:
        # Fallback to local lookalike detection and basic DNS checks
        lookalike_of, similarity = _detect_lookalike(domain)
        
        if lookalike_of and similarity and similarity > 0.7:
            risk_level = "HIGH"
        elif not has_spf or not has_dmarc:
            risk_level = "MEDIUM"

    return DomainIntel(
        domain=domain,
        dns_ok=dns_ok,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        lookalike_of=lookalike_of,
        similarity_score=similarity,
        risk_level=risk_level,
    )


def _check_dns_a(domain: str) -> bool:
    try:
        dns.resolver.resolve(domain, "A")
        return True
    except Exception:
        return False


def _check_dns_txt(domain: str, prefix: str) -> bool:
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if txt.startswith(prefix):
                return True
        return False
    except Exception:
        return False


# ─── Lookalike / Typosquat Detection ──────────────────────────────────────────

def _detect_lookalike(domain: str) -> tuple[Optional[str], Optional[float]]:
    """
    Checks domain against curated brand list using:
    1. Levenshtein edit distance
    2. Homoglyph normalization (0→o, 1→l, etc.)
    """
    # Extract base domain (strip TLD for comparison)
    base = domain.split(".")[0]
    normalized = _normalize_homoglyphs(base)

    best_match = None
    best_score = 0.0

    for brand in BRAND_DOMAINS:
        brand_base = brand.split(".")[0]
        brand_norm = _normalize_homoglyphs(brand_base)

        # Skip if it's an exact match (not a lookalike — it IS the brand)
        if base == brand_base:
            continue

        # Levenshtein similarity on normalized forms
        sim = _levenshtein_similarity(normalized, brand_norm)

        # Also check if the brand name is contained as a substring
        if brand_norm in normalized and normalized != brand_norm:
            sim = max(sim, 0.85)

        if sim > best_score and sim > 0.6:
            best_score = sim
            best_match = brand

    if best_match:
        return best_match, round(best_score, 3)
    return None, None


def _normalize_homoglyphs(s: str) -> str:
    """Replace common homoglyphs with their ASCII equivalents."""
    replacements = {
        '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
        '7': 't', '8': 'b', '@': 'a', '!': 'i',
        'ı': 'i', 'ɡ': 'g', 'ο': 'o',  # unicode confusables
    }
    result = s.lower()
    for old, new in replacements.items():
        result = result.replace(old, new)
    return result


def _levenshtein_similarity(s1: str, s2: str) -> float:
    """Compute normalized Levenshtein similarity (1.0 = identical)."""
    if s1 == s2:
        return 1.0
    max_len = max(len(s1), len(s2))
    if max_len == 0:
        return 1.0
    dist = _levenshtein_distance(s1, s2)
    return 1.0 - (dist / max_len)


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Classic dynamic-programming Levenshtein distance."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row

    return prev_row[-1]

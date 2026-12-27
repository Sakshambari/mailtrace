"""
Engine 2 — Header & Protocol Forensics (Deterministic — no AI)

Performs:
  1. SPF verification  — checks sending IP against the From-domain's SPF record
  2. DKIM verification — validates the cryptographic signature in the DKIM-Signature header
  3. DMARC policy     — checks alignment and policy of From-domain's DMARC record
  4. Header mismatch  — detects From/Reply-To/Return-Path divergence (BEC indicator)
  5. Anomaly scoring  — aggregates above into a 0-100 header_anomaly_score
"""

import re
import email as stdlib_email
from email import policy as email_policy
from typing import Optional

import dns.resolver
import dns.exception

from backend.schemas.auth import AuthResult, AuthStatus, HeaderMismatch


# ─── Public entry point ──────────────────────────────────────────────────────

def analyze_auth(raw_email: str, sending_ip: Optional[str] = None) -> AuthResult:
    """
    Analyze a raw email string for SPF/DKIM/DMARC and header integrity.

    Args:
        raw_email:   Full raw email content as a string.
        sending_ip:  The IP address of the outermost relay hop (used for SPF).
                     If None, it will be extracted from the last Received header.

    Returns:
        AuthResult with all fields populated.
    """
    raw_bytes = raw_email.encode("utf-8", errors="replace")
    msg = stdlib_email.message_from_bytes(raw_bytes, policy=email_policy.compat32)

    from_header = msg.get("From", "")
    reply_to    = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")

    from_domain = _extract_domain(from_header)

    # --- 1. Determine sending IP ---
    if not sending_ip:
        sending_ip = _extract_sending_ip_from_received(msg)

    # --- 2. SPF ---
    spf_status, spf_detail = _check_spf(sending_ip, from_domain)

    # --- 3. DKIM ---
    dkim_status, dkim_detail = _check_dkim(raw_bytes)

    # --- 4. DMARC ---
    dmarc_status, dmarc_detail = _check_dmarc(from_domain, spf_status, dkim_status)

    # --- 5. Header mismatches ---
    mismatches = _detect_header_mismatches(from_header, reply_to, return_path)

    # --- 6. Anomaly score ---
    score = _compute_anomaly_score(spf_status, dkim_status, dmarc_status, mismatches)

    return AuthResult(
        spf=spf_status,
        spf_detail=spf_detail,
        dkim=dkim_status,
        dkim_detail=dkim_detail,
        dmarc=dmarc_status,
        dmarc_detail=dmarc_detail,
        mismatches=mismatches,
        header_anomaly_score=score,
    )


# ─── SPF ─────────────────────────────────────────────────────────────────────

def _check_spf(sending_ip: Optional[str], from_domain: Optional[str]) -> tuple[AuthStatus, str]:
    if not sending_ip or not from_domain:
        return AuthStatus.NONE, "Missing sending IP or From domain"

    try:
        import spf as pyspf_module
        result, code, explanation = pyspf_module.check2(
            i=sending_ip, s=f"postmaster@{from_domain}", h=from_domain
        )
        status_map = {
            "pass":      AuthStatus.PASS,
            "fail":      AuthStatus.FAIL,
            "softfail":  AuthStatus.SOFTFAIL,
            "neutral":   AuthStatus.NEUTRAL,
            "none":      AuthStatus.NONE,
            "temperror": AuthStatus.TEMPERROR,
            "permerror": AuthStatus.PERMERROR,
        }
        return status_map.get(result.lower(), AuthStatus.NONE), f"{result}: {explanation}"
    except ImportError:
        return _check_spf_manual(sending_ip, from_domain)
    except Exception as e:
        return AuthStatus.TEMPERROR, f"SPF check error: {e}"


def _check_spf_manual(sending_ip: str, from_domain: str) -> tuple[AuthStatus, str]:
    """
    Fallback SPF check: fetch the SPF TXT record and do a basic IP4 match.
    This handles the most common case (ip4: directives) without pyspf.
    """
    try:
        answers = dns.resolver.resolve(from_domain, "TXT")
        spf_record = None
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if txt.startswith("v=spf1"):
                spf_record = txt
                break

        if not spf_record:
            return AuthStatus.NONE, f"No SPF record found for {from_domain}"

        # Check ip4: directives
        ip4_matches = re.findall(r'ip4:([\d\.\/]+)', spf_record)
        for cidr in ip4_matches:
            if _ip_in_cidr(sending_ip, cidr):
                return AuthStatus.PASS, f"IP {sending_ip} matched ip4:{cidr} in SPF record"

        # If ~all or -all at end and no match, return accordingly
        if "-all" in spf_record:
            return AuthStatus.FAIL, f"IP {sending_ip} not in SPF record ({from_domain}), policy=-all"
        elif "~all" in spf_record:
            return AuthStatus.SOFTFAIL, f"IP {sending_ip} not in SPF record ({from_domain}), policy=~all"
        else:
            return AuthStatus.NEUTRAL, f"IP {sending_ip} not matched in SPF record ({from_domain})"

    except dns.resolver.NXDOMAIN:
        return AuthStatus.NONE, f"Domain {from_domain} does not exist (NXDOMAIN)"
    except (dns.resolver.NoAnswer, dns.exception.DNSException):
        return AuthStatus.NONE, f"No TXT records for {from_domain}"
    except Exception as e:
        return AuthStatus.TEMPERROR, f"SPF DNS lookup failed: {e}"


def _ip_in_cidr(ip: str, cidr: str) -> bool:
    """Basic IPv4 CIDR check without needing ipaddress module's subnet mismatch."""
    try:
        import ipaddress
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return ip == cidr  # fallback: exact match


# ─── DKIM ────────────────────────────────────────────────────────────────────

def _check_dkim(raw_bytes: bytes) -> tuple[AuthStatus, str]:
    if b"DKIM-Signature" not in raw_bytes:
        return AuthStatus.NONE, "No DKIM-Signature header present"

    try:
        import dkim
        result = dkim.verify(raw_bytes)
        if result:
            return AuthStatus.PASS, "DKIM signature valid"
        else:
            return AuthStatus.FAIL, "DKIM signature verification failed"
    except ImportError:
        return AuthStatus.NONE, "dkimpy not available"
    except Exception as e:
        return AuthStatus.PERMERROR, f"DKIM error: {e}"


# ─── DMARC ───────────────────────────────────────────────────────────────────

def _check_dmarc(
    from_domain: Optional[str],
    spf_status: AuthStatus,
    dkim_status: AuthStatus,
) -> tuple[AuthStatus, str]:
    if not from_domain:
        return AuthStatus.NONE, "No From domain"

    try:
        dmarc_domain = f"_dmarc.{from_domain}"
        answers = dns.resolver.resolve(dmarc_domain, "TXT")
        dmarc_record = None
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if txt.startswith("v=DMARC1"):
                dmarc_record = txt
                break

        if not dmarc_record:
            return AuthStatus.NONE, f"No DMARC record at {dmarc_domain}"

        # Extract policy
        policy_match = re.search(r'p=(\w+)', dmarc_record)
        policy = policy_match.group(1).lower() if policy_match else "none"

        # Alignment: SPF or DKIM must pass
        spf_pass  = spf_status  in (AuthStatus.PASS,)
        dkim_pass = dkim_status in (AuthStatus.PASS,)

        if spf_pass or dkim_pass:
            return AuthStatus.PASS, f"DMARC aligned (policy={policy}); SPF={spf_status} DKIM={dkim_status}"
        else:
            return AuthStatus.FAIL, (
                f"DMARC failed alignment (policy={policy}); "
                f"SPF={spf_status} DKIM={dkim_status}"
            )

    except dns.resolver.NXDOMAIN:
        return AuthStatus.NONE, f"No DMARC record (NXDOMAIN for _dmarc.{from_domain})"
    except (dns.resolver.NoAnswer, dns.exception.DNSException):
        return AuthStatus.NONE, f"No DMARC TXT record for {from_domain}"
    except Exception as e:
        return AuthStatus.TEMPERROR, f"DMARC check error: {e}"


# ─── Header mismatch detection ───────────────────────────────────────────────

def _detect_header_mismatches(
    from_header: str,
    reply_to: str,
    return_path: str,
) -> list[HeaderMismatch]:
    mismatches = []
    from_domain = _extract_domain(from_header)
    reply_to_domain = _extract_domain(reply_to) if reply_to else None
    return_path_domain = _extract_domain(return_path) if return_path else None

    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        mismatches.append(HeaderMismatch(
            field="Reply-To vs From",
            value_a=from_header,
            value_b=reply_to,
            description=(
                f"Reply-To domain '{reply_to_domain}' differs from "
                f"From domain '{from_domain}' — common BEC/phishing indicator"
            ),
        ))

    if return_path_domain and from_domain and return_path_domain != from_domain:
        mismatches.append(HeaderMismatch(
            field="Return-Path vs From",
            value_a=from_header,
            value_b=return_path,
            description=(
                f"Return-Path domain '{return_path_domain}' differs from "
                f"From domain '{from_domain}' — indicates sender spoofing"
            ),
        ))

    return mismatches


# ─── Anomaly scoring ─────────────────────────────────────────────────────────

def _compute_anomaly_score(
    spf: AuthStatus,
    dkim: AuthStatus,
    dmarc: AuthStatus,
    mismatches: list,
) -> float:
    score = 0.0

    # SPF failures
    if spf == AuthStatus.FAIL:        score += 30
    elif spf == AuthStatus.SOFTFAIL:  score += 15
    elif spf == AuthStatus.NONE:      score += 10

    # DKIM failures
    if dkim == AuthStatus.FAIL:       score += 30
    elif dkim == AuthStatus.PERMERROR:score += 20
    elif dkim == AuthStatus.NONE:     score += 10

    # DMARC failures
    if dmarc == AuthStatus.FAIL:      score += 20
    elif dmarc == AuthStatus.NONE:    score += 5

    # Each mismatch
    score += len(mismatches) * 10

    return min(score, 100.0)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _extract_domain(address: str) -> Optional[str]:
    """Extract the domain part from an email address or header value."""
    if not address:
        return None
    match = re.search(r'[\w.\-+]+@([\w.\-]+)', address)
    if match:
        return match.group(1).lower()
    return None


def _extract_sending_ip_from_received(msg) -> Optional[str]:
    """
    Extract the IP of the outermost (last in list = earliest) relay hop
    from the Received headers — this is the closest to the actual sender.
    """
    received_headers = msg.get_all("Received") or []
    if not received_headers:
        return None
    # Last Received header = first relay hop from the internet
    last_received = received_headers[-1]
    ip_match = re.search(r'\[([\d\.]+)\]', last_received)
    if ip_match:
        return ip_match.group(1)
    # Fallback: bare IP
    ip_bare = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', last_received)
    if ip_bare:
        return ip_bare.group(1)
    return None

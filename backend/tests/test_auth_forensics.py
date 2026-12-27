"""
Unit tests for Engine 2 — Auth Forensics Service.
DNS calls are mocked to make tests hermetic (no network required).
"""

import os
import pytest
from unittest.mock import patch, MagicMock
from backend.services.auth_forensics_service import (
    analyze_auth,
    _detect_header_mismatches,
    _compute_anomaly_score,
    _extract_domain,
    _ip_in_cidr,
    _check_spf_manual,
    _check_dmarc,
)
from backend.schemas.auth import AuthStatus

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')


# ─── Helper ──────────────────────────────────────────────────────────────────

def _load_eml(name: str) -> str:
    with open(os.path.join(DATA_DIR, name), 'r', encoding='utf-8', errors='ignore') as f:
        return f.read()


def _make_dns_txt_answer(txt: str):
    """Build a mock dns.resolver answer returning a single TXT record."""
    rdata = MagicMock()
    rdata.strings = [txt.encode()]
    answer = MagicMock()
    answer.__iter__ = MagicMock(return_value=iter([rdata]))
    return answer


# ─── Domain extraction ───────────────────────────────────────────────────────

def test_extract_domain_plain():
    assert _extract_domain("user@example.com") == "example.com"

def test_extract_domain_display_name():
    assert _extract_domain("John Doe <john@example.com>") == "example.com"

def test_extract_domain_empty():
    assert _extract_domain("") is None

def test_extract_domain_none():
    assert _extract_domain(None) is None


# ─── CIDR matching ───────────────────────────────────────────────────────────

def test_ip_in_cidr_exact():
    assert _ip_in_cidr("192.168.1.50", "192.168.1.50") is True

def test_ip_in_cidr_range():
    assert _ip_in_cidr("192.168.1.50", "192.168.1.0/24") is True

def test_ip_in_cidr_outside():
    assert _ip_in_cidr("10.0.0.1", "192.168.1.0/24") is False


# ─── Header mismatch detection ───────────────────────────────────────────────

def test_no_mismatch_benign():
    mismatches = _detect_header_mismatches(
        from_header="John Doe <john@example.com>",
        reply_to="",
        return_path="<john@example.com>",
    )
    assert len(mismatches) == 0

def test_reply_to_mismatch():
    mismatches = _detect_header_mismatches(
        from_header="CEO <ceo@company.com>",
        reply_to="attacker@gmail.com",
        return_path="<ceo@company.com>",
    )
    assert len(mismatches) == 1
    assert mismatches[0].field == "Reply-To vs From"
    assert "BEC" in mismatches[0].description

def test_return_path_mismatch():
    mismatches = _detect_header_mismatches(
        from_header="IT Support <admin@micros0ft-support.com>",
        reply_to="",
        return_path="<spammer@shady-server.net>",
    )
    assert len(mismatches) == 1
    assert mismatches[0].field == "Return-Path vs From"
    assert "spoofing" in mismatches[0].description

def test_both_mismatches():
    mismatches = _detect_header_mismatches(
        from_header="CEO <ceo@company.com>",
        reply_to="attacker@gmail.com",
        return_path="<spammer@shady-server.net>",
    )
    assert len(mismatches) == 2


# ─── Anomaly scoring ─────────────────────────────────────────────────────────

def test_anomaly_score_all_pass():
    score = _compute_anomaly_score(AuthStatus.PASS, AuthStatus.PASS, AuthStatus.PASS, [])
    assert score == 0.0

def test_anomaly_score_all_fail():
    score = _compute_anomaly_score(AuthStatus.FAIL, AuthStatus.FAIL, AuthStatus.FAIL, [])
    assert score == 80.0

def test_anomaly_score_with_mismatches():
    from backend.schemas.auth import HeaderMismatch
    mm = [HeaderMismatch(field="x", value_a="a", value_b="b", description="d")]
    score = _compute_anomaly_score(AuthStatus.FAIL, AuthStatus.FAIL, AuthStatus.FAIL, mm)
    assert score == 90.0

def test_anomaly_score_capped_at_100():
    from backend.schemas.auth import HeaderMismatch
    mm = [HeaderMismatch(field="x", value_a="a", value_b="b", description="d")] * 5
    score = _compute_anomaly_score(AuthStatus.FAIL, AuthStatus.FAIL, AuthStatus.FAIL, mm)
    assert score == 100.0


# ─── SPF check (manual fallback, mocked DNS) ─────────────────────────────────
# We test _check_spf_manual directly to avoid pyspf's own DNS calls

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_spf_pass(mock_resolve):
    mock_resolve.return_value = _make_dns_txt_answer("v=spf1 ip4:192.168.1.0/24 -all")
    status, detail = _check_spf_manual("192.168.1.50", "example.com")
    assert status == AuthStatus.PASS
    assert "matched" in detail

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_spf_fail(mock_resolve):
    mock_resolve.return_value = _make_dns_txt_answer("v=spf1 ip4:10.0.0.0/8 -all")
    status, detail = _check_spf_manual("185.185.185.185", "company.com")
    assert status == AuthStatus.FAIL

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_spf_softfail(mock_resolve):
    mock_resolve.return_value = _make_dns_txt_answer("v=spf1 ip4:10.0.0.0/8 ~all")
    status, detail = _check_spf_manual("185.185.185.185", "company.com")
    assert status == AuthStatus.SOFTFAIL


# ─── DMARC check (mocked DNS) ────────────────────────────────────────────────

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_dmarc_pass_via_spf(mock_resolve):
    mock_resolve.return_value = _make_dns_txt_answer("v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
    status, detail = _check_dmarc("example.com", AuthStatus.PASS, AuthStatus.NONE)
    assert status == AuthStatus.PASS

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_dmarc_fail_both_fail(mock_resolve):
    mock_resolve.return_value = _make_dns_txt_answer("v=DMARC1; p=quarantine")
    status, detail = _check_dmarc("company.com", AuthStatus.FAIL, AuthStatus.FAIL)
    assert status == AuthStatus.FAIL
    assert "policy=quarantine" in detail

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
def test_dmarc_none_no_record(mock_resolve):
    import dns.resolver
    mock_resolve.side_effect = dns.resolver.NoAnswer()
    status, detail = _check_dmarc("no-dmarc-domain.com", AuthStatus.PASS, AuthStatus.PASS)
    assert status == AuthStatus.NONE


# ─── Full analyze_auth integration (using spoofed .eml) ─────────────────────

@patch("backend.services.auth_forensics_service.dns.resolver.resolve")
@patch("spf.check2")
def test_analyze_auth_spoofed_full(mock_spf_check2, mock_resolve):
    """
    Full integration: spoofed_headers.eml has From=ceo@company.com but
    Return-Path=spammer@shady-server.net. IP 185.185.185.185 is not in
    company.com's SPF range, DMARC should fail.
    """
    # Mock pyspf to return FAIL
    mock_spf_check2.return_value = ("fail", 550, "SPF record does not include sending IP")

    # Mock DNS for DMARC
    def side_effect(domain, record_type):
        if "_dmarc" in domain:
            return _make_dns_txt_answer("v=DMARC1; p=reject")
        import dns.resolver
        raise dns.resolver.NoAnswer()

    mock_resolve.side_effect = side_effect

    raw = _load_eml("spoofed_headers.eml")
    result = analyze_auth(raw, sending_ip="185.185.185.185")

    assert result.spf == AuthStatus.FAIL
    assert result.dmarc == AuthStatus.FAIL
    # Should detect Reply-To and Return-Path mismatches
    assert len(result.mismatches) >= 1
    # Anomaly score should be elevated
    assert result.header_anomaly_score >= 50

"""
Tests for Engines 4 & 5 — IP and Domain Intelligence
"""

import pytest
from unittest.mock import patch, MagicMock
from backend.services.intel_service import (
    lookup_ip,
    lookup_domain,
    _detect_lookalike,
    _normalize_homoglyphs,
    _levenshtein_similarity,
    _is_private,
)


# ─── IP Intelligence ─────────────────────────────────────────────────────────

def test_private_ip_is_low_risk():
    result = lookup_ip("192.168.1.50")
    assert result.risk_level == "LOW"
    assert result.country == "Internal"

def test_suspicious_ip_range():
    result = lookup_ip("185.185.185.185")
    assert result.risk_level == "HIGH"
    assert result.is_proxy_vpn is True
    assert result.reputation_score > 50

def test_normal_ip_low_risk():
    result = lookup_ip("8.8.8.8")
    assert result.risk_level == "LOW"
    assert result.country is not None

def test_invalid_ip():
    result = lookup_ip("not-an-ip")
    assert result.risk_level == "LOW"

def test_ip_has_geolocation():
    result = lookup_ip("103.103.103.103")
    assert result.lat is not None
    assert result.lon is not None


# ─── Domain Intelligence ─────────────────────────────────────────────────────

def test_is_private():
    assert _is_private("192.168.1.1") is True
    assert _is_private("10.0.0.1") is True
    assert _is_private("8.8.8.8") is False


# ─── Homoglyph normalization ─────────────────────────────────────────────────

def test_homoglyph_normalization():
    assert _normalize_homoglyphs("micros0ft") == "microsoft"
    assert _normalize_homoglyphs("g00gle") == "google"
    assert _normalize_homoglyphs("4pple") == "apple"


# ─── Levenshtein similarity ──────────────────────────────────────────────────

def test_levenshtein_identical():
    assert _levenshtein_similarity("test", "test") == 1.0

def test_levenshtein_similar():
    sim = _levenshtein_similarity("microsoft", "micros0ft")
    assert sim > 0.8

def test_levenshtein_different():
    sim = _levenshtein_similarity("apple", "zebra")
    assert sim < 0.5


# ─── Lookalike detection ─────────────────────────────────────────────────────

def test_lookalike_micros0ft():
    match, score = _detect_lookalike("micros0ft-support.com")
    assert match == "microsoft.com"
    assert score is not None
    assert score > 0.7

def test_lookalike_paypa1():
    match, score = _detect_lookalike("paypa1.com")
    assert match == "paypal.com"
    assert score is not None
    assert score > 0.7

def test_no_lookalike_legitimate():
    match, score = _detect_lookalike("totally-unique-domain.com")
    assert match is None

def test_exact_brand_is_not_lookalike():
    """The real brand itself should NOT be flagged as a lookalike."""
    match, score = _detect_lookalike("microsoft.com")
    assert match is None


# ─── Domain lookup (mocked DNS) ──────────────────────────────────────────────

@patch("backend.services.intel_service._check_dns_a")
@patch("backend.services.intel_service._check_dns_txt")
def test_domain_lookup_suspicious(mock_txt, mock_a):
    mock_a.return_value = True
    mock_txt.return_value = False  # no SPF, no DMARC
    result = lookup_domain("micros0ft-support.com")
    assert result.risk_level == "HIGH"  # lookalike domain
    assert result.lookalike_of == "microsoft.com"
    assert result.similarity_score is not None and result.similarity_score > 0.7

@patch("backend.services.intel_service._check_dns_a")
@patch("backend.services.intel_service._check_dns_txt")
def test_domain_lookup_clean(mock_txt, mock_a):
    mock_a.return_value = True
    mock_txt.return_value = True
    result = lookup_domain("legitimate-company.com")
    assert result.risk_level == "LOW"
    assert result.lookalike_of is None

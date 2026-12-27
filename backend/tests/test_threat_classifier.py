"""
Tests for Engine 6 — AI Content Threat Classifier (Baseline)
"""

import pytest
from backend.services.threat_classifier_service import classify_content
from backend.schemas.threat import ThreatLabel


def test_benign_email():
    result = classify_content(
        subject="Weekly Project Update",
        body_plain="Hi team, here is the weekly update. Everything is on track.",
        body_html=None,
        urls=["https://dashboard.example.com"],
    )
    assert result.label == ThreatLabel.BENIGN
    assert result.confidence > 0.5


def test_phishing_email():
    result = classify_content(
        subject="URGENT: Password Expiry Notice",
        body_plain=None,
        body_html=(
            '<p>Your password will expire in 2 hours. '
            'Please <a href="https://micros0ft-support.com/login">click here</a> '
            'to reset it immediately to avoid account suspension.</p>'
        ),
        urls=["https://micros0ft-support.com/login"],
    )
    assert result.label in (ThreatLabel.PHISHING, ThreatLabel.CREDENTIAL_HARVESTING)
    assert result.confidence > 0.4
    # Must have urgency and credential signals
    signal_names = [s.name for s in result.signals]
    assert "urgency" in signal_names
    assert "credential_harvesting" in signal_names


def test_bec_email():
    result = classify_content(
        subject="Wire Transfer Request - Confidential",
        body_plain=(
            "Please process a wire transfer of $50,000 to the attached vendor immediately. "
            "This is highly confidential. Reply to me directly if you have issues. - CEO"
        ),
        body_html=None,
    )
    assert result.label in (ThreatLabel.BEC, ThreatLabel.FAKE_INVOICE)
    assert result.confidence > 0.3
    signal_names = [s.name for s in result.signals]
    assert "financial_request" in signal_names


def test_credential_harvesting():
    result = classify_content(
        subject="Verify your account",
        body_plain="Please confirm your identity by clicking below to unlock your account. Update your password now.",
        body_html=None,
        urls=["https://192.168.1.1/phish"],
    )
    signal_names = [s.name for s in result.signals]
    assert "credential_harvesting" in signal_names


def test_explanation_tokens_populated():
    result = classify_content(
        subject="URGENT action required",
        body_plain="Your account has been suspended. Click here immediately to verify.",
        body_html=None,
    )
    assert len(result.explanation_tokens) > 0
    assert len(result.signals) > 0


def test_empty_email_is_benign():
    result = classify_content(subject="", body_plain="", body_html=None)
    assert result.label == ThreatLabel.BENIGN

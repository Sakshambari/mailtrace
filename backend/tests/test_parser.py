import os
import pytest
from backend.services.parser_service import parse_email_file

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')


# ── Benign email ──────────────────────────────────────────────────────────────
def test_parse_benign_standard():
    parsed = parse_email_file(os.path.join(DATA_DIR, 'benign_standard.eml'))

    # Headers
    assert parsed.headers.from_address == "John Doe <john.doe@example.com>"
    assert parsed.headers.return_path == "<john.doe@example.com>"
    assert parsed.headers.reply_to is None

    # URLs
    assert "https://dashboard.example.com" in parsed.urls

    # Relay chain: 2 hops total
    assert len(parsed.received_chain) == 2
    hop1 = parsed.received_chain[0]
    hop2 = parsed.received_chain[1]

    assert hop1.hop == 1
    assert hop1.hostname == "mail.example.com"
    assert hop1.ip == "192.168.1.100"

    assert hop2.hop == 2
    assert hop2.hostname == "desktop.example.com"
    assert hop2.ip == "192.168.1.50"


# ── Phishing email ────────────────────────────────────────────────────────────
def test_parse_phishing_basic():
    parsed = parse_email_file(os.path.join(DATA_DIR, 'phishing_basic.eml'))

    assert parsed.headers.from_address == "IT Support <admin@micros0ft-support.com>"
    assert parsed.headers.reply_to is not None
    assert "micros0ft-support.com" in parsed.headers.reply_to
    assert "https://micros0ft-support.com/login" in parsed.urls
    assert parsed.body.html is not None
    assert "Your password will expire" in parsed.body.html

    # Single relay hop
    assert len(parsed.received_chain) == 1
    assert parsed.received_chain[0].ip == "103.103.103.103"
    assert "attacker.com" in parsed.received_chain[0].hostname


# ── Spoofed-headers / BEC email ───────────────────────────────────────────────
def test_parse_spoofed_headers():
    parsed = parse_email_file(os.path.join(DATA_DIR, 'spoofed_headers.eml'))

    # From claims to be CEO, but Return-Path reveals real sender
    assert parsed.headers.from_address == "CEO <ceo@company.com>"
    assert parsed.headers.return_path == "<spammer@shady-server.net>"
    # Reply-To diverts responses to attacker
    assert parsed.headers.reply_to is not None
    assert "gmail.com" in parsed.headers.reply_to

    assert len(parsed.received_chain) == 1
    assert parsed.received_chain[0].ip == "185.185.185.185"
    assert "shady-server.net" in parsed.received_chain[0].hostname

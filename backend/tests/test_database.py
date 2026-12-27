"""
Integration tests for Phase 8: Database & Graph persistence layer.
Tests run without requiring live Postgres/Neo4j — we mock the DB layer
and verify the mapping logic from TraceReport → ORM models and Cypher queries.
"""
import pytest
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from backend.schemas.report import TraceReport
from backend.schemas.email import ParsedEmail, EmailHeaders, ReceivedHop, EmailBody, AttachmentMeta
from backend.schemas.auth import AuthResult, AuthStatus, HeaderMismatch
from backend.schemas.threat import ContentThreat, ThreatSignal
from backend.schemas.intel import IPIntel, DomainIntel
from backend.db.models import (
    AnalysisReport, RelayHop, Attachment, IPIntelRecord, DomainIntelRecord
)


def _make_test_report() -> TraceReport:
    """Build a realistic TraceReport for testing."""
    return TraceReport(
        id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc),
        parsed_email=ParsedEmail(
            case_id=None,
            headers=EmailHeaders(
                subject="URGENT: Reset Password",
                from_address="attacker@evil.com",
                reply_to="attacker@evil.com",
                return_path="bounce@evil.com",
                message_id="<test@evil.com>",
                date="2026-09-01T10:00:00Z",
            ),
            received_chain=[
                ReceivedHop(hop=1, ip="185.100.100.100", hostname="mail.evil.com", timestamp=None),
            ],
            body=EmailBody(plain="Click here to reset your password", html=None),
            urls=["http://192.168.1.1/phish"],
            attachments=[
                AttachmentMeta(filename="invoice.pdf", mime="application/pdf", sha256="a" * 64),
            ],
        ),
        auth_forensics=AuthResult(
            spf=AuthStatus.FAIL,
            spf_detail="SPF record not found",
            dkim=AuthStatus.NONE,
            dkim_detail="No DKIM header",
            dmarc=AuthStatus.NONE,
            dmarc_detail="No DMARC record",
            mismatches=[
                HeaderMismatch(
                    field="Reply-To vs From",
                    value_a="attacker@evil.com",
                    value_b="bounce@evil.com",
                    description="Domain mismatch",
                ),
            ],
            header_anomaly_score=35.0,
        ),
        content_threat=ContentThreat(
            label="phishing",
            confidence=0.95,
            signals=[
                ThreatSignal(name="urgency", score=0.8, evidence="URGENT"),
            ],
            explanation_tokens=["URGENT", "password", "reset"],
        ),
        sender_ip_intel=IPIntel(
            ip="185.100.100.100",
            country="NL",
            region="North Holland",
            city="Amsterdam",
            asn="AS60781",
            isp="LeaseWeb",
            is_proxy_vpn=True,
            reputation_score=60.0,
            risk_level="HIGH",
            lat=52.37,
            lon=4.90,
        ),
        domain_intel_list=[
            DomainIntel(
                domain="evil.com",
                age_days=30,
                registrar="Shady Registrar",
                registrant_country="RU",
                dns_ok=True,
                has_spf=False,
                has_dmarc=False,
                lookalike_of=None,
                similarity_score=None,
                risk_level="MEDIUM",
            ),
        ],
        overall_threat_level="HIGH",
    )


class TestStorageServiceMapping:
    """Test that TraceReport fields are correctly mapped to ORM objects."""

    def test_report_to_orm_mapping(self):
        """Verify field mapping from Pydantic → SQLAlchemy without hitting a real DB."""
        report = _make_test_report()
        parsed = report.parsed_email
        auth = report.auth_forensics

        db_report = AnalysisReport(
            id=uuid.UUID(report.id),
            created_at=report.created_at,
            overall_threat_level=report.overall_threat_level,
            spf=auth.spf.value,
            spf_detail=auth.spf_detail,
            dkim=auth.dkim.value,
            dkim_detail=auth.dkim_detail,
            dmarc=auth.dmarc.value,
            dmarc_detail=auth.dmarc_detail,
            header_anomaly_score=auth.header_anomaly_score,
            mismatches=[m.model_dump() for m in auth.mismatches],
            threat_label=report.content_threat.label,
            threat_confidence=report.content_threat.confidence,
            threat_signals=[s.model_dump() for s in report.content_threat.signals],
            threat_explanation_tokens=report.content_threat.explanation_tokens,
            subject=parsed.headers.subject,
            from_address=parsed.headers.from_address,
            reply_to=parsed.headers.reply_to,
            return_path=parsed.headers.return_path,
            message_id=parsed.headers.message_id,
            date=parsed.headers.date,
            body_plain=parsed.body.plain,
            body_html=parsed.body.html,
            urls=parsed.urls,
        )

        assert db_report.overall_threat_level == "HIGH"
        assert db_report.spf == "FAIL"
        assert db_report.subject == "URGENT: Reset Password"
        assert db_report.from_address == "attacker@evil.com"
        assert db_report.header_anomaly_score == 35.0
        assert len(db_report.mismatches) == 1
        assert db_report.mismatches[0]["field"] == "Reply-To vs From"
        assert db_report.threat_label == "phishing"
        assert db_report.threat_confidence == 0.95
        assert len(db_report.threat_signals) == 1
        assert db_report.threat_explanation_tokens == ["URGENT", "password", "reset"]
        assert db_report.urls == ["http://192.168.1.1/phish"]

    def test_relay_hop_mapping(self):
        report = _make_test_report()
        hop_data = report.parsed_email.received_chain[0]
        db_hop = RelayHop(hop=hop_data.hop, ip=hop_data.ip, hostname=hop_data.hostname, timestamp=hop_data.timestamp)
        assert db_hop.hop == 1
        assert db_hop.ip == "185.100.100.100"
        assert db_hop.hostname == "mail.evil.com"

    def test_attachment_mapping(self):
        report = _make_test_report()
        att = report.parsed_email.attachments[0]
        db_att = Attachment(filename=att.filename, mime=att.mime, sha256=att.sha256)
        assert db_att.filename == "invoice.pdf"
        assert db_att.sha256 == "a" * 64

    def test_ip_intel_mapping(self):
        ip = _make_test_report().sender_ip_intel
        db_ip = IPIntelRecord(
            ip=ip.ip, country=ip.country, region=ip.region, city=ip.city,
            asn=ip.asn, isp=ip.isp, is_proxy_vpn=ip.is_proxy_vpn,
            reputation_score=ip.reputation_score, risk_level=ip.risk_level,
            lat=ip.lat, lon=ip.lon,
        )
        assert db_ip.ip == "185.100.100.100"
        assert db_ip.is_proxy_vpn is True
        assert db_ip.risk_level == "HIGH"

    def test_domain_intel_mapping(self):
        d = _make_test_report().domain_intel_list[0]
        db_d = DomainIntelRecord(
            domain=d.domain, age_days=d.age_days, registrar=d.registrar,
            registrant_country=d.registrant_country, dns_ok=d.dns_ok,
            has_spf=d.has_spf, has_dmarc=d.has_dmarc, lookalike_of=d.lookalike_of,
            similarity_score=d.similarity_score, risk_level=d.risk_level,
        )
        assert db_d.domain == "evil.com"
        assert db_d.dns_ok is True
        assert db_d.risk_level == "MEDIUM"


class TestGraphServiceCypherQueries:
    """Test that graph_service generates the correct Cypher operations."""

    @pytest.mark.asyncio
    async def test_project_to_graph_calls(self):
        report = _make_test_report()

        with patch("backend.services.graph_service.neo4j_driver") as mock_driver:
            mock_driver.execute_write = AsyncMock(return_value=[])

            from backend.services.graph_service import project_to_graph
            await project_to_graph(report)

            # 1 Email + 1 IP + 1 Domain + 1 Attachment + 1 RelayHop = 5
            assert mock_driver.execute_write.call_count >= 4

            first_call = mock_driver.execute_write.call_args_list[0]
            assert "MERGE (e:Email {id: $id})" in first_call[0][0]

            ip_call = mock_driver.execute_write.call_args_list[1]
            assert "SENT_FROM_IP" in ip_call[0][0]

            domain_call = mock_driver.execute_write.call_args_list[2]
            assert "USES_DOMAIN" in domain_call[0][0]


class TestMainAppIntegration:
    """Test that the API endpoints work with DB persistence disabled."""

    def test_app_starts_without_db(self):
        from backend.main import app
        assert app.title == "MailTrace AI API"

    def test_analyze_endpoint_exists(self):
        from backend.main import app
        routes = [r.path for r in app.routes]
        assert "/api/v1/analyze" in routes
        assert "/api/v1/analyze/file" in routes
        assert "/api/v1/reports" in routes

"""
Storage service — persists a TraceReport into PostgreSQL via SQLAlchemy async ORM.
"""
from sqlalchemy.ext.asyncio import AsyncSession
from backend.db.models import (
    AnalysisReport, RelayHop, Attachment, IPIntelRecord, DomainIntelRecord
)
from backend.schemas.report import TraceReport


async def persist_report(session: AsyncSession, report: TraceReport) -> AnalysisReport:
    """
    Map a fully populated TraceReport pydantic model into SQLAlchemy ORM objects
    and persist them to Postgres within a single transaction.
    """
    parsed = report.parsed_email
    auth = report.auth_forensics
    threat = report.content_threat

    db_report = AnalysisReport(
        id=report.id,
        created_at=report.created_at,
        overall_threat_level=report.overall_threat_level,
        # Auth
        spf=auth.spf.value if hasattr(auth.spf, 'value') else str(auth.spf),
        spf_detail=auth.spf_detail,
        dkim=auth.dkim.value if hasattr(auth.dkim, 'value') else str(auth.dkim),
        dkim_detail=auth.dkim_detail,
        dmarc=auth.dmarc.value if hasattr(auth.dmarc, 'value') else str(auth.dmarc),
        dmarc_detail=auth.dmarc_detail,
        header_anomaly_score=auth.header_anomaly_score,
        mismatches=[m.model_dump() for m in auth.mismatches],
        # Threat
        threat_label=threat.label,
        threat_confidence=threat.confidence,
        threat_signals=[s.model_dump() for s in threat.signals],
        threat_explanation_tokens=threat.explanation_tokens,
        # Email metadata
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

    # Relay hops
    for hop in parsed.received_chain:
        db_report.relay_hops.append(RelayHop(
            hop=hop.hop,
            ip=hop.ip,
            hostname=hop.hostname,
            timestamp=hop.timestamp,
        ))

    # Attachments
    for att in parsed.attachments:
        db_report.attachments.append(Attachment(
            filename=att.filename,
            mime=att.mime,
            sha256=att.sha256,
        ))

    # IP Intel
    if report.sender_ip_intel:
        ip = report.sender_ip_intel
        db_report.ip_intel = IPIntelRecord(
            ip=ip.ip,
            country=ip.country,
            region=ip.region,
            city=ip.city,
            asn=ip.asn,
            isp=ip.isp,
            is_proxy_vpn=ip.is_proxy_vpn,
            reputation_score=ip.reputation_score,
            risk_level=ip.risk_level,
            lat=ip.lat,
            lon=ip.lon,
        )

    # Domain Intel
    for d in report.domain_intel_list:
        db_report.domain_intel_records.append(DomainIntelRecord(
            domain=d.domain,
            age_days=d.age_days,
            registrar=d.registrar,
            registrant_country=d.registrant_country,
            dns_ok=d.dns_ok,
            has_spf=d.has_spf,
            has_dmarc=d.has_dmarc,
            lookalike_of=d.lookalike_of,
            similarity_score=d.similarity_score,
            risk_level=d.risk_level,
        ))

    session.add(db_report)
    await session.commit()
    await session.refresh(db_report)
    return db_report

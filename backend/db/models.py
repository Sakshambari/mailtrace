"""
SQLAlchemy ORM models for MailTrace AI.
Maps the TraceReport schema into relational tables.
"""
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Float, Boolean, Integer, DateTime, Text,
    ForeignKey, JSON
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from backend.db.postgres import Base


class AnalysisReport(Base):
    """Master report table — one row per email analysis."""
    __tablename__ = "analysis_reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    overall_threat_level = Column(String(20), nullable=False)  # LOW/MEDIUM/HIGH/CRITICAL

    # Auth forensics (inline, not a separate table)
    spf = Column(String(20), default="NONE")
    spf_detail = Column(Text, nullable=True)
    dkim = Column(String(20), default="NONE")
    dkim_detail = Column(Text, nullable=True)
    dmarc = Column(String(20), default="NONE")
    dmarc_detail = Column(Text, nullable=True)
    header_anomaly_score = Column(Float, default=0.0)
    mismatches = Column(JSON, default=list)  # Stored as JSON array

    # Content threat (inline)
    threat_label = Column(String(50), default="benign")
    threat_confidence = Column(Float, default=0.0)
    threat_signals = Column(JSON, default=list)
    threat_explanation_tokens = Column(JSON, default=list)

    # Email metadata
    subject = Column(Text, nullable=True)
    from_address = Column(String(255), nullable=True)
    reply_to = Column(String(255), nullable=True)
    return_path = Column(String(255), nullable=True)
    message_id = Column(String(500), nullable=True)
    date = Column(String(100), nullable=True)
    body_plain = Column(Text, nullable=True)
    body_html = Column(Text, nullable=True)
    urls = Column(JSON, default=list)

    # Relationships
    relay_hops = relationship("RelayHop", back_populates="report", cascade="all, delete-orphan")
    attachments = relationship("Attachment", back_populates="report", cascade="all, delete-orphan")
    ip_intel = relationship("IPIntelRecord", back_populates="report", uselist=False, cascade="all, delete-orphan")
    domain_intel_records = relationship("DomainIntelRecord", back_populates="report", cascade="all, delete-orphan")


class RelayHop(Base):
    """SMTP relay chain hops."""
    __tablename__ = "relay_hops"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_id = Column(UUID(as_uuid=True), ForeignKey("analysis_reports.id"), nullable=False)
    hop = Column(Integer, nullable=False)
    ip = Column(String(45), nullable=True)
    hostname = Column(String(255), nullable=True)
    timestamp = Column(String(100), nullable=True)

    report = relationship("AnalysisReport", back_populates="relay_hops")


class Attachment(Base):
    """Email attachment metadata."""
    __tablename__ = "attachments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_id = Column(UUID(as_uuid=True), ForeignKey("analysis_reports.id"), nullable=False)
    filename = Column(String(500), nullable=False)
    mime = Column(String(100), nullable=False)
    sha256 = Column(String(64), nullable=False)

    report = relationship("AnalysisReport", back_populates="attachments")


class IPIntelRecord(Base):
    """IP intelligence data linked to a report."""
    __tablename__ = "ip_intel"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_id = Column(UUID(as_uuid=True), ForeignKey("analysis_reports.id"), nullable=False)
    ip = Column(String(45), nullable=False)
    country = Column(String(100), nullable=True)
    region = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    asn = Column(String(50), nullable=True)
    isp = Column(String(200), nullable=True)
    is_proxy_vpn = Column(Boolean, default=False)
    reputation_score = Column(Float, default=50.0)
    risk_level = Column(String(20), default="LOW")
    lat = Column(Float, nullable=True)
    lon = Column(Float, nullable=True)

    report = relationship("AnalysisReport", back_populates="ip_intel")


class DomainIntelRecord(Base):
    """Domain intelligence data linked to a report."""
    __tablename__ = "domain_intel"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_id = Column(UUID(as_uuid=True), ForeignKey("analysis_reports.id"), nullable=False)
    domain = Column(String(255), nullable=False)
    age_days = Column(Integer, nullable=True)
    registrar = Column(String(255), nullable=True)
    registrant_country = Column(String(100), nullable=True)
    dns_ok = Column(Boolean, default=True)
    has_spf = Column(Boolean, default=False)
    has_dmarc = Column(Boolean, default=False)
    lookalike_of = Column(String(255), nullable=True)
    similarity_score = Column(Float, nullable=True)
    risk_level = Column(String(20), default="LOW")

    report = relationship("AnalysisReport", back_populates="domain_intel_records")

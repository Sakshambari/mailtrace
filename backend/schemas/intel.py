from pydantic import BaseModel
from typing import Optional, List


class IPIntel(BaseModel):
    ip: str
    country: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    isp: Optional[str] = None
    is_proxy_vpn: bool = False
    reputation_score: float = 0.0    # 0 = clean, 100 = highly malicious
    risk_level: str = "LOW"          # LOW / MEDIUM / HIGH / CRITICAL
    lat: Optional[float] = None
    lon: Optional[float] = None


class DomainIntel(BaseModel):
    domain: str
    age_days: Optional[int] = None
    registrar: Optional[str] = None
    registrant_country: Optional[str] = None
    dns_ok: bool = True
    has_spf: bool = False
    has_dmarc: bool = False
    lookalike_of: Optional[str] = None
    similarity_score: Optional[float] = None  # 0.0–1.0
    risk_level: str = "LOW"

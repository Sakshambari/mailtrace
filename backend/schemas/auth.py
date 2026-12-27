from pydantic import BaseModel
from typing import List, Optional
from enum import Enum


class AuthStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NEUTRAL = "NEUTRAL"
    NONE = "NONE"
    SOFTFAIL = "SOFTFAIL"
    TEMPERROR = "TEMPERROR"
    PERMERROR = "PERMERROR"


class HeaderMismatch(BaseModel):
    field: str
    value_a: str
    value_b: str
    description: str


class AuthResult(BaseModel):
    spf: AuthStatus = AuthStatus.NONE
    spf_detail: Optional[str] = None
    dkim: AuthStatus = AuthStatus.NONE
    dkim_detail: Optional[str] = None
    dmarc: AuthStatus = AuthStatus.NONE
    dmarc_detail: Optional[str] = None
    mismatches: List[HeaderMismatch] = []
    header_anomaly_score: float = 0.0  # 0–100; higher = more anomalous

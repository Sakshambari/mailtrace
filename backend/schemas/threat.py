from pydantic import BaseModel
from typing import List, Optional
from enum import Enum


class ThreatLabel(str, Enum):
    BENIGN = "benign"
    PHISHING = "phishing"
    BEC = "bec"
    CREDENTIAL_HARVESTING = "credential_harvesting"
    FAKE_INVOICE = "fake_invoice"
    MALWARE_DELIVERY = "malware_delivery"


class ThreatSignal(BaseModel):
    name: str          # e.g. "urgency", "impersonation", "financial_request"
    score: float       # 0.0–1.0
    evidence: str      # the matched text/pattern


class ContentThreat(BaseModel):
    label: ThreatLabel
    confidence: float                   # 0.0–1.0
    signals: List[ThreatSignal] = []
    explanation_tokens: List[str] = []  # top contributing terms

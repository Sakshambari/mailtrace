from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime
from backend.schemas.email import ParsedEmail
from backend.schemas.auth import AuthResult
from backend.schemas.threat import ContentThreat
from backend.schemas.intel import IPIntel, DomainIntel


class TraceReport(BaseModel):
    id: str
    created_at: datetime = datetime.now()
    
    # 1. Parsed representation
    parsed_email: ParsedEmail
    
    # 2. Authentication & Header Forensics
    auth_forensics: AuthResult
    
    # 3. AI Content Threat
    content_threat: ContentThreat
    
    # 4. Intelligence Lookups
    sender_ip_intel: Optional[IPIntel] = None
    domain_intel_list: List[DomainIntel] = []
    
    # Overall summary
    overall_threat_level: str = "LOW"  # LOW, MEDIUM, HIGH, CRITICAL
    

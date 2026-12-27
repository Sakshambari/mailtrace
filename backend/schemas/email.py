from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime


class EmailHeaders(BaseModel):
    # Use field name directly (no alias) to avoid Pydantic v2 alias confusion
    subject: Optional[str] = None
    from_address: Optional[str] = None
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    message_id: Optional[str] = None
    date: Optional[datetime] = None

    model_config = {"populate_by_name": True}


class ReceivedHop(BaseModel):
    hop: int
    ip: Optional[str] = None
    hostname: Optional[str] = None
    timestamp: Optional[datetime] = None


class EmailBody(BaseModel):
    plain: Optional[str] = None
    html: Optional[str] = None


class AttachmentMeta(BaseModel):
    filename: str
    mime: str
    sha256: str


class ParsedEmail(BaseModel):
    case_id: Optional[str] = None
    headers: EmailHeaders
    received_chain: List[ReceivedHop] = []
    body: EmailBody
    urls: List[str] = []
    attachments: List[AttachmentMeta] = []

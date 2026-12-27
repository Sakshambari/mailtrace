import hashlib
import re
from typing import Optional

import mailparser
from urlextract import URLExtract

from backend.schemas.email import (
    ParsedEmail,
    EmailHeaders,
    ReceivedHop,
    EmailBody,
    AttachmentMeta,
)

extractor = URLExtract()


def _format_address(addr_list: list) -> Optional[str]:
    """Convert mailparser address list [(name, email), ...] to 'Name <email>' string."""
    if not addr_list:
        return None
    name, email = addr_list[0]
    if name:
        return f"{name} <{email}>"
    return email


def parse_email_file(file_path: str, case_id: Optional[str] = None) -> ParsedEmail:
    mail = mailparser.parse_from_file(file_path)
    return _build_parsed_email(mail, case_id)


def parse_email_content(content: str, case_id: Optional[str] = None) -> ParsedEmail:
    mail = mailparser.parse_from_string(content)
    return _build_parsed_email(mail, case_id)


def _build_parsed_email(mail, case_id: Optional[str] = None) -> ParsedEmail:
    headers_dict = mail.headers  # Title-case keys e.g. 'From', 'Reply-To'

    # 1. Core headers - use mailparser's typed properties where available
    subject = mail.subject
    from_address = _format_address(mail.from_)
    reply_to = _format_address(mail.reply_to) if mail.reply_to else headers_dict.get("Reply-To")
    reply_to = reply_to or None  # a missing header can come back as ""
    return_path = headers_dict.get("Return-Path")
    message_id = headers_dict.get("Message-ID")
    date_val = mail.date

    # 2. Relay chain - mail.received is a list of dicts; index 0 is most recent
    # We reverse it so hop 1 is closest to the original sender
    received_chain = []
    hop_idx = 1
    for rec in reversed(mail.received):
        ip_match = None
        hostname = None

        from_str = rec.get("from", "")
        if from_str:
            parts = from_str.split()
            hostname = parts[0] if parts else None

            # Try bracketed IP first: "hostname [x.x.x.x]"
            ip_bracket = re.search(r'\[([\d\.]+)\]', from_str)
            if ip_bracket:
                ip_match = ip_bracket.group(1)
            else:
                # mailparser formats as "hostname hostname ip" — last token may be bare IP
                ip_bare = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})(?:\s|$)', from_str)
                if ip_bare:
                    ip_match = ip_bare.group(1)

        timestamp = rec.get("date_utc")

        received_chain.append(ReceivedHop(
            hop=hop_idx,
            ip=ip_match,
            hostname=hostname,
            timestamp=timestamp,
        ))
        hop_idx += 1

    # 3. Body
    body_plain = "\n".join(mail.text_plain) if mail.text_plain else None
    body_html = "\n".join(mail.text_html) if mail.text_html else None

    # 4. URLs - extract from both plain and HTML
    urls = set()
    if body_plain:
        urls.update(extractor.find_urls(body_plain))
    if body_html:
        urls.update(extractor.find_urls(body_html))

    # 5. Attachments with SHA-256 hashes
    attachments = []
    for att in mail.attachments:
        payload = att.get("payload", "")
        h = hashlib.sha256()
        try:
            h.update(payload.encode("utf-8", errors="ignore"))
        except Exception:
            pass

        attachments.append(AttachmentMeta(
            filename=att.get("filename", "unknown"),
            mime=att.get("mail_content_type", "application/octet-stream"),
            sha256=h.hexdigest(),
        ))

    return ParsedEmail(
        case_id=case_id,
        headers=EmailHeaders(
            subject=subject,
            from_address=from_address,
            reply_to=reply_to,
            return_path=return_path,
            message_id=message_id,
            date=date_val,
        ),
        received_chain=received_chain,
        body=EmailBody(plain=body_plain, html=body_html),
        urls=sorted(urls),
        attachments=attachments,
    )

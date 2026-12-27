"""
Engine 6 — AI/NLP Content Threat Detection (Phase 10 LLM Integration)

This engine uses the Google Gemini LLM API for deep semantic threat analysis.
If the GEMINI_API_KEY is not configured, it falls back to the baseline heuristic classifier.
"""

import os
import json
import re
from typing import Optional
from backend.schemas.threat import ContentThreat, ThreatLabel, ThreatSignal

# ─── LLM Setup ───────────────────────────────────────────────────────────────

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")

if GEMINI_API_KEY:
    try:
        import google.generativeai as genai
        genai.configure(api_key=GEMINI_API_KEY)
        # Using gemini-1.5-flash for fast text classification
        llm_model = genai.GenerativeModel('gemini-1.5-flash')
        LLM_ENABLED = True
    except ImportError:
        LLM_ENABLED = False
else:
    LLM_ENABLED = False

# ─── Heuristic Fallback Patterns ─────────────────────────────────────────────

URGENCY_PATTERNS = [
    (r'\burgent\b', 0.7), (r'\bimmediately\b', 0.8), (r'\basap\b', 0.6),
    (r'\bexpir(e|es|ed|ing|y)\b', 0.7), (r'\bsuspend(ed)?\b', 0.7),
    (r'\bact\s+now\b', 0.8), (r'\baction\s+required\b', 0.7),
    (r'\bfinal\s+notice\b', 0.9), (r'\bwarning\b', 0.6),
    (r'\boverdue\b', 0.7), (r'\btermination\b', 0.8),
    (r'\baccount\s+restricted\b', 0.9), (r'\bwithin\s+24\s+hours\b', 0.8)
]
IMPERSONATION_PATTERNS = [
    (r'\b(IT\s+Support|Help\s*Desk|Administrator)\b', 0.5),
    (r'\b(CEO|CFO|CTO|Director)\b', 0.6), (r'\b(security\s+team)\b', 0.6),
    (r'\b(HR\s+Department|Human\s+Resources)\b', 0.5),
    (r'\b(Legal\s+Team)\b', 0.6), (r'\b(System\s+Administrator)\b', 0.7),
    (r'\b(Microsoft\s+Support|Google\s+Support)\b', 0.8)
]
FINANCIAL_PATTERNS = [
    (r'\bwire\s+transfer\b', 0.9), (r'\b\$\s?\d[\d,]*\b', 0.7),
    (r'\binvoice\b', 0.7), (r'\bpayment\b', 0.6), (r'\bbank\s+account\b', 0.8),
    (r'\bbitcoin\b', 0.9), (r'\bcrypto\b', 0.8), (r'\bwallet\b', 0.7),
    (r'\bgift\s+card\b', 0.9), (r'\bswift\s+code\b', 0.8),
    (r'\brouting\s+number\b', 0.8), (r'\bACH\s+transfer\b', 0.9)
]
CREDENTIAL_PATTERNS = [
    (r'\bpassword\b', 0.7), (r'\blog\s*in\b', 0.5), (r'\bverif(y|ication)\b', 0.6),
    (r'\bconfirm\s+(your|identity|account)\b', 0.7), (r'\breset\b', 0.5),
    (r'\bmulti-factor\b', 0.6), (r'\bMFA\b', 0.6), (r'\b2FA\b', 0.6),
    (r'\bauthenticate\b', 0.5), (r'\bupdate\s+billing\b', 0.8)
]
SUSPICIOUS_LINK_PATTERNS = [
    (r'https?://[\w\.\-]+\.(xyz|top|tk|ml|ga|cf|pw|click|link|zip|mov)\b', 0.8),
    (r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 0.9),
    (r'https?://bit\.ly/[\w]+', 0.7), (r'https?://tinyurl\.com/[\w]+', 0.7),
    (r'https?://[\w\.\-]+\.ngrok\.io', 0.9)
]

# ─── Main classifier ─────────────────────────────────────────────────────────

def classify_content(
    subject: Optional[str],
    body_plain: Optional[str],
    body_html: Optional[str],
    urls: list[str] = [],
    gemini_key: str = None,
) -> ContentThreat:
    """Classify email content. Tries LLM first, falls back to heuristics."""
    text = " ".join(filter(None, [subject, body_plain, body_html]))
    
    key_to_use = gemini_key or GEMINI_API_KEY
    if key_to_use and text.strip():
        try:
            import google.generativeai as genai
            genai.configure(api_key=key_to_use)
            return _classify_with_llm(subject, text, urls)
        except ImportError:
            print("google.generativeai not installed")
        except Exception as e:
            print(f"LLM Classification failed, falling back to heuristics: {e}")
            
    return _classify_with_heuristics(subject, body_plain, body_html, urls)


def _classify_with_llm(subject: Optional[str], text: str, urls: list[str]) -> ContentThreat:
    """Use Gemini to perform semantic classification."""
    prompt = f"""
    You are an expert cybersecurity forensic analyst. Analyze the following email content and classify its threat level with 99% accuracy.
    
    Email to Analyze:
    Subject: {subject}
    Body: {text[:2000]}
    URLs present: {urls}
    
    Labels: [benign, phishing, bec, credential_harvesting, fake_invoice, malware_delivery]
    
    Few-Shot Examples for perfect classification:
    Example 1:
    Subject: Urgent: Update your Office365 Password
    Body: Your password expires in 24 hours. Click here to verify your identity.
    Label: credential_harvesting
    
    Example 2:
    Subject: Wire Transfer Request - Project X
    Body: Hi, I am in a meeting. I need you to initiate a wire transfer of $50,000 to the following vendor account immediately. Regards, CEO.
    Label: bec
    
    Example 3:
    Subject: Invoice #84729 Attached
    Body: Please find attached the invoice for the software subscription.
    Label: fake_invoice (if unexpected or from unknown sender), otherwise benign.
    
    Respond STRICTLY in this JSON format:
    {{
        "label": "exact_label_here",
        "confidence": 0.98,
        "signals": [
            {{"name": "urgency", "score": 0.9, "evidence": "expires in 24 hours"}}
        ],
        "explanation_tokens": ["password", "verify", "expires"]
    }}
    """
    
    import google.generativeai as genai
    model = genai.GenerativeModel('gemini-1.5-flash')
    response = model.generate_content(prompt)
    
    # Extract JSON from response (in case of markdown blocks)
    content = response.text
    if "```json" in content:
        content = content.split("```json")[1].split("```")[0].strip()
    elif "```" in content:
        content = content.split("```")[1].strip()
        
    data = json.loads(content)
    
    # Map label to Enum safely
    try:
        label = ThreatLabel(data.get("label", "benign"))
    except ValueError:
        label = ThreatLabel.BENIGN
        
    signals = [
        ThreatSignal(name=s.get("name", "unknown"), score=s.get("score", 0.0), evidence=s.get("evidence", ""))
        for s in data.get("signals", [])
    ]
    
    return ContentThreat(
        label=label,
        confidence=float(data.get("confidence", 0.0)),
        signals=signals,
        explanation_tokens=data.get("explanation_tokens", []),
    )


def _classify_with_heuristics(
    subject: Optional[str],
    body_plain: Optional[str],
    body_html: Optional[str],
    urls: list[str] = [],
) -> ContentThreat:
    """Fallback heuristic classifier."""
    text = " ".join(filter(None, [subject, body_plain, body_html])).lower()
    signals = []
    explanation_tokens = []

    u_score = _extract_signals(text, URGENCY_PATTERNS, "urgency", signals, explanation_tokens)
    i_score = _extract_signals(text, IMPERSONATION_PATTERNS, "impersonation", signals, explanation_tokens)
    f_score = _extract_signals(text, FINANCIAL_PATTERNS, "financial_request", signals, explanation_tokens)
    c_score = _extract_signals(text, CREDENTIAL_PATTERNS, "credential_harvesting", signals, explanation_tokens)
    s_score = _extract_signals(" ".join(urls), SUSPICIOUS_LINK_PATTERNS, "suspicious_link", signals, explanation_tokens)

    scores = {
        ThreatLabel.PHISHING: (u_score * 0.3 + i_score * 0.2 + c_score * 0.3 + s_score * 0.2),
        ThreatLabel.BEC: (i_score * 0.35 + f_score * 0.4 + u_score * 0.25),
        ThreatLabel.CREDENTIAL_HARVESTING: (c_score * 0.5 + u_score * 0.2 + s_score * 0.3),
        ThreatLabel.FAKE_INVOICE: (f_score * 0.6 + i_score * 0.2 + u_score * 0.2),
        ThreatLabel.MALWARE_DELIVERY: (s_score * 0.6 + u_score * 0.2 + i_score * 0.2),
    }

    best_label = max(scores, key=scores.get)
    best_score = scores[best_label]

    if best_score < 0.15:
        return ContentThreat(
            label=ThreatLabel.BENIGN,
            confidence=round(1.0 - best_score, 3),
            signals=signals,
            explanation_tokens=explanation_tokens[:5],
        )

    return ContentThreat(
        label=best_label,
        confidence=round(min(best_score * 1.5, 1.0), 3),
        signals=signals,
        explanation_tokens=explanation_tokens[:10],
    )


def _extract_signals(text: str, patterns: list[tuple[str, float]], name: str, signals: list, tokens: list) -> float:
    max_score = 0.0
    for pattern, weight in patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if matches:
            evidence = matches[0] if isinstance(matches[0], str) else matches[0][0] if matches[0] else ""
            signals.append(ThreatSignal(name=name, score=weight, evidence=evidence))
            tokens.append(evidence)
            max_score = max(max_score, weight)
    return max_score

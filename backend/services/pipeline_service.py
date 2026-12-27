import uuid
from typing import Optional
from datetime import datetime
import concurrent.futures

from backend.schemas.report import TraceReport
from backend.services.parser_service import parse_email_content
from backend.services.auth_forensics_service import analyze_auth
from backend.services.threat_classifier_service import classify_content
from backend.services.intel_service import lookup_ip, lookup_domain


def run_pipeline(raw_email: str, gemini_key: str = None, vt_key: str = None) -> TraceReport:
    """
    Orchestrates Engines 1-5 to produce a unified TraceReport.
    Executes heavy external API lookups and threat classification concurrently
    to significantly speed up analysis time.
    """
    report_id = str(uuid.uuid4())
    
    # 1. Parse Email (Must be synchronous as other steps depend on it)
    parsed = parse_email_content(raw_email, case_id=report_id)
    
    # Extract outer-most sender IP for auth and IP intel
    sender_ip = None
    if parsed.received_chain:
        # First hop in the list is innermost (sender side) in our parser
        sender_ip = parsed.received_chain[0].ip
        
    # Prepare domains to lookup
    domains_to_lookup = set()
    
    def extract_domain_from_email(email_str: str) -> Optional[str]:
        if not email_str: return None
        import re
        match = re.search(r'[\w.\-+]+@([\w.\-]+)', email_str)
        if match: return match.group(1).lower()
        return None

    if parsed.headers.from_address:
        dom = extract_domain_from_email(parsed.headers.from_address)
        if dom: domains_to_lookup.add(dom)
    if parsed.headers.reply_to:
        dom = extract_domain_from_email(parsed.headers.reply_to)
        if dom: domains_to_lookup.add(dom)
    if parsed.headers.return_path:
        dom = extract_domain_from_email(parsed.headers.return_path)
        if dom: domains_to_lookup.add(dom)
        
    # Extract domains from URLs
    for url in parsed.urls:
        import urllib.parse
        parsed_url = urllib.parse.urlparse(url)
        if parsed_url.netloc:
            domains_to_lookup.add(parsed_url.netloc.lower())

    # 2. Run independent engines concurrently using a ThreadPool
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        # Submit Auth check
        future_auth = executor.submit(analyze_auth, raw_email, sender_ip)
        
        # Submit Threat Classification (LLM Call)
        future_threat = executor.submit(
            classify_content,
            parsed.headers.from_address,
            parsed.body.plain,
            parsed.body.html,
            parsed.urls,
            gemini_key
        )
        
        # Submit IP Intel (IP-API Call)
        future_ip = executor.submit(lookup_ip, sender_ip) if sender_ip else None
        
        # Submit Domain Intel (VirusTotal Calls)
        future_domains = {dom: executor.submit(lookup_domain, dom, vt_key) for dom in domains_to_lookup}
        
        # Await results
        auth = future_auth.result()
        threat = future_threat.result()
        sender_ip_intel = future_ip.result() if future_ip else None
        domain_intel_list = [future_domains[dom].result() for dom in domains_to_lookup]

    # 5. Overall Threat Assessment
    # Simple heuristic to compute overall threat level
    score = 0
    
    # Auth weight
    if auth.spf == "FAIL" or auth.dkim == "FAIL" or auth.dmarc == "FAIL":
        score += 3
    if auth.header_anomaly_score > 30:
        score += 2
        
    # Threat classifier weight
    if threat.label != "benign":
        score += 4 * threat.confidence
        
    # Intel weight
    if sender_ip_intel and sender_ip_intel.risk_level in ["HIGH", "CRITICAL"]:
        score += 3
    for di in domain_intel_list:
        if di.risk_level in ["HIGH", "CRITICAL"]:
            score += 3
            break # Only add once
            
    if score >= 7:
        overall_level = "CRITICAL"
    elif score >= 5:
        overall_level = "HIGH"
    elif score >= 3:
        overall_level = "MEDIUM"
    else:
        overall_level = "LOW"
        
    return TraceReport(
        id=report_id,
        parsed_email=parsed,
        auth_forensics=auth,
        content_threat=threat,
        sender_ip_intel=sender_ip_intel,
        domain_intel_list=domain_intel_list,
        overall_threat_level=overall_level,
        created_at=datetime.now()
    )

"""
Graph service — projects TraceReport entities into Neo4j for threat-hunting graph queries.

Node Types:
  - Email (id, subject, threat_level, from_address, created_at)
  - IPAddress (ip, country, asn, risk_level)
  - Domain (domain, risk_level, lookalike_of)
  - AttachmentHash (sha256, filename, mime)

Relationship Types:
  - (Email)-[:SENT_FROM_IP]->(IPAddress)
  - (Email)-[:USES_DOMAIN]->(Domain)
  - (Email)-[:CONTAINS_ATTACHMENT]->(AttachmentHash)
  - (Domain)-[:LOOKALIKE_OF]->(Domain)
"""
from backend.db.neo4j_driver import neo4j_driver
from backend.schemas.report import TraceReport


async def project_to_graph(report: TraceReport):
    """
    Create/merge nodes and relationships in Neo4j from a TraceReport.
    Uses MERGE to avoid duplicates — e.g. if the same IP appears across
    multiple phishing emails, it creates a single IPAddress node with
    multiple inbound relationships.
    """
    report_id = str(report.id)
    parsed = report.parsed_email
    threat_level = report.overall_threat_level

    # 1. Create Email node
    await neo4j_driver.execute_write(
        """
        MERGE (e:Email {id: $id})
        SET e.subject = $subject,
            e.from_address = $from_address,
            e.threat_level = $threat_level,
            e.threat_label = $threat_label,
            e.created_at = $created_at
        """,
        {
            "id": report_id,
            "subject": parsed.headers.subject or "(No Subject)",
            "from_address": parsed.headers.from_address or "",
            "threat_level": threat_level,
            "threat_label": report.content_threat.label,
            "created_at": str(report.created_at),
        }
    )

    # 2. Create sender IP node and link
    if report.sender_ip_intel:
        ip = report.sender_ip_intel
        await neo4j_driver.execute_write(
            """
            MERGE (ip:IPAddress {ip: $ip})
            SET ip.country = $country,
                ip.asn = $asn,
                ip.isp = $isp,
                ip.risk_level = $risk_level,
                ip.is_proxy_vpn = $is_proxy_vpn,
                ip.reputation_score = $reputation_score
            WITH ip
            MATCH (e:Email {id: $email_id})
            MERGE (e)-[:SENT_FROM_IP]->(ip)
            """,
            {
                "ip": ip.ip,
                "country": ip.country or "",
                "asn": ip.asn or "",
                "isp": ip.isp or "",
                "risk_level": ip.risk_level,
                "is_proxy_vpn": ip.is_proxy_vpn,
                "reputation_score": ip.reputation_score,
                "email_id": report_id,
            }
        )

    # 3. Create Domain nodes and link
    for d in report.domain_intel_list:
        await neo4j_driver.execute_write(
            """
            MERGE (d:Domain {domain: $domain})
            SET d.risk_level = $risk_level,
                d.dns_ok = $dns_ok,
                d.has_spf = $has_spf,
                d.has_dmarc = $has_dmarc,
                d.age_days = $age_days
            WITH d
            MATCH (e:Email {id: $email_id})
            MERGE (e)-[:USES_DOMAIN]->(d)
            """,
            {
                "domain": d.domain,
                "risk_level": d.risk_level,
                "dns_ok": d.dns_ok,
                "has_spf": d.has_spf,
                "has_dmarc": d.has_dmarc,
                "age_days": d.age_days,
                "email_id": report_id,
            }
        )

        # If it's a lookalike, create a LOOKALIKE_OF edge to the legitimate domain
        if d.lookalike_of:
            await neo4j_driver.execute_write(
                """
                MERGE (legit:Domain {domain: $legit_domain})
                WITH legit
                MATCH (fake:Domain {domain: $fake_domain})
                MERGE (fake)-[:LOOKALIKE_OF {similarity: $similarity}]->(legit)
                """,
                {
                    "legit_domain": d.lookalike_of,
                    "fake_domain": d.domain,
                    "similarity": d.similarity_score or 0.0,
                }
            )

    # 4. Create Attachment nodes and link
    for att in parsed.attachments:
        await neo4j_driver.execute_write(
            """
            MERGE (a:AttachmentHash {sha256: $sha256})
            SET a.filename = $filename,
                a.mime = $mime
            WITH a
            MATCH (e:Email {id: $email_id})
            MERGE (e)-[:CONTAINS_ATTACHMENT]->(a)
            """,
            {
                "sha256": att.sha256,
                "filename": att.filename,
                "mime": att.mime,
                "email_id": report_id,
            }
        )

    # 5. Create relay hop IP nodes and link
    for hop in parsed.received_chain:
        if hop.ip:
            await neo4j_driver.execute_write(
                """
                MERGE (ip:IPAddress {ip: $ip})
                SET ip.hostname = $hostname
                WITH ip
                MATCH (e:Email {id: $email_id})
                MERGE (e)-[:RELAYED_THROUGH {hop: $hop}]->(ip)
                """,
                {
                    "ip": hop.ip,
                    "hostname": hop.hostname or "",
                    "email_id": report_id,
                    "hop": hop.hop,
                }
            )

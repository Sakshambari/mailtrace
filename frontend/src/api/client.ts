const API_BASE = 'http://localhost:8000';

export interface TraceReport {
  id: string;
  created_at: string;
  parsed_email: ParsedEmail;
  auth_forensics: AuthResult;
  content_threat: ContentThreat;
  sender_ip_intel: IPIntel | null;
  domain_intel_list: DomainIntel[];
  overall_threat_level: string;
}

export interface ParsedEmail {
  case_id: string | null;
  headers: EmailHeaders;
  received_chain: ReceivedHop[];
  body: EmailBody;
  urls: string[];
  attachments: AttachmentMeta[];
}

export interface EmailHeaders {
  subject: string | null;
  from_address: string | null;
  reply_to: string | null;
  return_path: string | null;
  message_id: string | null;
  date: string | null;
}

export interface ReceivedHop {
  hop: number;
  ip: string | null;
  hostname: string | null;
  timestamp: string | null;
}

export interface EmailBody {
  plain: string | null;
  html: string | null;
}

export interface AttachmentMeta {
  filename: string;
  mime: string;
  sha256: string;
}

export interface AuthResult {
  spf: string;
  spf_detail: string | null;
  dkim: string;
  dkim_detail: string | null;
  dmarc: string;
  dmarc_detail: string | null;
  mismatches: HeaderMismatch[];
  header_anomaly_score: number;
}

export interface HeaderMismatch {
  field: string;
  value_a: string;
  value_b: string;
  description: string;
}

export interface ContentThreat {
  label: string;
  confidence: number;
  signals: ThreatSignal[];
  explanation_tokens: string[];
}

export interface ThreatSignal {
  name: string;
  score: number;
  evidence: string;
}

export interface IPIntel {
  ip: string;
  country: string | null;
  region: string | null;
  city: string | null;
  asn: string | null;
  isp: string | null;
  is_proxy_vpn: boolean;
  reputation_score: number;
  risk_level: string;
  lat: number | null;
  lon: number | null;
}

export interface DomainIntel {
  domain: string;
  age_days: number | null;
  registrar: string | null;
  registrant_country: string | null;
  dns_ok: boolean;
  has_spf: boolean;
  has_dmarc: boolean;
  lookalike_of: string | null;
  similarity_score: number | null;
  risk_level: string;
}

export interface ReportSummary {
  id: string;
  created_at: string;
  subject: string | null;
  from_address: string | null;
  overall_threat_level: string;
  threat_label: string;
}

function getHeaders(extraHeaders: Record<string, string> = {}) {
  const geminiKey = localStorage.getItem('gemini_api_key');
  const vtKey = localStorage.getItem('vt_api_key');
  
  const headers: Record<string, string> = { ...extraHeaders };
  if (geminiKey) headers['X-Gemini-Key'] = geminiKey;
  if (vtKey) headers['X-VT-Key'] = vtKey;
  
  return headers;
}

export async function analyzeEmailText(rawEmail: string): Promise<TraceReport> {
  const res = await fetch(`${API_BASE}/api/v1/analyze`, {
    method: 'POST',
    headers: getHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ raw_email: rawEmail }),
  });
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

export async function analyzeEmailFile(file: File): Promise<TraceReport> {
  const formData = new FormData();
  formData.append('file', file);
  const res = await fetch(`${API_BASE}/api/v1/analyze/file`, {
    method: 'POST',
    headers: getHeaders(),
    body: formData,
  });
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

export async function getReports(): Promise<ReportSummary[]> {
  const res = await fetch(`${API_BASE}/api/v1/reports`, {
    method: 'GET',
    headers: getHeaders(),
  });
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

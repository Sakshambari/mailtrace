import React from 'react';
import { Globe, Server, MapPin, Wifi, AlertTriangle } from 'lucide-react';
import type { IPIntel, DomainIntel } from '../api/client';

interface IntelCardProps {
  ipIntel: IPIntel | null;
  domainIntel: DomainIntel[];
}

function RiskBadge({ level }: { level: string }) {
  const colors: Record<string, string> = {
    LOW: 'bg-risk-low/15 text-risk-low border-risk-low/30',
    MEDIUM: 'bg-risk-medium/15 text-risk-medium border-risk-medium/30',
    HIGH: 'bg-risk-high/15 text-risk-high border-risk-high/30',
    CRITICAL: 'bg-risk-critical/15 text-risk-critical border-risk-critical/30',
  };
  return (
    <span className={`px-2.5 py-1 rounded-sm text-xs font-bold border ${colors[level] || colors.LOW}`}>
      {level}
    </span>
  );
}

export default function IntelCard({ ipIntel, domainIntel }: IntelCardProps) {
  return (
    <div className="bg-bg-surface rounded-sm border border-border-subtle p-6 space-y-5">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-sm bg-brand-primary/10 flex items-center justify-center">
          <Globe size={22} className="text-brand-primary" />
        </div>
        <div>
          <h3 className="text-text-primary font-semibold text-lg">Intelligence Report</h3>
          <p className="text-text-secondary text-xs">IP geolocation, reputation & domain analysis</p>
        </div>
      </div>

      {/* IP Intelligence */}
      {ipIntel && (
        <div className="bg-bg-surface-alt rounded-sm p-4 border border-border-subtle space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Server size={16} className="text-brand-accent" />
              <span className="text-text-primary font-medium text-sm">Sender IP</span>
            </div>
            <RiskBadge level={ipIntel.risk_level} />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <InfoRow icon={<Wifi size={14} />} label="IP" value={ipIntel.ip} mono />
            <InfoRow icon={<MapPin size={14} />} label="Location" value={[ipIntel.city, ipIntel.region, ipIntel.country].filter(Boolean).join(', ') || 'Unknown'} />
            <InfoRow icon={<Server size={14} />} label="ASN / ISP" value={`${ipIntel.asn || '—'} / ${ipIntel.isp || '—'}`} />
            <InfoRow icon={<AlertTriangle size={14} />} label="Reputation" value={`${ipIntel.reputation_score}/100`} />
          </div>

          {ipIntel.is_proxy_vpn && (
            <div className="bg-risk-high/10 border border-risk-high/20 rounded-sm p-2.5 flex items-center gap-2">
              <AlertTriangle size={14} className="text-risk-high flex-shrink-0" />
              <span className="text-risk-high text-xs font-medium">Detected as Proxy/VPN</span>
            </div>
          )}

          {ipIntel.lat !== null && ipIntel.lon !== null && (
            <div className="text-text-secondary text-xs font-mono">
              📍 {ipIntel.lat.toFixed(4)}, {ipIntel.lon.toFixed(4)}
            </div>
          )}
        </div>
      )}

      {/* Domain Intelligence */}
      {domainIntel.length > 0 && (
        <div className="space-y-3">
          <span className="text-text-primary text-sm font-medium">Domain Analysis</span>
          {domainIntel.map((d, i) => (
            <div key={i} className="bg-bg-surface-alt rounded-sm p-4 border border-border-subtle space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-brand-accent font-mono text-sm">{d.domain}</span>
                <RiskBadge level={d.risk_level} />
              </div>
              <div className="flex flex-wrap gap-2">
                <DnsBadge label="DNS" ok={d.dns_ok} />
                <DnsBadge label="SPF" ok={d.has_spf} />
                <DnsBadge label="DMARC" ok={d.has_dmarc} />
              </div>
              {d.lookalike_of && (
                <div className="bg-risk-critical/10 border border-risk-critical/20 rounded-sm p-2.5 flex items-center gap-2">
                  <AlertTriangle size={14} className="text-risk-critical flex-shrink-0" />
                  <span className="text-risk-critical text-xs">
                    Lookalike of <strong>{d.lookalike_of}</strong>
                    {d.similarity_score !== null && ` (${Math.round(d.similarity_score * 100)}% similar)`}
                  </span>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function InfoRow({ icon, label, value, mono }: { icon: React.ReactNode; label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-start gap-2">
      <span className="text-text-secondary mt-0.5 flex-shrink-0">{icon}</span>
      <div>
        <p className="text-text-secondary text-xs">{label}</p>
        <p className={`text-text-primary text-sm ${mono ? 'font-mono' : ''}`}>{value}</p>
      </div>
    </div>
  );
}

function DnsBadge({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span className={`px-2 py-1 rounded-md text-xs font-medium border ${
      ok ? 'bg-status-pass/10 text-status-pass border-status-pass/30' : 'bg-status-fail/10 text-status-fail border-status-fail/30'
    }`}>
      {label}: {ok ? '✓' : '✗'}
    </span>
  );
}

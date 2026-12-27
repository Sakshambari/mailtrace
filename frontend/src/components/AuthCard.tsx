import React from 'react';
import { Shield, ShieldAlert, ShieldCheck, ShieldX, AlertTriangle, CheckCircle2, XCircle, MinusCircle } from 'lucide-react';
import type { AuthResult } from '../api/client';

interface AuthCardProps {
  auth: AuthResult;
}

function StatusIcon({ status }: { status: string }) {
  switch (status) {
    case 'PASS':
      return <CheckCircle2 size={20} className="text-status-pass" />;
    case 'FAIL':
      return <XCircle size={20} className="text-status-fail" />;
    default:
      return <MinusCircle size={20} className="text-status-neutral" />;
  }
}

function StatusBadge({ status }: { status: string }) {
  const colors: Record<string, string> = {
    PASS: 'bg-status-pass/15 text-status-pass border-status-pass/30',
    FAIL: 'bg-status-fail/15 text-status-fail border-status-fail/30',
  };
  return (
    <span className={`px-2.5 py-1 rounded-sm text-xs font-bold border ${colors[status] || 'bg-status-neutral/15 text-status-neutral border-status-neutral/30'}`}>
      {status}
    </span>
  );
}

export default function AuthCard({ auth }: AuthCardProps) {
  const anomalyColor = auth.header_anomaly_score >= 60
    ? 'text-risk-critical'
    : auth.header_anomaly_score >= 30
    ? 'text-risk-high'
    : auth.header_anomaly_score >= 15
    ? 'text-risk-medium'
    : 'text-risk-low';

  const anomalyBarWidth = Math.min(auth.header_anomaly_score, 100);

  return (
    <div className="bg-bg-surface rounded-sm border border-border-subtle p-6 space-y-5">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-sm bg-brand-primary/10 flex items-center justify-center">
          <Shield size={22} className="text-brand-primary" />
        </div>
        <div>
          <h3 className="text-text-primary font-semibold text-lg">Authentication Forensics</h3>
          <p className="text-text-secondary text-xs">SPF / DKIM / DMARC verification results</p>
        </div>
      </div>

      {/* Auth Checks Grid */}
      <div className="grid grid-cols-3 gap-3">
        {[
          { label: 'SPF', status: auth.spf, detail: auth.spf_detail },
          { label: 'DKIM', status: auth.dkim, detail: auth.dkim_detail },
          { label: 'DMARC', status: auth.dmarc, detail: auth.dmarc_detail },
        ].map((check) => (
          <div key={check.label} className="bg-bg-surface-alt rounded-sm p-4 border border-border-subtle">
            <div className="flex items-center justify-between mb-2">
              <span className="text-text-secondary text-xs font-medium uppercase tracking-wider">{check.label}</span>
              <StatusIcon status={check.status} />
            </div>
            <StatusBadge status={check.status} />
            <p className="text-text-secondary text-xs mt-2 line-clamp-2" title={check.detail || ''}>
              {check.detail || '—'}
            </p>
          </div>
        ))}
      </div>

      {/* Anomaly Score */}
      <div className="bg-bg-surface-alt rounded-sm p-4 border border-border-subtle">
        <div className="flex items-center justify-between mb-3">
          <span className="text-text-secondary text-sm font-medium">Header Anomaly Score</span>
          <span className={`text-2xl font-bold font-mono ${anomalyColor}`}>
            {auth.header_anomaly_score}
          </span>
        </div>
        <div className="w-full h-2 bg-bg-primary rounded-full overflow-hidden">
          <div
              className={`h-full rounded-full transition-all duration-1000 ${
                auth.header_anomaly_score >= 50
                ? 'bg-risk-critical'
                : auth.header_anomaly_score >= 20
                ? 'bg-risk-medium'
                : 'bg-risk-low'
              }`}
            style={{ width: `${anomalyBarWidth}%` }}
          />
        </div>
      </div>

      {/* Header Mismatches */}
      {auth.mismatches.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <AlertTriangle size={16} className="text-risk-high" />
            <span className="text-text-primary text-sm font-medium">Header Mismatches</span>
          </div>
          {auth.mismatches.map((m, i) => (
            <div key={i} className="bg-risk-high/5 border border-risk-high/20 rounded-sm p-3 text-sm">
              <span className="text-risk-high font-medium">{m.field}</span>
              <span className="text-text-secondary mx-2">—</span>
              <span className="text-text-secondary font-mono text-xs">
                {m.value_a} ≠ {m.value_b}
              </span>
              <p className="text-text-secondary text-xs mt-1">{m.description}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

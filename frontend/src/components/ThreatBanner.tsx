import React from 'react';
import type { TraceReport } from '../api/client';
import { ShieldAlert, ShieldCheck, AlertTriangle, Shield } from 'lucide-react';

interface ThreatBannerProps {
  report: TraceReport;
}

const LEVEL_CONFIG: Record<string, { color: string; bg: string; border: string; icon: React.ReactNode; text: string }> = {
  LOW: {
    color: 'text-risk-low',
    bg: 'bg-risk-low/5',
    border: 'border-risk-low/20',
    icon: <ShieldCheck size={28} className="text-risk-low" />,
    text: 'Low Risk — This email appears safe',
  },
  MEDIUM: {
    color: 'text-risk-medium',
    bg: 'bg-risk-medium/5',
    border: 'border-risk-medium/20',
    icon: <Shield size={28} className="text-risk-medium" />,
    text: 'Medium Risk — Some anomalies detected',
  },
  HIGH: {
    color: 'text-risk-high',
    bg: 'bg-risk-high/5',
    border: 'border-risk-high/20',
    icon: <AlertTriangle size={28} className="text-risk-high" />,
    text: 'High Risk — Multiple threat indicators found',
  },
  CRITICAL: {
    color: 'text-risk-critical',
    bg: 'bg-risk-critical/5',
    border: 'border-risk-critical/20',
    icon: <ShieldAlert size={28} className="text-risk-critical" />,
    text: 'Critical Threat — Immediate action required',
  },
};

export default function ThreatBanner({ report }: ThreatBannerProps) {
  const level = report.overall_threat_level;
  const config = LEVEL_CONFIG[level] || LEVEL_CONFIG.LOW;

  return (
    <div className={`rounded-sm p-6 border ${config.bg} ${config.border} flex items-center justify-between`}>
      <div className="flex items-center gap-4">
        <div className={`w-14 h-14 rounded-sm ${config.bg} border ${config.border} flex items-center justify-center`}>
          {config.icon}
        </div>
        <div>
          <h2 className={`text-xl font-bold ${config.color}`}>{config.text}</h2>
          <p className="text-text-secondary text-sm mt-1">
            Case ID: <span className="font-mono text-xs">{report.id}</span>
            {' '}• Analyzed at {new Date(report.created_at).toLocaleString()}
          </p>
        </div>
      </div>
      <div className={`text-4xl font-black font-mono ${config.color}`}>
        {level}
      </div>
    </div>
  );
}

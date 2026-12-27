import React from 'react';
import { Brain, Zap, Eye } from 'lucide-react';
import type { ContentThreat } from '../api/client';

interface ThreatCardProps {
  threat: ContentThreat;
}

const LABEL_CONFIG: Record<string, { color: string; bg: string; icon: string }> = {
  benign: { color: 'text-risk-low', bg: 'bg-risk-low/10 border-risk-low/30', icon: '✓' },
  phishing: { color: 'text-risk-critical', bg: 'bg-risk-critical/10 border-risk-critical/30', icon: '🎣' },
  bec: { color: 'text-risk-high', bg: 'bg-risk-high/10 border-risk-high/30', icon: '🏢' },
  credential_harvesting: { color: 'text-risk-critical', bg: 'bg-risk-critical/10 border-risk-critical/30', icon: '🔑' },
  fake_invoice: { color: 'text-risk-high', bg: 'bg-risk-high/10 border-risk-high/30', icon: '💰' },
  malware_delivery: { color: 'text-risk-critical', bg: 'bg-risk-critical/10 border-risk-critical/30', icon: '🦠' },
};

export default function ThreatCard({ threat }: ThreatCardProps) {
  const config = LABEL_CONFIG[threat.label] || LABEL_CONFIG.benign;
  const confidencePct = Math.round(threat.confidence * 100);

  return (
    <div className="bg-bg-surface rounded-sm border border-border-subtle p-6 space-y-5">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-sm bg-brand-accent/10 flex items-center justify-center">
          <Brain size={22} className="text-brand-accent" />
        </div>
        <div>
          <h3 className="text-text-primary font-semibold text-lg">AI Threat Analysis</h3>
          <p className="text-text-secondary text-xs">Heuristic signal-based classification</p>
        </div>
      </div>

      {/* Classification Banner */}
      <div className={`rounded-sm p-5 border ${config.bg} flex items-center justify-between`}>
        <div className="flex items-center gap-3">
          <span className="text-3xl">{config.icon}</span>
          <div>
            <p className={`font-bold text-xl capitalize ${config.color}`}>
              {threat.label.replace('_', ' ')}
            </p>
            <p className="text-text-secondary text-sm">Classification Result</p>
          </div>
        </div>
        <div className="text-right">
          <p className={`text-3xl font-bold font-mono ${config.color}`}>{confidencePct}%</p>
          <p className="text-text-secondary text-xs">Confidence</p>
        </div>
      </div>

      {/* Signals */}
      {threat.signals.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Zap size={16} className="text-brand-accent" />
            <span className="text-text-primary text-sm font-medium">Detected Signals</span>
            <span className="text-text-secondary text-xs">({threat.signals.length})</span>
          </div>
          <div className="space-y-2 max-h-48 overflow-y-auto pr-2">
            {threat.signals.map((signal, i) => (
              <div key={i} className="bg-bg-surface-alt rounded-sm p-3 border border-border-subtle flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <span className="px-2 py-0.5 rounded-md bg-brand-primary/10 text-brand-primary text-xs font-medium capitalize">
                    {signal.name.replace('_', ' ')}
                  </span>
                  <span className="text-text-secondary text-xs font-mono truncate max-w-[200px]" title={signal.evidence}>
                    "{signal.evidence}"
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="w-16 h-1.5 bg-bg-primary rounded-full overflow-hidden">
                    <div
                      className="h-full bg-brand-accent rounded-full"
                      style={{ width: `${signal.score * 100}%` }}
                    />
                  </div>
                  <span className="text-text-secondary text-xs font-mono w-8">{Math.round(signal.score * 100)}%</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Explanation Tokens */}
      {threat.explanation_tokens.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <Eye size={16} className="text-brand-primary" />
            <span className="text-text-primary text-sm font-medium">Key Indicators</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {threat.explanation_tokens.map((token, i) => (
              <span key={i} className="px-3 py-1.5 rounded-sm bg-bg-surface-alt border border-border-subtle text-text-secondary text-xs font-mono">
                {token}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

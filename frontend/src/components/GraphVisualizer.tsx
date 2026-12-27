import React from 'react';
import { type TraceReport } from '../api/client';
import { Mail, Globe, MapPin } from 'lucide-react';

interface GraphVisualizerProps {
  report: TraceReport;
}

export default function GraphVisualizer({ report }: GraphVisualizerProps) {
  const fromAddress = report.parsed_email.headers.from_address || 'Unknown';
  const domain = fromAddress.includes('@') ? fromAddress.split('@')[1] : 'Unknown Domain';
  const ip = report.sender_ip_intel?.ip || 'Unknown IP';
  const location = report.sender_ip_intel ? `${report.sender_ip_intel.city}, ${report.sender_ip_intel.country}` : 'Unknown Location';

  return (
    <div className="glass-card rounded-xl p-6 overflow-hidden relative group">
      <div className="absolute top-4 left-4">
        <h3 className="text-lg font-semibold text-text-primary">Relationship Graph</h3>
        <p className="text-xs text-text-secondary font-mono mt-1">Neo4j Projection Preview</p>
      </div>

      <div className="flex items-center justify-center h-64 mt-8 relative">
        {/* SVG Connectors */}
        <svg className="absolute inset-0 w-full h-full pointer-events-none" style={{ zIndex: 0 }}>
          <line x1="25%" y1="50%" x2="50%" y2="50%" stroke="var(--color-border-subtle)" strokeWidth="2" strokeDasharray="4 4" className="animate-pulse" />
          <line x1="50%" y1="50%" x2="75%" y2="50%" stroke="var(--color-border-subtle)" strokeWidth="2" strokeDasharray="4 4" className="animate-pulse" />
        </svg>

        <div className="w-full flex items-center justify-between relative z-10 px-8">
          {/* Node 1: Email */}
          <div className="flex flex-col items-center group-hover:-translate-y-2 transition-transform duration-300">
            <div className="w-16 h-16 rounded-full bg-brand-primary/10 border-2 border-brand-primary/40 flex items-center justify-center mb-3 shadow-[0_0_15px_rgba(59,130,246,0.2)]">
              <Mail className="text-brand-primary w-7 h-7" />
            </div>
            <span className="text-xs font-mono text-text-secondary uppercase tracking-wider mb-1">Sender</span>
            <span className="text-sm font-medium text-text-primary max-w-[120px] truncate text-center" title={fromAddress}>
              {fromAddress}
            </span>
          </div>

          {/* Node 2: Domain */}
          <div className="flex flex-col items-center group-hover:-translate-y-2 transition-transform duration-300 delay-75">
            <div className="w-16 h-16 rounded-full bg-risk-medium/10 border-2 border-risk-medium/40 flex items-center justify-center mb-3 shadow-[0_0_15px_rgba(250,204,21,0.2)]">
              <Globe className="text-risk-medium w-7 h-7" />
            </div>
            <span className="text-xs font-mono text-text-secondary uppercase tracking-wider mb-1">Domain</span>
            <span className="text-sm font-medium text-text-primary max-w-[120px] truncate text-center" title={domain}>
              {domain}
            </span>
          </div>

          {/* Node 3: IP / Location */}
          <div className="flex flex-col items-center group-hover:-translate-y-2 transition-transform duration-300 delay-150">
            <div className="w-16 h-16 rounded-full bg-status-fail/10 border-2 border-status-fail/40 flex items-center justify-center mb-3 shadow-[0_0_15px_rgba(244,63,94,0.2)]">
              <MapPin className="text-status-fail w-7 h-7" />
            </div>
            <span className="text-xs font-mono text-text-secondary uppercase tracking-wider mb-1">Origin IP</span>
            <span className="text-sm font-medium text-text-primary max-w-[120px] truncate text-center" title={ip}>
              {ip}
            </span>
            <span className="text-xs text-text-secondary truncate max-w-[120px] text-center mt-1">
              {location}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

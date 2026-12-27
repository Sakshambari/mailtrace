import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Shield, ShieldAlert, ShieldCheck, AlertTriangle, Clock, History, Mail, Search, Filter } from 'lucide-react';
import { getReports, type ReportSummary } from '../api/client';

export default function Reports() {
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  
  const [searchQuery, setSearchQuery] = useState('');
  const [threatFilter, setThreatFilter] = useState<string | null>(null);

  useEffect(() => {
    async function fetchReports() {
      try {
        const data = await getReports();
        setReports(data);
      } catch (err: any) {
        setError(err.message || 'Failed to fetch reports');
      } finally {
        setIsLoading(false);
      }
    }
    fetchReports();
  }, []);

  const getThreatIcon = (level: string) => {
    switch (level) {
      case 'CRITICAL': return <ShieldAlert size={18} className="text-risk-critical" />;
      case 'HIGH': return <AlertTriangle size={18} className="text-risk-high" />;
      case 'MEDIUM': return <Shield size={18} className="text-risk-medium" />;
      default: return <ShieldCheck size={18} className="text-risk-low" />;
    }
  };

  const getThreatColor = (level: string) => {
    switch (level) {
      case 'CRITICAL': return 'text-risk-critical bg-risk-critical/10 border-risk-critical/20';
      case 'HIGH': return 'text-risk-high bg-risk-high/10 border-risk-high/20';
      case 'MEDIUM': return 'text-risk-medium bg-risk-medium/10 border-risk-medium/20';
      default: return 'text-risk-low bg-risk-low/10 border-risk-low/20';
    }
  };

  return (
    <div className="font-sans">
      <main className="animate-in fade-in slide-in-from-bottom-4 duration-500 ease-out">
        <div className="mb-8">
          <h2 className="text-2xl font-bold text-text-primary flex items-center gap-2">
            <History className="text-brand-primary" />
            Analysis History
          </h2>
          <p className="text-text-secondary mt-1">View recently analyzed emails and threat reports.</p>
        </div>

        {/* Threat Trend Summary */}
        {!isLoading && reports.length > 0 && (
          <div className="glass-card rounded-xl p-6 mb-8">
            <h3 className="text-lg font-semibold text-text-primary mb-4">Threat Breakdown</h3>
            <div className="flex items-center h-4 rounded-full overflow-hidden w-full bg-bg-surface-alt">
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => {
                const count = reports.filter((r) => r.overall_threat_level === level).length;
                const percentage = (count / reports.length) * 100;
                if (percentage === 0) return null;
                const bgClass = level === 'CRITICAL' ? 'bg-risk-critical' : level === 'HIGH' ? 'bg-risk-high' : level === 'MEDIUM' ? 'bg-risk-medium' : 'bg-risk-low';
                return (
                  <div key={level} className={`h-full ${bgClass} transition-all duration-500`} style={{ width: `${percentage}%` }} title={`${level}: ${count}`} />
                );
              })}
            </div>
            <div className="flex items-center gap-6 mt-4">
              {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => {
                const count = reports.filter((r) => r.overall_threat_level === level).length;
                if (count === 0) return null;
                const dotClass = level === 'CRITICAL' ? 'bg-risk-critical' : level === 'HIGH' ? 'bg-risk-high' : level === 'MEDIUM' ? 'bg-risk-medium' : 'bg-risk-low';
                return (
                  <div key={level} className="flex items-center gap-2 text-sm text-text-secondary">
                    <span className={`w-3 h-3 rounded-full ${dotClass}`} />
                    {level} ({count})
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {error ? (
          <div className="bg-risk-critical/10 border border-risk-critical/20 rounded-xl p-6 text-center">
            <AlertTriangle className="mx-auto text-risk-critical mb-2" size={32} />
            <p className="text-risk-critical font-medium">Failed to load reports</p>
            <p className="text-text-secondary text-sm mt-1">{error}</p>
            <p className="text-text-secondary text-xs mt-4">Make sure Postgres is running and the database is connected.</p>
          </div>
        ) : isLoading ? (
          <div className="space-y-4">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="glass-card rounded-xl p-6 animate-pulse">
                <div className="h-6 w-1/3 bg-bg-surface-alt rounded mb-3"></div>
                <div className="h-4 w-1/4 bg-bg-surface-alt rounded"></div>
              </div>
            ))}
          </div>
        ) : reports.length === 0 ? (
          <div className="glass-card rounded-xl p-12 text-center flex flex-col items-center">
            <div className="w-16 h-16 rounded-2xl bg-bg-surface-alt flex items-center justify-center mb-4">
              <Mail size={32} className="text-text-secondary" />
            </div>
            <h3 className="text-xl font-semibold text-text-primary">No Reports Found</h3>
            <p className="text-text-secondary mt-2 mb-6">You haven't analyzed any emails yet, or the database is empty.</p>
            <Link to="/" className="px-6 py-2.5 rounded-lg bg-brand-primary text-white font-medium hover:bg-brand-primary/90 transition-colors">
              Analyze an Email
            </Link>
          </div>
        ) : (
          <div className="space-y-6">
            {/* Search and Filters */}
            <div className="flex flex-col sm:flex-row gap-4 mb-2">
              <div className="relative flex-1">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                  <Search className="h-5 w-5 text-text-secondary" />
                </div>
                <input
                  type="text"
                  placeholder="Search by subject, sender, or ID..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-10 pr-4 py-2 bg-bg-surface-alt border border-border-subtle rounded-lg text-text-primary placeholder:text-text-secondary/50 focus:outline-none focus:ring-2 focus:ring-brand-primary/50 transition-all"
                />
              </div>
              <div className="flex items-center gap-2 overflow-x-auto pb-2 sm:pb-0 hide-scrollbar">
                <Filter className="h-5 w-5 text-text-secondary mr-2 shrink-0" />
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => (
                  <button
                    key={level}
                    onClick={() => setThreatFilter(threatFilter === level ? null : level)}
                    className={`px-3 py-1.5 rounded-full text-xs font-semibold uppercase tracking-wide whitespace-nowrap transition-all border ${
                      threatFilter === level
                        ? getThreatColor(level)
                        : 'bg-bg-surface text-text-secondary border-border-subtle hover:border-text-secondary'
                    }`}
                  >
                    {level}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-4">
              {(() => {
                const filtered = reports.filter(r => {
                  const matchesSearch = (r.subject || '').toLowerCase().includes(searchQuery.toLowerCase()) || 
                                        (r.from_address || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
                                        r.id.toLowerCase().includes(searchQuery.toLowerCase());
                  const matchesFilter = threatFilter ? r.overall_threat_level === threatFilter : true;
                  return matchesSearch && matchesFilter;
                });
                
                if (filtered.length === 0) {
                  return (
                    <div className="text-center py-10 text-text-secondary">
                      No reports match your filters.
                    </div>
                  );
                }

                return filtered.map((report) => (
                  <div key={report.id} className="glass-card hover:bg-bg-surface-alt transition-colors rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 group">
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-3 mb-1">
                    <h3 className="text-text-primary font-semibold truncate text-lg">
                      {report.subject || '(No Subject)'}
                    </h3>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border flex items-center gap-1 ${getThreatColor(report.overall_threat_level)}`}>
                      {getThreatIcon(report.overall_threat_level)}
                      {report.overall_threat_level}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm text-text-secondary">
                    <span className="flex items-center gap-1.5">
                      <Mail size={14} />
                      {report.from_address || 'Unknown Sender'}
                    </span>
                    <span className="flex items-center gap-1.5">
                      <Clock size={14} />
                      {new Date(report.created_at).toLocaleString()}
                    </span>
                    <span className="flex items-center gap-1.5 font-mono text-xs text-brand-primary">
                      {report.threat_label.replace('_', ' ')}
                    </span>
                  </div>
                </div>
                <div className="text-right sm:text-left flex-shrink-0">
                   <p className="text-text-secondary text-xs font-mono mb-1">ID: {report.id.substring(0, 8)}...</p>
                </div>
              </div>
            ));
          })()}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

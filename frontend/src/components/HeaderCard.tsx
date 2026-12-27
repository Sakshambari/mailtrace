import React from 'react';
import { Route, Mail, Clock, Link2, Paperclip, Hash, User, ArrowRight } from 'lucide-react';
import type { ParsedEmail } from '../api/client';

interface HeaderCardProps {
  email: ParsedEmail;
}

export default function HeaderCard({ email }: HeaderCardProps) {
  const h = email.headers;

  return (
    <div className="bg-bg-surface rounded-sm border border-border-subtle p-6 space-y-5">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-sm bg-brand-primary/10 flex items-center justify-center">
          <Mail size={22} className="text-brand-primary" />
        </div>
        <div className="flex-1 min-w-0">
          <h3 className="text-text-primary font-semibold text-lg truncate">
            {h.subject || '(No Subject)'}
          </h3>
          <p className="text-text-secondary text-xs">Parsed email metadata and relay chain</p>
        </div>
      </div>

      {/* Header Fields */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <HeaderField icon={<User size={14} />} label="From" value={h.from_address} mono />
        <HeaderField icon={<Clock size={14} />} label="Date" value={h.date ? new Date(h.date).toLocaleString() : null} />
        <HeaderField icon={<Hash size={14} />} label="Message-ID" value={h.message_id} mono />
        <HeaderField icon={<Mail size={14} />} label="Reply-To" value={h.reply_to} mono />
        <HeaderField icon={<Mail size={14} />} label="Return-Path" value={h.return_path} mono />
      </div>

      {/* Relay Chain */}
      {email.received_chain.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Route size={16} className="text-brand-accent" />
            <span className="text-text-primary text-sm font-medium">
              SMTP Relay Chain ({email.received_chain.length} hops)
            </span>
          </div>
          <div className="relative">
            {email.received_chain.map((hop, i) => (
              <div key={i} className="flex items-start gap-3 pb-3">
                {/* Vertical line connector */}
                <div className="flex flex-col items-center">
                  <div className="w-7 h-7 rounded-full bg-brand-primary/10 border-2 border-brand-primary/30 flex items-center justify-center flex-shrink-0">
                    <span className="text-brand-primary text-xs font-bold">{hop.hop}</span>
                  </div>
                  {i < email.received_chain.length - 1 && (
                    <div className="w-0.5 h-6 bg-border-subtle mt-1" />
                  )}
                </div>
                <div className="bg-bg-surface-alt rounded-sm p-3 border border-border-subtle flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    {hop.ip && (
                      <span className="text-brand-accent font-mono text-xs bg-brand-accent/10 px-2 py-0.5 rounded-md">
                        {hop.ip}
                      </span>
                    )}
                    {hop.hostname && (
                      <span className="text-text-secondary text-xs truncate">{hop.hostname}</span>
                    )}
                  </div>
                  {hop.timestamp && (
                    <span className="text-text-secondary text-xs mt-1 block">
                      {new Date(hop.timestamp).toLocaleString()}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* URLs */}
      {email.urls.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <Link2 size={16} className="text-brand-primary" />
            <span className="text-text-primary text-sm font-medium">Extracted URLs ({email.urls.length})</span>
          </div>
          <div className="space-y-1.5 max-h-32 overflow-y-auto">
            {email.urls.map((url, i) => (
              <div key={i} className="bg-bg-surface-alt rounded-sm px-3 py-2 border border-border-subtle">
                <span className="text-brand-accent text-xs font-mono break-all">{url}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Attachments */}
      {email.attachments.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <Paperclip size={16} className="text-brand-primary" />
            <span className="text-text-primary text-sm font-medium">Attachments ({email.attachments.length})</span>
          </div>
          {email.attachments.map((att, i) => (
            <div key={i} className="bg-bg-surface-alt rounded-sm p-3 border border-border-subtle flex items-center justify-between">
              <div>
                <span className="text-text-primary text-sm">{att.filename}</span>
                <span className="text-text-secondary text-xs ml-2">({att.mime})</span>
              </div>
              <span className="text-text-secondary text-xs font-mono truncate max-w-[180px]" title={att.sha256}>
                SHA256: {att.sha256.substring(0, 16)}…
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function HeaderField({ icon, label, value, mono }: { icon: React.ReactNode; label: string; value: string | null; mono?: boolean }) {
  return (
    <div className="bg-bg-surface-alt rounded-sm p-3 border border-border-subtle">
      <div className="flex items-center gap-1.5 mb-1">
        <span className="text-text-secondary">{icon}</span>
        <span className="text-text-secondary text-xs">{label}</span>
      </div>
      <p className={`text-text-primary text-sm truncate ${mono ? 'font-mono' : ''}`} title={value || ''}>
        {value || '—'}
      </p>
    </div>
  );
}

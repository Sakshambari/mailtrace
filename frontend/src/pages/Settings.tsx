import React, { useState, useEffect } from 'react';
import { Settings as SettingsIcon, Key, Save, ShieldAlert, Cpu } from 'lucide-react';

export default function Settings() {
  const [geminiKey, setGeminiKey] = useState('');
  const [vtKey, setVtKey] = useState('');
  const [isSaved, setIsSaved] = useState(false);

  useEffect(() => {
    // Load existing keys on mount
    const savedGemini = localStorage.getItem('gemini_api_key');
    const savedVt = localStorage.getItem('vt_api_key');
    if (savedGemini) setGeminiKey(savedGemini);
    if (savedVt) setVtKey(savedVt);
  }, []);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    localStorage.setItem('gemini_api_key', geminiKey);
    localStorage.setItem('vt_api_key', vtKey);
    setIsSaved(true);
    setTimeout(() => setIsSaved(false), 3000);
  };

  return (
    <div className="font-sans">
      <main className="animate-in fade-in slide-in-from-bottom-4 duration-500 ease-out">
        <div className="mb-8">
          <h2 className="text-2xl font-bold text-text-primary flex items-center gap-2">
            <SettingsIcon className="text-brand-primary" />
            Configuration & Integration
          </h2>
          <p className="text-text-secondary mt-1">Manage API keys to unlock advanced forensic capabilities.</p>
        </div>

        <form onSubmit={handleSave} className="space-y-6 max-w-2xl">
          {/* Gemini API Key */}
          <div className="glass-card rounded-xl p-6 hover:border-brand-primary/50 transition-colors group">
            <div className="flex items-start gap-4">
              <div className="p-3 bg-brand-primary/10 rounded-lg shrink-0">
                <Cpu className="text-brand-primary w-6 h-6" />
              </div>
              <div className="flex-1 min-w-0">
                <h3 className="text-lg font-semibold text-text-primary mb-1">Google Gemini API</h3>
                <p className="text-text-secondary text-sm mb-4">
                  Unlocks True AI Intelligence for deep linguistic analysis of email content, moving beyond basic heuristics to understand context and intent.
                </p>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                    <Key className="h-5 w-5 text-text-secondary" />
                  </div>
                  <input
                    type="password"
                    value={geminiKey}
                    onChange={(e) => setGeminiKey(e.target.value)}
                    placeholder="AIzaSy..."
                    className="w-full pl-10 pr-4 py-2.5 bg-bg-surface-alt border border-border-subtle rounded-lg text-text-primary placeholder:text-text-secondary/50 focus:outline-none focus:ring-2 focus:ring-brand-primary/50 transition-all"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* VirusTotal API Key */}
          <div className="glass-card rounded-xl p-6 hover:border-brand-primary/50 transition-colors group">
            <div className="flex items-start gap-4">
              <div className="p-3 bg-risk-medium/10 rounded-lg shrink-0">
                <ShieldAlert className="text-risk-medium w-6 h-6" />
              </div>
              <div className="flex-1 min-w-0">
                <h3 className="text-lg font-semibold text-text-primary mb-1">VirusTotal API</h3>
                <p className="text-text-secondary text-sm mb-4">
                  Enables Live Threat Feeds to check domains and attachments against global cybersecurity databases in real-time.
                </p>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                    <Key className="h-5 w-5 text-text-secondary" />
                  </div>
                  <input
                    type="password"
                    value={vtKey}
                    onChange={(e) => setVtKey(e.target.value)}
                    placeholder="Your VirusTotal API Key..."
                    className="w-full pl-10 pr-4 py-2.5 bg-bg-surface-alt border border-border-subtle rounded-lg text-text-primary placeholder:text-text-secondary/50 focus:outline-none focus:ring-2 focus:ring-brand-primary/50 transition-all"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Action Footer */}
          <div className="flex items-center gap-4 pt-4">
            <button
              type="submit"
              className="px-6 py-2.5 bg-brand-primary hover:bg-brand-accent text-white font-medium rounded-lg transition-colors flex items-center gap-2 active:scale-95"
            >
              <Save className="w-5 h-5" />
              Save Configuration
            </button>
            {isSaved && (
              <span className="text-status-pass text-sm font-medium animate-in fade-in slide-in-from-left-4 duration-300">
                Settings saved successfully!
              </span>
            )}
          </div>
        </form>
      </main>
    </div>
  );
}

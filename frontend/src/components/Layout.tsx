import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Shield, Home, FileText, Settings as SettingsIcon } from 'lucide-react';

export default function Layout({ children }: { children: React.ReactNode }) {
  const location = useLocation();
  
  const navItems = [
    { name: 'Dashboard', path: '/', icon: <Home className="w-5 h-5" /> },
    { name: 'History', path: '/reports', icon: <FileText className="w-5 h-5" /> },
    { name: 'Settings', path: '/settings', icon: <SettingsIcon className="w-5 h-5" /> },
  ];

  return (
    <div className="flex h-screen bg-bg-primary text-text-primary overflow-hidden">
      {/* Sidebar */}
      <aside className="w-64 glass-panel border-r border-border-glass flex flex-col z-20 relative">
        <div className="p-6 flex items-center gap-3">
          <div className="p-2 bg-brand-primary/20 rounded-xl border border-brand-primary/30 shadow-[0_0_15px_rgba(59,130,246,0.3)]">
            <Shield className="w-6 h-6 text-brand-primary animate-pulse-glow" />
          </div>
          <h1 className="text-xl font-bold bg-gradient-to-r from-text-primary to-text-secondary bg-clip-text text-transparent tracking-tight">
            MailTrace AI
          </h1>
        </div>
        
        <nav className="flex-1 px-4 py-4 space-y-2">
          {navItems.map((item) => {
            const isActive = location.pathname === item.path;
            return (
              <Link
                key={item.path}
                to={item.path}
                className={`flex items-center gap-3 px-4 py-3 rounded-lg transition-all duration-200 group ${
                  isActive 
                    ? 'bg-brand-primary/10 text-brand-accent border border-brand-primary/20 shadow-[inset_0_1px_1px_rgba(255,255,255,0.05)]' 
                    : 'text-text-secondary hover:text-text-primary hover:bg-bg-surface-alt'
                }`}
              >
                <div className={`transition-transform duration-200 group-hover:scale-110 ${isActive ? 'text-brand-accent' : 'text-text-secondary'}`}>
                  {item.icon}
                </div>
                <span className="font-medium">{item.name}</span>
              </Link>
            );
          })}
        </nav>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto relative z-10 scroll-smooth">
        <div className="max-w-7xl mx-auto p-8 lg:p-10 animate-in">
          {children}
        </div>
      </main>
    </div>
  );
}

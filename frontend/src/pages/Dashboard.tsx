import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Shield, ShieldAlert, ShieldCheck, Mail, Globe, MapPin, AlertTriangle, Fingerprint, Lock, ShieldHalf, ChevronRight, Scan, ArrowLeft, Download, RefreshCw } from 'lucide-react';
import { jsPDF } from 'jspdf';

import UploadZone from '../components/UploadZone';
import ThreatBanner from '../components/ThreatBanner';
import AuthCard from '../components/AuthCard';
import ThreatCard from '../components/ThreatCard';
import IntelCard from '../components/IntelCard';
import HeaderCard from '../components/HeaderCard';
import GraphVisualizer from '../components/GraphVisualizer';
import { analyzeEmailText, analyzeEmailFile, type TraceReport } from '../api/client';

export default function Dashboard() {
  const [report, setReport] = useState<TraceReport | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFileSelect = async (file: File) => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await analyzeEmailFile(file);
      setReport(result);
    } catch (e: any) {
      setError(e.message || 'Failed to analyze email');
    } finally {
      setIsLoading(false);
    }
  };

  const handleTextSubmit = async (text: string) => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await analyzeEmailText(text);
      setReport(result);
    } catch (e: any) {
      setError(e.message || 'Failed to analyze email');
    } finally {
      setIsLoading(false);
    }
  };

  const handleReset = () => {
    setReport(null);
    setError(null);
  };

  const handleDownloadPDF = () => {
    if (!report) return;
    setIsDownloading(true);
    try {
      const pdf = new jsPDF({
        orientation: 'portrait',
        unit: 'pt',
        format: 'a4',
      });
      
      let yOffset = 40;
      const leftMargin = 40;
      const pageHeight = pdf.internal.pageSize.getHeight();
      
      const checkPageBreak = (neededSpace: number) => {
        if (yOffset + neededSpace > pageHeight - 40) {
          pdf.addPage();
          yOffset = 40;
        }
      };

      // Title
      pdf.setFontSize(22);
      pdf.setTextColor(0, 0, 0);
      pdf.text("MailTrace AI - Forensic Report", leftMargin, yOffset);
      yOffset += 30;

      // Overall Threat
      pdf.setFontSize(14);
      pdf.setFont("helvetica", "bold");
      pdf.text(`Overall Threat Level: ${report.overall_threat_level}`, leftMargin, yOffset);
      yOffset += 20;
      pdf.setFont("helvetica", "normal");
      pdf.text(`Classification: ${report.content_threat.label.toUpperCase()}`, leftMargin, yOffset);
      yOffset += 30;

      // Authentication
      checkPageBreak(80);
      pdf.setFontSize(16);
      pdf.setFont("helvetica", "bold");
      pdf.text("Authentication Forensics", leftMargin, yOffset);
      yOffset += 20;
      pdf.setFontSize(12);
      pdf.setFont("helvetica", "normal");
      pdf.text(`SPF: ${report.auth_forensics.spf}`, leftMargin, yOffset);
      yOffset += 15;
      pdf.text(`DKIM: ${report.auth_forensics.dkim}`, leftMargin, yOffset);
      yOffset += 15;
      pdf.text(`DMARC: ${report.auth_forensics.dmarc}`, leftMargin, yOffset);
      yOffset += 30;

      // Content Threat
      checkPageBreak(100);
      pdf.setFontSize(16);
      pdf.setFont("helvetica", "bold");
      pdf.text("Content Analysis", leftMargin, yOffset);
      yOffset += 20;
      pdf.setFontSize(12);
      pdf.setFont("helvetica", "normal");
      pdf.text(`Confidence: ${Math.round(report.content_threat.confidence * 100)}%`, leftMargin, yOffset);
      yOffset += 15;
      
      const explanationLines = pdf.splitTextToSize(report.content_threat.explanation, 500);
      pdf.text(explanationLines, leftMargin, yOffset);
      yOffset += (explanationLines.length * 15) + 20;

      // IP Intel
      if (report.sender_ip_intel) {
        checkPageBreak(80);
        pdf.setFontSize(16);
        pdf.setFont("helvetica", "bold");
        pdf.text("Sender IP Intelligence", leftMargin, yOffset);
        yOffset += 20;
        pdf.setFontSize(12);
        pdf.setFont("helvetica", "normal");
        pdf.text(`IP: ${report.sender_ip_intel.ip}`, leftMargin, yOffset);
        yOffset += 15;
        pdf.text(`Location: ${report.sender_ip_intel.city}, ${report.sender_ip_intel.country}`, leftMargin, yOffset);
        yOffset += 15;
        pdf.text(`ISP: ${report.sender_ip_intel.isp}`, leftMargin, yOffset);
        yOffset += 30;
      }

      // Domain Intel
      if (report.domain_intel_list && report.domain_intel_list.length > 0) {
        checkPageBreak(100);
        pdf.setFontSize(16);
        pdf.setFont("helvetica", "bold");
        pdf.text("Domain Intelligence", leftMargin, yOffset);
        yOffset += 20;
        pdf.setFontSize(12);
        pdf.setFont("helvetica", "normal");
        
        report.domain_intel_list.forEach((domain) => {
          checkPageBreak(50);
          pdf.text(`Domain: ${domain.domain} (Risk: ${domain.risk_level})`, leftMargin, yOffset);
          yOffset += 15;
          if (domain.lookalike_of) {
            pdf.text(`Lookalike of: ${domain.lookalike_of}`, leftMargin + 10, yOffset);
            yOffset += 15;
          }
        });
      }

      pdf.save('MailTrace_Forensic_Report.pdf');
    } catch (err) {
      console.error('Error generating PDF', err);
      alert('Failed to generate PDF. Please try again.');
    } finally {
      setIsDownloading(false);
    }
  };

  return (
    <div className="font-sans selection:bg-brand-primary/30">
      <main className="animate-in">
        {!report ? (
          /* Upload View */
          <div className="space-y-10">
            {/* Hero */}
            <div className="text-center space-y-4 max-w-2xl mx-auto">
              <div className="inline-flex items-center gap-2 px-4 py-2 rounded-sm bg-brand-primary/10 border border-brand-primary/20 text-brand-primary text-sm font-semibold mb-2">
                <Scan size={16} />
                AI-Powered Email Forensics
              </div>
              <h2 className="text-4xl font-bold text-text-primary leading-tight">
                Detect threats hiding in your <span className="text-brand-primary">email headers</span>
              </h2>
              <p className="text-text-secondary text-lg leading-relaxed">
                Upload an email file or paste raw content to get instant forensic analysis — 
                authentication verification, AI threat classification, IP geolocation, and domain intelligence.
              </p>
            </div>

            <UploadZone
              onFileSelect={handleFileSelect}
              onTextSubmit={handleTextSubmit}
              isLoading={isLoading}
            />

            {error && (
              <div className="max-w-3xl mx-auto bg-risk-critical/10 border border-risk-critical/20 rounded-xl p-4 text-risk-critical text-sm text-center">
                {error}
              </div>
            )}

            {/* Feature Cards */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 max-w-4xl mx-auto">
              {[
                {
                  icon: <ShieldCheck size={28} className="mb-3 text-brand-primary" />,
                  title: 'Auth Forensics',
                  desc: 'SPF, DKIM, DMARC verification with header mismatch detection',
                },
                {
                  icon: <Scan size={28} className="mb-3 text-brand-primary" />,
                  title: 'AI Threat Detection',
                  desc: 'Heuristic signal analysis for phishing, BEC, and credential harvesting',
                },
                {
                  icon: <Globe size={28} className="mb-3 text-brand-primary" />,
                  title: 'IP & Domain Intel',
                  desc: 'Geolocation, reputation scoring, and lookalike domain detection',
                },
              ].map((f) => (
                <div
                  key={f.title}
                  className="glass-card rounded-xl p-6 hover:border-brand-primary/50 transition-all duration-300 group hover:-translate-y-1"
                >
                  <div className="w-12 h-12 rounded-lg bg-brand-primary/10 flex items-center justify-center mb-4 group-hover:scale-110 transition-transform">
                    {f.icon}
                  </div>
                  <h3 className="text-text-primary font-semibold mb-2 group-hover:text-brand-accent transition-colors text-lg">
                    {f.title}
                  </h3>
                  <p className="text-text-secondary text-sm leading-relaxed">{f.desc}</p>
                </div>
              ))}
            </div>
          </div>
        ) : (
          /* Results View Container */
          <div className="space-y-6 animate-in fade-in slide-in-from-bottom-4 duration-500">
            {/* Export & Reset Toolbar */}
            <div className="flex flex-col sm:flex-row justify-between items-center gap-4 mb-2 print:hidden">
              <button
                onClick={handleReset}
                className="flex items-center gap-2 px-4 py-2 bg-brand-primary/10 border border-brand-primary/30 rounded-lg text-sm font-medium text-brand-primary hover:bg-brand-primary/20 transition-colors w-full sm:w-auto justify-center"
              >
                <RefreshCw size={16} />
                Scan Another Email
              </button>
              <button
                onClick={handleDownloadPDF}
                disabled={isDownloading}
                className="flex items-center gap-2 px-4 py-2 bg-bg-surface border border-border-subtle rounded-lg text-sm font-medium text-text-primary hover:border-brand-primary/50 transition-colors disabled:opacity-50 w-full sm:w-auto justify-center"
              >
                {isDownloading ? (
                  <div className="w-4 h-4 rounded-full border-2 border-brand-primary border-t-transparent animate-spin" />
                ) : (
                  <Download size={16} className="text-brand-accent" />
                )}
                {isDownloading ? 'Generating PDF...' : 'Export to PDF'}
              </button>
            </div>
            
            {/* Downloadable Content Area */}
            <div id="pdf-report-content" className="space-y-6 bg-bg-primary p-2">
              <ThreatBanner report={report} />

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <AuthCard auth={report.auth_forensics} />
                <ThreatCard threat={report.content_threat} />
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <HeaderCard email={report.parsed_email} />
                <IntelCard ipIntel={report.sender_ip_intel} domainIntel={report.domain_intel_list} />
              </div>

              {/* Forensic Graph */}
              <div className="mt-6">
                <GraphVisualizer report={report} />
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

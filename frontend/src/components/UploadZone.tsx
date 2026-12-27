import React, { useState, useCallback } from 'react';
import { Upload, FileText, AlertTriangle, Loader2 } from 'lucide-react';

interface UploadZoneProps {
  onFileSelect: (file: File) => void;
  onTextSubmit: (text: string) => void;
  isLoading: boolean;
}

export default function UploadZone({ onFileSelect, onTextSubmit, isLoading }: UploadZoneProps) {
  const [mode, setMode] = useState<'file' | 'text'>('file');
  const [rawText, setRawText] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      setSelectedFile(file);
      onFileSelect(file);
    }
  }, [onFileSelect]);

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      setSelectedFile(file);
      onFileSelect(file);
    }
  };

  return (
    <div className="w-full max-w-3xl mx-auto">
      {/* Mode Tabs */}
      <div className="flex mb-6 bg-bg-surface rounded-sm p-1 border border-border-subtle">
        <button
          onClick={() => setMode('file')}
          className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 rounded-sm text-sm font-medium transition-all duration-300 active:scale-[0.98] ${
            mode === 'file'
              ? 'bg-bg-surface border-b-2 border-brand-primary text-brand-primary'
              : 'text-text-secondary hover:text-text-primary'
          }`}
        >
          <Upload size={18} />
          Upload .eml File
        </button>
        <button
          onClick={() => setMode('text')}
          className={`flex-1 flex items-center justify-center gap-2 py-3 px-4 rounded-sm text-sm font-medium transition-all duration-300 active:scale-[0.98] ${
            mode === 'text'
              ? 'bg-bg-surface border-b-2 border-brand-primary text-brand-primary'
              : 'text-text-secondary hover:text-text-primary'
          }`}
        >
          <FileText size={18} />
          Paste Raw Email
        </button>
      </div>

      {mode === 'file' ? (
        <div
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
          className={`relative border-2 border-dashed rounded-sm p-12 text-center transition-all duration-300 cursor-pointer ${
            dragActive
              ? 'border-brand-primary bg-brand-primary/5'
              : selectedFile
              ? 'border-status-pass bg-status-pass/5'
              : 'border-border-subtle hover:border-brand-primary/50 bg-bg-surface/50'
          }`}
        >
          <input
            type="file"
            accept=".eml,.msg,.txt"
            onChange={handleFileInput}
            className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
            disabled={isLoading}
          />
          {isLoading ? (
            <div className="flex flex-col items-center gap-4">
              <Loader2 size={48} className="text-brand-accent animate-spin" />
              <p className="text-text-secondary text-lg">Analyzing email forensics...</p>
              <div className="w-48 h-1.5 bg-bg-surface-alt rounded-full overflow-hidden">
                <div className="h-full bg-brand-primary rounded-full animate-pulse" style={{ width: '60%' }} />
              </div>
            </div>
          ) : selectedFile ? (
            <div className="flex flex-col items-center gap-3">
              <div className="w-16 h-16 rounded-sm bg-status-pass/10 flex items-center justify-center">
                <FileText size={32} className="text-status-pass" />
              </div>
              <p className="text-text-primary font-medium text-lg">{selectedFile.name}</p>
              <p className="text-text-secondary text-sm">{(selectedFile.size / 1024).toFixed(1)} KB</p>
            </div>
          ) : (
            <div className="flex flex-col items-center gap-4">
              <div className="w-20 h-20 rounded-sm bg-brand-primary/10 flex items-center justify-center group-hover:bg-brand-primary/20 transition-colors">
                <Upload size={36} className="text-brand-primary" />
              </div>
              <div>
                <p className="text-text-primary font-semibold text-lg mb-1">
                  Drop your .eml file here
                </p>
                <p className="text-text-secondary text-sm">
                  or click to browse • supports .eml and .msg files
                </p>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <textarea
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            placeholder={`Paste raw email content here...\n\nExample:\nFrom: sender@example.com\nTo: recipient@example.com\nSubject: Test Email\n\nEmail body content...`}
            className="w-full h-64 p-4 bg-bg-surface border border-border-subtle rounded-sm text-text-primary font-mono text-sm resize-none focus:outline-none focus:ring-2 focus:ring-brand-primary/50 focus:border-brand-primary/50 transition-all placeholder:text-text-secondary/50"
            disabled={isLoading}
          />
          <button
            onClick={() => rawText.trim() && onTextSubmit(rawText)}
            disabled={!rawText.trim() || isLoading}
            className="w-full py-3.5 rounded-sm font-semibold text-sm transition-all duration-300 disabled:opacity-40 disabled:cursor-not-allowed bg-brand-primary text-white hover:bg-brand-accent active:scale-[0.98]"
          >
            {isLoading ? (
              <span className="flex items-center justify-center gap-2">
                <Loader2 size={18} className="animate-spin" /> Analyzing...
              </span>
            ) : (
              'Analyze Email'
            )}
          </button>
        </div>
      )}
    </div>
  );
}

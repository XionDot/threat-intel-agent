import { useState } from 'react';
import type { AnalyzeResponse } from '@threat-intel/shared';
import './Export.css';

interface ExportProps {
  results: AnalyzeResponse[];
}

export function Export({ results }: ExportProps) {
  const [copied, setCopied] = useState(false);

  const defang = (ioc: string) =>
    ioc
      .replace(/\./g, '[.]')
      .replace(/http:/gi, 'hxxp:')
      .replace(/https:/gi, 'hxxps:');

  const formatIOCType = (type: string): string => {
    const labels: Record<string, string> = {
      ip: 'IP', domain: 'Domain', url: 'URL',
      hash_md5: 'MD5', hash_sha1: 'SHA1', hash_sha256: 'SHA256',
    };
    return labels[type] || type;
  };

  const handleCopy = async () => {
    const lines: string[] = [
      '# Threat Intelligence Report',
      `Generated: ${new Date().toLocaleString()}`,
      '',
    ];

    for (const r of results) {
      const verdictEmoji = { malicious: '🔴', suspicious: '🟡', clean: '🟢', unknown: '⚪' }[r.verdict];
      lines.push(`## ${defang(r.ioc)}`);
      lines.push(`**Type:** ${formatIOCType(r.iocType)} | **Verdict:** ${verdictEmoji} ${r.verdict.toUpperCase()} | **Confidence:** ${r.confidence}%`);
      lines.push('');

      if (r.summary) {
        lines.push('### Analysis');
        lines.push(r.summary);
        lines.push('');
      }

      const validSources = r.enrichments.filter(e => !e.error);
      if (validSources.length > 0) {
        lines.push('### Source Results');
        for (const e of validSources) {
          lines.push(`- **${e.source}**: ${e.verdict} (${e.confidence}%) — ${e.summary}`);
        }
        lines.push('');
      }

      lines.push('---');
      lines.push('');
    }

    await navigator.clipboard.writeText(lines.join('\n'));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleExport = async (format: 'markdown' | 'json' | 'csv') => {
    try {
      const response = await fetch('/api/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ results, format }),
      });

      if (!response.ok) throw new Error('Export failed');

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;

      const ext = format === 'markdown' ? 'md' : format;
      a.download = `threat-intel-report.${ext}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (error) {
      console.error('Export failed:', error);
    }
  };

  return (
    <div className="export-bar">
      <span className="export-label">Export Report</span>
      <div className="export-buttons">
        <button className="export-button primary" onClick={handleCopy}>
          {copied ? (
            <>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <polyline points="20 6 9 17 4 12"/>
              </svg>
              Copied!
            </>
          ) : (
            <>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
              </svg>
              Copy Report
            </>
          )}
        </button>
        <button className="export-button" onClick={() => handleExport('markdown')}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
          Markdown
        </button>
        <button className="export-button" onClick={() => handleExport('json')}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
          JSON
        </button>
      </div>
    </div>
  );
}

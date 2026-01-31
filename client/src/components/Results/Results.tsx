import { useState } from 'react';
import type { AnalyzeBulkResponse, AnalyzeResponse, Verdict, EnrichmentResult } from '@threat-intel/shared';
import { Summary } from '../Summary/Summary';
import { Export } from '../Export/Export';
import { MiniMap } from '../Map/Map';
import { Timeline } from '../Timeline/Timeline';
import { Comparison } from '../Comparison/Comparison';
import './Results.css';

interface ResultsProps {
  data: AnalyzeBulkResponse;
}

export function Results({ data }: ResultsProps) {
  return (
    <div className="results">
      {/* Comparison view when multiple IOCs */}
      {data.results.length >= 2 && <Comparison results={data.results} />}

      {data.results.map((result, index) => (
        <ResultCard key={`${result.ioc}-${index}`} result={result} />
      ))}

      {data.errors.length > 0 && (
        <div className="errors-section">
          <div className="errors-header">
            <span className="errors-icon">⚠</span>
            <span>Failed to analyze {data.errors.length} indicator{data.errors.length > 1 ? 's' : ''}</span>
          </div>
          {data.errors.map((error, index) => (
            <div key={index} className="error-item">
              <code>{error.ioc}</code>
              <span className="error-message">{error.error}</span>
            </div>
          ))}
        </div>
      )}

      {data.results.length > 0 && <Export results={data.results} />}
    </div>
  );
}

function ResultCard({ result }: { result: AnalyzeResponse }) {
  const [expandedSource, setExpandedSource] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const defang = (indicator: string) =>
    indicator
      .replace(/\./g, '[.]')
      .replace(/http:/gi, 'hxxp:')
      .replace(/https:/gi, 'hxxps:');

  const verdictConfig = getVerdictConfig(result.verdict);

  return (
    <article className="result-card">
      {/* Hero Section - Verdict */}
      <div className={`verdict-hero verdict-${result.verdict}`}>
        <VerdictIcon verdict={result.verdict} />
        <div className="verdict-content">
          <div className="verdict-label">{verdictConfig.label}</div>
          <div className="verdict-sublabel">{verdictConfig.description}</div>
        </div>
        <div className="verdict-stats">
          <div className="stat">
            <span className="stat-value">{result.enrichments.filter(e => !e.error).length}</span>
            <span className="stat-label">Sources</span>
          </div>
          <ConfidenceRing value={result.confidence} verdict={result.verdict} />
        </div>
      </div>

      {/* IOC Header */}
      <header className="ioc-header">
        <div className="ioc-info">
          <code className="ioc-value">{defang(result.ioc)}</code>
          <span className="ioc-type-badge">{formatIOCType(result.iocType)}</span>
        </div>
        <button className="copy-ioc-btn" onClick={() => navigator.clipboard.writeText(result.ioc)} title="Copy IOC">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
      </header>

      {/* AI Summary */}
      {result.summary && <Summary content={result.summary} />}

      {/* Source Comparison */}
      <section className="sources-section">
        <div className="sources-header">
          <h3>Source Analysis</h3>
          <SourceAgreement enrichments={result.enrichments} />
        </div>

        <div className="sources-grid">
          {result.enrichments.map((enrichment) => (
            <SourceCard
              key={enrichment.source}
              enrichment={enrichment}
              isExpanded={expandedSource === enrichment.source}
              onToggle={() => setExpandedSource(
                expandedSource === enrichment.source ? null : enrichment.source
              )}
            />
          ))}
        </div>
      </section>

      {/* Timeline */}
      <Timeline enrichments={result.enrichments} />

      {/* MITRE ATT&CK */}
      {result.attackMapping.length > 0 && (
        <section className="attack-section">
          <h3>MITRE ATT&CK Techniques</h3>
          <div className="techniques-grid">
            {result.attackMapping.map((technique) => (
              <a
                key={technique.id}
                href={technique.url}
                target="_blank"
                rel="noopener noreferrer"
                className="technique-card"
              >
                <span className="technique-id">{technique.id}</span>
                <span className="technique-name">{technique.name}</span>
                <span className="technique-tactic">{technique.tactic}</span>
              </a>
            ))}
          </div>
        </section>
      )}

      {/* Timestamp */}
      <footer className="result-footer">
        <span className="timestamp">
          Analyzed {formatTimestamp(result.timestamp)}
        </span>
      </footer>
    </article>
  );
}

function ConfidenceRing({ value, verdict }: { value: number; verdict: Verdict }) {
  const radius = 28;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (value / 100) * circumference;

  return (
    <div className="confidence-ring">
      <svg width="72" height="72" viewBox="0 0 72 72">
        <circle
          className="confidence-ring-bg"
          cx="36"
          cy="36"
          r={radius}
          fill="none"
          strokeWidth="6"
        />
        <circle
          className={`confidence-ring-value verdict-${verdict}`}
          cx="36"
          cy="36"
          r={radius}
          fill="none"
          strokeWidth="6"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform="rotate(-90 36 36)"
        />
      </svg>
      <div className="confidence-text">
        <span className="confidence-value">{value}</span>
        <span className="confidence-percent">%</span>
      </div>
    </div>
  );
}

function SourceAgreement({ enrichments }: { enrichments: EnrichmentResult[] }) {
  const valid = enrichments.filter(e => !e.error && e.verdict !== 'unknown');
  if (valid.length < 2) return null;

  const verdicts = valid.map(e => e.verdict);
  const allAgree = verdicts.every(v => v === verdicts[0]);
  const maliciousCount = verdicts.filter(v => v === 'malicious').length;
  const cleanCount = verdicts.filter(v => v === 'clean').length;

  let message = '';
  let className = '';

  if (allAgree) {
    message = `All ${valid.length} sources agree`;
    className = 'agreement-full';
  } else if (maliciousCount > 0 && cleanCount > 0) {
    message = `${maliciousCount}/${valid.length} flagged malicious`;
    className = 'agreement-mixed';
  } else {
    message = 'Sources have varying assessments';
    className = 'agreement-partial';
  }

  return <span className={`source-agreement ${className}`}>{message}</span>;
}

function SourceCard({
  enrichment,
  isExpanded,
  onToggle,
}: {
  enrichment: EnrichmentResult;
  isExpanded: boolean;
  onToggle: () => void;
}) {
  if (enrichment.error) {
    return (
      <div className="source-card source-error">
        <div className="source-card-header">
          <span className="source-logo"><SourceIcon source={enrichment.source} /></span>
          <span className="source-name">{formatSourceName(enrichment.source)}</span>
          <span className="source-status error">Error</span>
        </div>
        <div className="source-error-message">{enrichment.error}</div>
      </div>
    );
  }

  return (
    <div className={`source-card ${isExpanded ? 'expanded' : ''}`}>
      <button className="source-card-header" onClick={onToggle}>
        <span className="source-logo"><SourceIcon source={enrichment.source} /></span>
        <div className="source-info">
          <span className="source-name">{formatSourceName(enrichment.source)}</span>
          <span className="source-summary">{enrichment.summary}</span>
        </div>
        <div className="source-verdict-container">
          <VerdictPill verdict={enrichment.verdict} />
          <ConfidenceBar value={enrichment.confidence} verdict={enrichment.verdict} />
        </div>
        <span className={`expand-chevron ${isExpanded ? 'expanded' : ''}`}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <polyline points="6 9 12 15 18 9"/>
          </svg>
        </span>
      </button>

      {isExpanded && (
        <div className="source-details">
          {/* Show map for geolocation data */}
          {enrichment.source === 'ipgeolocation' && enrichment.details.location != null && (
            <div className="detail-section">
              <GeoMap details={enrichment.details} />
            </div>
          )}

          {enrichment.tags.length > 0 && (
            <div className="detail-section">
              <span className="detail-label">Tags</span>
              <div className="tags-container">
                {enrichment.tags.map((tag) => (
                  <span key={tag} className="tag">{tag}</span>
                ))}
              </div>
            </div>
          )}

          <div className="details-grid">
            {Object.entries(enrichment.details).map(([key, value]) => (
              value != null && <DetailItem key={key} label={key} value={value} />
            ))}
          </div>

          {enrichment.references.length > 0 && (
            <div className="detail-section">
              <span className="detail-label">References</span>
              <div className="references">
                {enrichment.references.map((ref, i) => (
                  <a key={i} href={ref} target="_blank" rel="noopener noreferrer" className="reference-link">
                    View on {formatSourceName(enrichment.source)} →
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function VerdictPill({ verdict }: { verdict: Verdict }) {
  return (
    <span className={`verdict-pill verdict-${verdict}`}>
      {verdict.charAt(0).toUpperCase() + verdict.slice(1)}
    </span>
  );
}

function ConfidenceBar({ value, verdict }: { value: number; verdict: Verdict }) {
  return (
    <div className="confidence-bar-container">
      <div className="confidence-bar-bg">
        <div
          className={`confidence-bar-fill verdict-${verdict}`}
          style={{ width: `${value}%` }}
        />
      </div>
      <span className="confidence-bar-value">{value}%</span>
    </div>
  );
}

function DetailItem({ label, value }: { label: string; value: unknown }) {
  // Handle nested objects (like location, network, flags from geolocation)
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    const entries = Object.entries(obj).filter(([, v]) => v != null && v !== '');

    if (entries.length === 0) return null;

    return (
      <div className="detail-group">
        <span className="detail-group-label">{formatKey(label)}</span>
        <div className="detail-group-items">
          {entries.map(([k, v]) => (
            <div key={k} className="detail-subitem">
              <span className="detail-subkey">{formatKey(k)}</span>
              <span className="detail-subvalue">{formatValue(v)}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  // Handle arrays
  if (Array.isArray(value)) {
    if (value.length === 0) return null;
    return (
      <div className="detail-item">
        <span className="detail-key">{formatKey(label)}</span>
        <span className="detail-value">{value.join(', ')}</span>
      </div>
    );
  }

  // Handle primitives
  const formattedValue = formatValue(value);
  if (!formattedValue) return null;

  return (
    <div className="detail-item">
      <span className="detail-key">{formatKey(label)}</span>
      <span className="detail-value">{formattedValue}</span>
    </div>
  );
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'number') return String(value);
  if (typeof value === 'string') return value;
  return String(value);
}

function GeoMap({ details }: { details: Record<string, unknown> }) {
  const location = details.location as Record<string, unknown> | undefined;
  if (!location) return null;

  // Handle both 'lat/lon' and 'latitude/longitude' property names
  const lat = (location.lat ?? location.latitude) as number | undefined;
  const lon = (location.lon ?? location.longitude) as number | undefined;

  if (typeof lat !== 'number' || typeof lon !== 'number') return null;

  const label = [
    location.city,
    location.region,
    location.country,
  ].filter(Boolean).join(', ');

  return <MiniMap lat={lat} lon={lon} label={label || undefined} />;
}

// SVG Icons
function VerdictIcon({ verdict }: { verdict: Verdict }) {
  const icons: Record<Verdict, JSX.Element> = {
    malicious: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
        <circle cx="12" cy="12" r="10"/>
        <line x1="15" y1="9" x2="9" y2="15"/>
        <line x1="9" y1="9" x2="15" y2="15"/>
      </svg>
    ),
    suspicious: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
        <line x1="12" y1="9" x2="12" y2="13"/>
        <line x1="12" y1="17" x2="12.01" y2="17"/>
      </svg>
    ),
    clean: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round">
        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
        <polyline points="22 4 12 14.01 9 11.01"/>
      </svg>
    ),
    unknown: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
        <circle cx="12" cy="12" r="10"/>
        <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/>
        <line x1="12" y1="17" x2="12.01" y2="17"/>
      </svg>
    ),
  };
  return <span className="verdict-svg-icon">{icons[verdict]}</span>;
}

function SourceIcon({ source }: { source: string }) {
  const icons: Record<string, JSX.Element> = {
    virustotal: (
      <svg viewBox="0 0 24 24" fill="currentColor">
        <path d="M12 2L2 7v10l10 5 10-5V7L12 2zm0 2.18l6.9 3.45L12 11.08 5.1 7.63 12 4.18zM4 8.82l7 3.5v7.36l-7-3.5V8.82zm9 10.86v-7.36l7-3.5v7.36l-7 3.5z"/>
      </svg>
    ),
    abuseipdb: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
    ),
    ipgeolocation: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="10"/>
        <line x1="2" y1="12" x2="22" y2="12"/>
        <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
      </svg>
    ),
    greynoise: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z"/>
        <circle cx="12" cy="12" r="3"/>
      </svg>
    ),
    urlhaus: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
        <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
      </svg>
    ),
    threatfox: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M12 2L2 7l10 5 10-5-10-5z"/>
        <path d="M2 17l10 5 10-5"/>
        <path d="M2 12l10 5 10-5"/>
      </svg>
    ),
    shodan: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <rect x="2" y="3" width="20" height="14" rx="2"/>
        <line x1="8" y1="21" x2="16" y2="21"/>
        <line x1="12" y1="17" x2="12" y2="21"/>
        <path d="M6 8h.01M10 8h.01M14 8h.01"/>
      </svg>
    ),
    urlscan: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <rect x="3" y="3" width="18" height="18" rx="2"/>
        <circle cx="8.5" cy="8.5" r="1.5"/>
        <path d="M21 15l-5-5L5 21"/>
      </svg>
    ),
    otx: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <circle cx="12" cy="12" r="10"/>
        <circle cx="12" cy="12" r="6"/>
        <circle cx="12" cy="12" r="2"/>
      </svg>
    ),
    hibp: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/>
        <polyline points="22,6 12,13 2,6"/>
      </svg>
    ),
  };
  return icons[source] || (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <rect x="3" y="3" width="18" height="18" rx="2"/>
      <path d="M3 9h18"/>
      <path d="M9 21V9"/>
    </svg>
  );
}

// Utilities
function getVerdictConfig(verdict: Verdict) {
  const configs: Record<Verdict, { label: string; description: string }> = {
    malicious: { label: 'Malicious', description: 'Confirmed threat' },
    suspicious: { label: 'Suspicious', description: 'Requires investigation' },
    clean: { label: 'Clean', description: 'No threats detected' },
    unknown: { label: 'Unknown', description: 'Insufficient data' },
  };
  return configs[verdict];
}

function formatIOCType(type: string): string {
  const labels: Record<string, string> = {
    ip: 'IP Address',
    domain: 'Domain',
    url: 'URL',
    hash_md5: 'MD5',
    hash_sha1: 'SHA1',
    hash_sha256: 'SHA256',
    cve: 'CVE',
    email: 'Email',
  };
  return labels[type] || type;
}

function formatSourceName(source: string): string {
  const names: Record<string, string> = {
    virustotal: 'VirusTotal',
    abuseipdb: 'AbuseIPDB',
    ipgeolocation: 'IP Geolocation',
    greynoise: 'GreyNoise',
    urlhaus: 'URLhaus',
    threatfox: 'ThreatFox',
    shodan: 'Shodan',
    urlscan: 'URLScan.io',
    otx: 'AlienVault OTX',
    hibp: 'Have I Been Pwned',
    misp: 'MISP',
  };
  return names[source] || source.charAt(0).toUpperCase() + source.slice(1);
}

function formatKey(key: string): string {
  return key
    .replace(/([A-Z])/g, ' $1')
    .replace(/_/g, ' ')
    .replace(/^./, (s) => s.toUpperCase())
    .trim();
}

function formatTimestamp(timestamp: string): string {
  const date = new Date(timestamp);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);

  if (diffMins < 1) return 'just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffMins < 1440) return `${Math.floor(diffMins / 60)}h ago`;
  return date.toLocaleDateString();
}

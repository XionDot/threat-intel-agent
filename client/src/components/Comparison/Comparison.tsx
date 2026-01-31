import type { AnalyzeResponse, Verdict } from '@threat-intel/shared';
import './Comparison.css';

interface ComparisonProps {
  results: AnalyzeResponse[];
}

export function Comparison({ results }: ComparisonProps) {
  if (results.length < 2) return null;

  // Get all unique sources
  const allSources = new Set<string>();
  results.forEach(r => {
    r.enrichments.forEach(e => allSources.add(e.source));
  });
  const sources = Array.from(allSources);

  // Calculate summary stats
  const stats = {
    total: results.length,
    malicious: results.filter(r => r.verdict === 'malicious').length,
    suspicious: results.filter(r => r.verdict === 'suspicious').length,
    clean: results.filter(r => r.verdict === 'clean').length,
    unknown: results.filter(r => r.verdict === 'unknown').length,
  };

  return (
    <div className="comparison-section">
      <div className="comparison-header">
        <h3>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <line x1="18" y1="20" x2="18" y2="10"/>
            <line x1="12" y1="20" x2="12" y2="4"/>
            <line x1="6" y1="20" x2="6" y2="14"/>
          </svg>
          Comparison ({results.length} IOCs)
        </h3>
      </div>

      {/* Summary Stats */}
      <div className="comparison-stats">
        <div className="stat-item verdict-malicious">
          <span className="stat-count">{stats.malicious}</span>
          <span className="stat-label">Malicious</span>
        </div>
        <div className="stat-item verdict-suspicious">
          <span className="stat-count">{stats.suspicious}</span>
          <span className="stat-label">Suspicious</span>
        </div>
        <div className="stat-item verdict-clean">
          <span className="stat-count">{stats.clean}</span>
          <span className="stat-label">Clean</span>
        </div>
        <div className="stat-item verdict-unknown">
          <span className="stat-count">{stats.unknown}</span>
          <span className="stat-label">Unknown</span>
        </div>
      </div>

      {/* Comparison Table */}
      <div className="comparison-table-wrapper">
        <table className="comparison-table">
          <thead>
            <tr>
              <th className="ioc-column">IOC</th>
              <th className="verdict-column">Verdict</th>
              <th className="confidence-column">Conf.</th>
              {sources.map(source => (
                <th key={source} className="source-column">
                  {formatSourceName(source)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {results.map((result, index) => (
              <tr key={index}>
                <td className="ioc-column">
                  <code className="ioc-code">{defang(result.ioc)}</code>
                  <span className="ioc-type">{result.iocType}</span>
                </td>
                <td className="verdict-column">
                  <VerdictBadge verdict={result.verdict} />
                </td>
                <td className="confidence-column">
                  <span className="confidence-value">{result.confidence}%</span>
                </td>
                {sources.map(source => {
                  const enrichment = result.enrichments.find(e => e.source === source);
                  return (
                    <td key={source} className="source-column">
                      {enrichment ? (
                        enrichment.error ? (
                          <span className="cell-error" title={enrichment.error}>-</span>
                        ) : (
                          <VerdictDot verdict={enrichment.verdict} confidence={enrichment.confidence} />
                        )
                      ) : (
                        <span className="cell-na">-</span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Legend */}
      <div className="comparison-legend">
        <span className="legend-item"><VerdictDot verdict="malicious" confidence={90} /> Malicious</span>
        <span className="legend-item"><VerdictDot verdict="suspicious" confidence={70} /> Suspicious</span>
        <span className="legend-item"><VerdictDot verdict="clean" confidence={80} /> Clean</span>
        <span className="legend-item"><VerdictDot verdict="unknown" confidence={50} /> Unknown</span>
      </div>
    </div>
  );
}

function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return (
    <span className={`verdict-badge verdict-${verdict}`}>
      {verdict.charAt(0).toUpperCase() + verdict.slice(1)}
    </span>
  );
}

function VerdictDot({ verdict, confidence }: { verdict: Verdict; confidence: number }) {
  const size = 8 + (confidence / 100) * 8; // 8-16px based on confidence
  return (
    <span
      className={`verdict-dot verdict-${verdict}`}
      style={{ width: size, height: size }}
      title={`${verdict} (${confidence}%)`}
    />
  );
}

function defang(indicator: string): string {
  return indicator
    .replace(/\./g, '[.]')
    .replace(/http:/gi, 'hxxp:')
    .replace(/https:/gi, 'hxxps:');
}

function formatSourceName(source: string): string {
  const names: Record<string, string> = {
    virustotal: 'VT',
    abuseipdb: 'Abuse',
    ipgeolocation: 'Geo',
    greynoise: 'GN',
    urlhaus: 'UH',
    threatfox: 'TF',
    shodan: 'Shodan',
    urlscan: 'UScan',
    otx: 'OTX',
    hibp: 'HIBP',
  };
  return names[source] || source.slice(0, 4);
}

import './EmptyState.css';

const EXAMPLE_IOCS = [
  { value: '8.8.8.8', type: 'IP', description: 'Google DNS' },
  { value: 'evil.com', type: 'Domain', description: 'Test domain' },
  { value: 'CVE-2024-1234', type: 'CVE', description: 'Vulnerability' },
];

interface EmptyStateProps {
  onExampleClick: (ioc: string) => void;
}

export function EmptyState({ onExampleClick }: EmptyStateProps) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <svg width="64" height="64" viewBox="0 0 64 64" fill="none">
          <circle cx="32" cy="32" r="28" stroke="currentColor" strokeWidth="2" strokeDasharray="4 4" opacity="0.3"/>
          <circle cx="32" cy="32" r="16" stroke="currentColor" strokeWidth="2" opacity="0.5"/>
          <circle cx="32" cy="32" r="4" fill="currentColor" opacity="0.7"/>
          <line x1="32" y1="8" x2="32" y2="16" stroke="currentColor" strokeWidth="2" opacity="0.3"/>
          <line x1="32" y1="48" x2="32" y2="56" stroke="currentColor" strokeWidth="2" opacity="0.3"/>
          <line x1="8" y1="32" x2="16" y2="32" stroke="currentColor" strokeWidth="2" opacity="0.3"/>
          <line x1="48" y1="32" x2="56" y2="32" stroke="currentColor" strokeWidth="2" opacity="0.3"/>
        </svg>
      </div>

      <h2 className="empty-title">Analyze threat indicators</h2>
      <p className="empty-description">
        Paste an IP address, domain, URL, file hash, or CVE to get instant threat intelligence from multiple sources.
      </p>

      <div className="supported-types">
        <span className="type-badge">IP Address</span>
        <span className="type-badge">Domain</span>
        <span className="type-badge">URL</span>
        <span className="type-badge">MD5/SHA Hash</span>
        <span className="type-badge">CVE</span>
      </div>

      <div className="examples-section">
        <span className="examples-label">Try an example</span>
        <div className="examples-list">
          {EXAMPLE_IOCS.map((example) => (
            <button
              key={example.value}
              className="example-btn"
              onClick={() => onExampleClick(example.value)}
            >
              <span className="example-value">{example.value}</span>
              <span className="example-meta">
                <span className="example-type">{example.type}</span>
              </span>
            </button>
          ))}
        </div>
      </div>

      <div className="features-grid">
        <div className="feature">
          <span className="feature-icon">🔍</span>
          <span className="feature-text">Multi-source enrichment</span>
        </div>
        <div className="feature">
          <span className="feature-icon">✨</span>
          <span className="feature-text">AI-powered summaries</span>
        </div>
        <div className="feature">
          <span className="feature-icon">🔒</span>
          <span className="feature-text">Your keys, your data</span>
        </div>
      </div>
    </div>
  );
}

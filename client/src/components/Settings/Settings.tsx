import { useState, useEffect } from 'react';
import { useSettingsStore } from '../../stores/settings';
import type { PluginManifest, LLMProviderManifest } from '@threat-intel/shared';
import './Settings.css';

interface SettingsProps {
  onClose: () => void;
}

function formatIOCType(type: string): string {
  const labels: Record<string, string> = {
    ip: 'IP',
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

export function Settings({ onClose }: SettingsProps) {
  const {
    apiKeys,
    setApiKey,
    llmProvider,
    setLLMProvider,
    enabledSources,
    setEnabledSources,
  } = useSettingsStore();

  const [plugins, setPlugins] = useState<PluginManifest[]>([]);
  const [providers, setProviders] = useState<LLMProviderManifest[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      fetch('/api/plugins').then((r) => r.json()),
      fetch('/api/providers').then((r) => r.json()),
    ])
      .then(([pluginsData, providersData]) => {
        setPlugins(pluginsData.plugins || []);
        setProviders(providersData.providers || []);
      })
      .catch(console.error)
      .finally(() => setLoading(false));
  }, []);

  // Close on escape
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  // Simple toggle: add or remove from enabled list
  const handleSourceToggle = (pluginId: string) => {
    if (enabledSources.includes(pluginId)) {
      // Remove from enabled list
      setEnabledSources(enabledSources.filter((id) => id !== pluginId));
    } else {
      // Add to enabled list
      setEnabledSources([...enabledSources, pluginId]);
    }
  };

  const isSourceEnabled = (pluginId: string) => {
    return enabledSources.includes(pluginId);
  };

  return (
    <div className="settings-overlay" onClick={onClose}>
      <div className="settings-panel" onClick={(e) => e.stopPropagation()}>
        <div className="settings-header">
          <h2>Settings</h2>
          <button className="close-button" onClick={onClose} aria-label="Close">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="18" y1="6" x2="6" y2="18"/>
              <line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        </div>

        <div className="settings-content">
          {loading ? (
            <div className="loading">Loading...</div>
          ) : (
            <>
              <section className="settings-section">
                <h3>LLM Provider</h3>
                <p className="section-description">
                  Select a provider for AI-powered summaries
                </p>

                <select
                  className="select"
                  value={llmProvider}
                  onChange={(e) => setLLMProvider(e.target.value)}
                >
                  <option value="">None (disable summaries)</option>
                  {providers.map((provider) => (
                    <option key={provider.id} value={provider.id}>
                      {provider.name}
                    </option>
                  ))}
                </select>

                {llmProvider && (
                  <div className="api-key-input">
                    <label>API Key</label>
                    <input
                      type="password"
                      className="input"
                      placeholder="Enter API key"
                      value={apiKeys[llmProvider] || ''}
                      onChange={(e) => setApiKey(llmProvider, e.target.value)}
                    />
                    <span className="hint">
                      Stored locally in your browser. Never sent to our servers.
                    </span>
                  </div>
                )}
              </section>

              <section className="settings-section">
                <h3>Threat Intel Sources</h3>
                <p className="section-description">
                  Configure which sources to query for enrichment
                </p>

                <div className="sources-list">
                  {plugins.map((plugin) => (
                    <div key={plugin.id} className="source-config">
                      <label className="toggle-label">
                        <div className="toggle-switch">
                          <input
                            type="checkbox"
                            checked={isSourceEnabled(plugin.id)}
                            onChange={() => handleSourceToggle(plugin.id)}
                          />
                          <span className="toggle-slider" />
                        </div>
                        <div className="toggle-text">
                          <strong>{plugin.name}</strong>
                          <span className="source-description">
                            {plugin.description}
                          </span>
                          <div className="supported-types">
                            {plugin.supportedTypes.map((type) => (
                              <span key={type} className="type-badge">
                                {formatIOCType(type)}
                              </span>
                            ))}
                          </div>
                        </div>
                      </label>

                      {plugin.requiresApiKey && (
                        <div className="api-key-input nested">
                          <input
                            type="password"
                            className="input"
                            placeholder="API Key"
                            value={apiKeys[plugin.id] || ''}
                            onChange={(e) => setApiKey(plugin.id, e.target.value)}
                          />
                          {plugin.apiKeyUrl && (
                            <a
                              href={plugin.apiKeyUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="get-key-link"
                            >
                              Get API key →
                            </a>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section className="settings-section">
                <h3>About</h3>
                <p className="about-text">
                  Threat Intel Agent v0.1.0 — Open-source threat intelligence tool.
                  <br />
                  Your API keys are stored locally and never sent to our servers.
                </p>
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

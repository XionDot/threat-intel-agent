import { useState, useEffect } from 'react';
import { Layout } from './components/Layout/Layout';
import { Input } from './components/Input/Input';
import { Results } from './components/Results/Results';
import { Settings } from './components/Settings/Settings';
import { EmptyState } from './components/EmptyState/EmptyState';
import { ResultSkeleton } from './components/Skeleton/Skeleton';
import { useSettingsStore } from './stores/settings';
import type { AnalyzeBulkResponse, PluginManifest } from '@threat-intel/shared';

export function App() {
  const [results, setResults] = useState<AnalyzeBulkResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [inputValue, setInputValue] = useState('');

  const { apiKeys, llmProvider, enabledSources, setEnabledSources } = useSettingsStore();

  // Initialize enabled sources on app startup
  useEffect(() => {
    if (enabledSources.length === 0) {
      fetch('/api/plugins')
        .then((r) => r.json())
        .then((data) => {
          const plugins = data.plugins || [];
          const defaultEnabled = plugins
            .filter((p: PluginManifest) => p.defaultEnabled !== false)
            .map((p: PluginManifest) => p.id);
          if (defaultEnabled.length > 0) {
            setEnabledSources(defaultEnabled);
          }
        })
        .catch(console.error);
    }
  }, [enabledSources.length, setEnabledSources]);

  const handleAnalyze = async (iocs: string[]) => {
    setIsLoading(true);
    setError(null);

    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          iocs,
          sources: enabledSources.length > 0 ? enabledSources : undefined,
          llmProvider: llmProvider || undefined,
          generateSummary: !!llmProvider && !!apiKeys[llmProvider],
          apiKeys,
        }),
      });

      if (!response.ok) {
        const err = await response.json();
        throw new Error(err.message || 'Analysis failed');
      }

      const data: AnalyzeBulkResponse = await response.json();
      setResults(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An error occurred');
    } finally {
      setIsLoading(false);
    }
  };

  const handleClear = () => {
    setResults(null);
    setError(null);
    setInputValue('');
  };

  const handleExampleClick = (ioc: string) => {
    setInputValue(ioc);
  };

  return (
    <Layout onSettingsClick={() => setShowSettings(true)}>
      <div className="app-content">
        <Input
          onAnalyze={handleAnalyze}
          onClear={handleClear}
          isLoading={isLoading}
          hasResults={!!results}
          initialValue={inputValue}
        />

        {error && (
          <div className="error-message">
            <span className="error-icon">⚠</span>
            {error}
          </div>
        )}

        {isLoading && (
          <div className="results">
            <ResultSkeleton />
          </div>
        )}

        {results && !isLoading && <Results data={results} />}

        {!results && !isLoading && !error && (
          <EmptyState onExampleClick={handleExampleClick} />
        )}
      </div>

      {showSettings && <Settings onClose={() => setShowSettings(false)} />}
    </Layout>
  );
}

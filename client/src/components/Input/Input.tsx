import { useState, useRef, useEffect } from 'react';
import { useHistoryStore } from '../../stores/history';
import './Input.css';

interface InputProps {
  onAnalyze: (iocs: string[]) => void;
  onClear: () => void;
  isLoading: boolean;
  hasResults: boolean;
  initialValue?: string;
}

export function Input({ onAnalyze, onClear, isLoading, hasResults, initialValue }: InputProps) {
  const [value, setValue] = useState(initialValue || '');
  const [iocCount, setIocCount] = useState(0);
  const [detectedType, setDetectedType] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const { history, addToHistory } = useHistoryStore();

  // Set initial value if provided
  useEffect(() => {
    if (initialValue) {
      setValue(initialValue);
    }
  }, [initialValue]);

  // Count IOCs and detect type as user types
  useEffect(() => {
    const lines = value.split(/[\n,]+/).filter((line) => line.trim().length > 0);
    setIocCount(lines.length);

    if (lines.length === 1) {
      setDetectedType(detectIOCType(lines[0].trim()));
    } else {
      setDetectedType(null);
    }
  }, [value]);

  // Keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Cmd/Ctrl + K to focus
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        textareaRef.current?.focus();
      }
      // Escape to clear
      if (e.key === 'Escape') {
        if (showHistory) {
          setShowHistory(false);
        } else if (value) {
          setValue('');
        } else {
          onClear();
        }
      }
      // / to focus (when not in input)
      if (e.key === '/' && document.activeElement !== textareaRef.current) {
        e.preventDefault();
        textareaRef.current?.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClear, showHistory, value]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!value.trim() || isLoading) return;

    const iocs = value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (iocs.length > 0) {
      // Add to history
      iocs.forEach(ioc => addToHistory(ioc));
      onAnalyze(iocs);
    }
  };

  const handleClear = () => {
    setValue('');
    onClear();
    textareaRef.current?.focus();
  };

  const handleHistoryClick = (ioc: string) => {
    setValue(ioc);
    setShowHistory(false);
    textareaRef.current?.focus();
  };

  const recentHistory = history.slice(0, 5);

  return (
    <div className="input-section">
      <form className="input-container" onSubmit={handleSubmit}>
        <div className="input-wrapper">
          <div className="input-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8"/>
              <line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
          </div>
          <textarea
            ref={textareaRef}
            className="input-field"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onFocus={() => !value && history.length > 0 && setShowHistory(true)}
            onBlur={() => setTimeout(() => setShowHistory(false), 150)}
            placeholder="Enter an IP, domain, hash, or CVE..."
            rows={1}
            disabled={isLoading}
            autoFocus
          />
          {value && (
            <div className="input-badges">
              {detectedType && <span className="detected-type">{detectedType}</span>}
              {iocCount > 1 && <span className="ioc-count">{iocCount} IOCs</span>}
              {!isLoading && (
                <button type="button" className="clear-input-btn" onClick={() => setValue('')}>
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                    <line x1="18" y1="6" x2="6" y2="18"/>
                    <line x1="6" y1="6" x2="18" y2="18"/>
                  </svg>
                </button>
              )}
            </div>
          )}

          <button
            type="submit"
            className="analyze-btn"
            disabled={!value.trim() || isLoading}
          >
            {isLoading ? (
              <>
                <span className="loading-spinner" />
                Analyzing
              </>
            ) : (
              <>
                Analyze
                <kbd className="btn-shortcut">↵</kbd>
              </>
            )}
          </button>
        </div>

        {/* History Dropdown */}
        {showHistory && recentHistory.length > 0 && (
          <div className="history-dropdown">
            <div className="history-label">Recent</div>
            {recentHistory.map((item, i) => (
              <button
                key={i}
                type="button"
                className="history-item"
                onMouseDown={() => handleHistoryClick(item.ioc)}
              >
                <span className="history-ioc">{item.ioc}</span>
                <span className="history-type">{item.type}</span>
              </button>
            ))}
          </div>
        )}
      </form>

      <div className="input-footer">
        <div className="shortcuts">
          <span className="shortcut"><kbd>/</kbd> focus</span>
          <span className="shortcut"><kbd>⌘K</kbd> focus</span>
          <span className="shortcut"><kbd>Esc</kbd> clear</span>
        </div>
        {hasResults && (
          <button type="button" className="new-search-btn" onClick={handleClear}>
            New search
          </button>
        )}
      </div>
    </div>
  );
}

function detectIOCType(value: string): string | null {
  const patterns: Array<[RegExp, string]> = [
    [/^CVE-\d{4}-\d{4,}$/i, 'CVE'],
    [/^[a-f0-9]{64}$/i, 'SHA256'],
    [/^[a-f0-9]{40}$/i, 'SHA1'],
    [/^[a-f0-9]{32}$/i, 'MD5'],
    [/^https?:\/\//i, 'URL'],
    [/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/, 'IP'],
    [/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i, 'Domain'],
    [/^[^\s@]+@[^\s@]+\.[^\s@]+$/, 'Email'],
  ];

  for (const [pattern, type] of patterns) {
    if (pattern.test(value)) {
      return type;
    }
  }

  return null;
}

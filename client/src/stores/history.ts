import { create } from 'zustand';
import { persist } from 'zustand/middleware';

interface HistoryItem {
  ioc: string;
  type: string;
  timestamp: number;
}

interface HistoryState {
  history: HistoryItem[];
  addToHistory: (ioc: string) => void;
  clearHistory: () => void;
}

function detectIOCType(value: string): string {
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

  return 'Unknown';
}

export const useHistoryStore = create<HistoryState>()(
  persist(
    (set, get) => ({
      history: [],

      addToHistory: (ioc: string) => {
        const trimmed = ioc.trim();
        if (!trimmed) return;

        const existing = get().history;
        // Remove if already exists
        const filtered = existing.filter((h) => h.ioc.toLowerCase() !== trimmed.toLowerCase());

        // Add to beginning
        const newItem: HistoryItem = {
          ioc: trimmed,
          type: detectIOCType(trimmed),
          timestamp: Date.now(),
        };

        // Keep only last 20
        const updated = [newItem, ...filtered].slice(0, 20);

        set({ history: updated });
      },

      clearHistory: () => set({ history: [] }),
    }),
    {
      name: 'threat-intel-history',
    }
  )
);

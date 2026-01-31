import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { UserSettings } from '@threat-intel/shared';

interface SettingsState extends UserSettings {
  setApiKey: (provider: string, key: string) => void;
  removeApiKey: (provider: string) => void;
  setLLMProvider: (provider: string) => void;
  setTheme: (theme: UserSettings['theme']) => void;
  toggleSource: (sourceId: string) => void;
  setEnabledSources: (sources: string[]) => void;
}

export const useSettingsStore = create<SettingsState>()(
  persist(
    (set) => ({
      // Default state
      llmProvider: '',
      llmModel: undefined,
      enabledSources: [],
      theme: 'system',
      apiKeys: {},

      // Actions
      setApiKey: (provider, key) =>
        set((state) => ({
          apiKeys: { ...state.apiKeys, [provider]: key },
        })),

      removeApiKey: (provider) =>
        set((state) => {
          const { [provider]: _, ...rest } = state.apiKeys;
          return { apiKeys: rest };
        }),

      setLLMProvider: (provider) =>
        set({ llmProvider: provider }),

      setTheme: (theme) =>
        set({ theme }),

      toggleSource: (sourceId) =>
        set((state) => ({
          enabledSources: state.enabledSources.includes(sourceId)
            ? state.enabledSources.filter((s) => s !== sourceId)
            : [...state.enabledSources, sourceId],
        })),

      setEnabledSources: (sources) =>
        set({ enabledSources: sources }),
    }),
    {
      name: 'threat-intel-settings',
      // Only persist these fields
      partialize: (state) => ({
        llmProvider: state.llmProvider,
        llmModel: state.llmModel,
        enabledSources: state.enabledSources,
        theme: state.theme,
        apiKeys: state.apiKeys,
      }),
    }
  )
);

// Theme effect hook
export function useThemeEffect() {
  const theme = useSettingsStore((state) => state.theme);

  if (typeof window !== 'undefined') {
    const root = document.documentElement;

    if (theme === 'system') {
      const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      root.setAttribute('data-theme', prefersDark ? 'dark' : 'light');
    } else {
      root.setAttribute('data-theme', theme);
    }
  }
}

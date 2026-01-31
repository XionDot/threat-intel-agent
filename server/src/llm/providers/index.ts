/**
 * LLM provider loader and registry
 */

import type { LLMProviderManifest } from '@threat-intel/shared';
import type { LLMProvider } from './_base.js';

// Import built-in providers
import anthropic from './anthropic.js';
import openai from './openai.js';
import ollama from './ollama.js';

const providers: Map<string, LLMProvider> = new Map();

/**
 * Load all providers
 */
export async function loadProviders(): Promise<void> {
  const builtInProviders: LLMProvider[] = [anthropic, openai, ollama];

  for (const provider of builtInProviders) {
    providers.set(provider.manifest.id, provider);
    console.log(`Loaded LLM provider: ${provider.manifest.name}`);
  }
}

/**
 * Get a provider by ID
 */
export function getProvider(id: string): LLMProvider | undefined {
  return providers.get(id);
}

/**
 * List all provider manifests
 */
export function listProviders(): LLMProviderManifest[] {
  return Array.from(providers.values()).map((p) => p.manifest);
}

/**
 * Check if a provider is available
 */
export function hasProvider(id: string): boolean {
  return providers.has(id);
}

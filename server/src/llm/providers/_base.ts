/**
 * Base interface for LLM providers
 *
 * To create a new provider:
 * 1. Copy this template
 * 2. Implement the LLMProvider interface
 * 3. Export as default
 * 4. Add to providers/index.ts
 */

import type { LLMProviderManifest, LLMRequest, LLMResponse } from '@threat-intel/shared';

export interface LLMProvider {
  /**
   * Provider metadata
   */
  manifest: LLMProviderManifest;

  /**
   * Validate API key format (optional)
   */
  validateApiKey?: (apiKey: string) => boolean;

  /**
   * Generate a completion from the LLM
   *
   * @param request - The completion request
   * @param apiKey - User's API key
   * @returns The LLM response with content and usage info
   */
  complete(request: LLMRequest, apiKey: string): Promise<LLMResponse>;
}

// Re-export types for provider authors
export type { LLMProviderManifest, LLMRequest, LLMResponse };

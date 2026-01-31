/**
 * Base interface for enrichment plugins
 *
 * To create a new plugin:
 * 1. Copy this template
 * 2. Implement the EnrichmentPlugin interface
 * 3. Export as default
 * 4. The plugin will be auto-loaded on server start
 */

import type {
  IOCType,
  EnrichmentResult,
  PluginManifest,
} from '@threat-intel/shared';

export interface EnrichmentPlugin {
  /**
   * Plugin metadata
   */
  manifest: PluginManifest;

  /**
   * Validate API key format (optional)
   * Does not verify connectivity, just format
   */
  validateApiKey?: (apiKey: string) => boolean;

  /**
   * Enrich an IOC with threat intelligence
   *
   * @param ioc - The indicator value (already sanitized)
   * @param iocType - Detected type of the indicator
   * @param apiKey - User's API key (if required)
   * @returns Enrichment result with verdict, confidence, and details
   */
  enrich(
    ioc: string,
    iocType: IOCType,
    apiKey?: string
  ): Promise<EnrichmentResult>;
}

// Re-export types for plugin authors
export type { IOCType, EnrichmentResult, PluginManifest };

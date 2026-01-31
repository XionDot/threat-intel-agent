/**
 * Plugin loader and registry
 * Automatically loads all plugins from this directory
 */

import type { IOCType, PluginManifest } from '@threat-intel/shared';
import type { EnrichmentPlugin } from './_base.js';

// Import built-in plugins
import virustotal from './virustotal.js';
import abuseipdb from './abuseipdb.js';
import ipgeolocation from './ipgeolocation.js';
import greynoise from './greynoise.js';
import urlhaus from './urlhaus.js';
import threatfox from './threatfox.js';
import shodan from './shodan.js';
import urlscan from './urlscan.js';
import otx from './otx.js';
import hibp from './hibp.js';

const plugins: Map<string, EnrichmentPlugin> = new Map();

/**
 * Load all plugins
 */
export async function loadPlugins(): Promise<void> {
  // Register built-in plugins
  const builtInPlugins: EnrichmentPlugin[] = [
    virustotal,
    abuseipdb,
    ipgeolocation,
    greynoise,
    urlhaus,
    threatfox,
    shodan,
    urlscan,
    otx,
    hibp,
  ];

  for (const plugin of builtInPlugins) {
    plugins.set(plugin.manifest.id, plugin);
    console.log(`Loaded enrichment plugin: ${plugin.manifest.name}`);
  }

  // TODO: Load community plugins from /plugins/community/
}

/**
 * Get a plugin by ID
 */
export function getPlugin(id: string): EnrichmentPlugin | undefined {
  return plugins.get(id);
}

/**
 * List all plugin manifests
 */
export function listPlugins(): PluginManifest[] {
  return Array.from(plugins.values()).map((p) => p.manifest);
}

/**
 * Get all plugins that support a specific IOC type
 */
export function getPluginsForType(iocType: IOCType): EnrichmentPlugin[] {
  return Array.from(plugins.values()).filter((p) =>
    p.manifest.supportedTypes.includes(iocType)
  );
}

/**
 * Check if a plugin is available
 */
export function hasPlugin(id: string): boolean {
  return plugins.has(id);
}

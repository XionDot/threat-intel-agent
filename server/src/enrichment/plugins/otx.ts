/**
 * AlienVault OTX enrichment plugin
 * https://otx.alienvault.com/
 * Free with API key - community threat intelligence
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'otx',
  name: 'AlienVault OTX',
  description: 'Community-driven threat intelligence',
  version: '1.0.0',
  supportedTypes: ['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256'],
  requiresApiKey: true,
  apiKeyUrl: 'https://otx.alienvault.com/api',
  rateLimit: {
    requests: 10,
    windowMs: 60000,
  },
};

function validateApiKey(apiKey: string): boolean {
  return apiKey.length >= 32;
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('AlienVault OTX requires an API key');
  }

  const endpoint = getEndpoint(ioc, iocType);

  const response = await fetch(endpoint, {
    headers: {
      'X-OTX-API-KEY': apiKey,
    },
  });

  if (!response.ok) {
    if (response.status === 404) {
      return {
        source: 'otx',
        ioc,
        iocType,
        verdict: 'clean',
        confidence: 60,
        summary: 'Not found in OTX database',
        details: { status: 'Not listed' },
        rawResponse: null,
        tags: [],
        references: [],
        timestamp: new Date().toISOString(),
      };
    }
    throw new Error(`OTX API error: ${response.status}`);
  }

  const data = await response.json() as any;
  return normalizeResponse(ioc, iocType, data);
}

function getEndpoint(ioc: string, iocType: IOCType): string {
  const base = 'https://otx.alienvault.com/api/v1/indicators';

  switch (iocType) {
    case 'ip':
      return `${base}/IPv4/${encodeURIComponent(ioc)}/general`;
    case 'domain':
      return `${base}/domain/${encodeURIComponent(ioc)}/general`;
    case 'url':
      return `${base}/url/${encodeURIComponent(ioc)}/general`;
    case 'hash_md5':
      return `${base}/file/${encodeURIComponent(ioc)}/general`;
    case 'hash_sha1':
      return `${base}/file/${encodeURIComponent(ioc)}/general`;
    case 'hash_sha256':
      return `${base}/file/${encodeURIComponent(ioc)}/general`;
    default:
      throw new Error(`OTX does not support IOC type: ${iocType}`);
  }
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const pulseCount = data.pulse_info?.count || 0;
  const pulses = data.pulse_info?.pulses || [];
  const tags: string[] = [];

  // Determine verdict based on pulse count and reputation
  let verdict: EnrichmentResult['verdict'] = 'clean';
  let confidence = 65;

  if (pulseCount > 0) {
    verdict = pulseCount >= 5 ? 'malicious' : 'suspicious';
    confidence = Math.min(95, 60 + pulseCount * 5);
    tags.push('In Threat Pulses');
  }

  // Extract tags from pulses
  pulses.slice(0, 5).forEach((pulse: any) => {
    if (pulse.tags) {
      tags.push(...pulse.tags.slice(0, 3));
    }
    if (pulse.malware_families) {
      tags.push(...pulse.malware_families);
    }
  });

  // Build summary
  let summary = pulseCount > 0
    ? `Found in ${pulseCount} threat pulse${pulseCount !== 1 ? 's' : ''}`
    : 'Not found in any threat pulses';

  const details: Record<string, unknown> = {
    pulseCount,
    reputation: data.reputation,
    country: data.country_name || data.country,
    asn: data.asn,
  };

  // Add validation info
  if (data.validation) {
    details.validation = data.validation.map((v: any) => v.source).join(', ');
  }

  // Add recent pulse names
  if (pulses.length > 0) {
    details.recentPulses = pulses
      .slice(0, 3)
      .map((p: any) => p.name)
      .join('; ');
  }

  // Add malware families if present
  const malwareFamilies = new Set<string>();
  pulses.forEach((pulse: any) => {
    if (pulse.malware_families) {
      pulse.malware_families.forEach((m: string) => malwareFamilies.add(m));
    }
  });
  if (malwareFamilies.size > 0) {
    details.malwareFamilies = Array.from(malwareFamilies).slice(0, 5).join(', ');
    summary += ` (${Array.from(malwareFamilies).slice(0, 2).join(', ')})`;
  }

  return {
    source: 'otx',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags: [...new Set(tags)].slice(0, 10),
    references: pulses.slice(0, 3).map((p: any) => `https://otx.alienvault.com/pulse/${p.id}`),
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

/**
 * GreyNoise enrichment plugin
 * https://docs.greynoise.io/
 * Free Community API - identifies mass scanners vs targeted attacks
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'greynoise',
  name: 'GreyNoise',
  description: 'Identifies mass internet scanners and background noise',
  version: '1.0.0',
  supportedTypes: ['ip'],
  requiresApiKey: false, // Community API is free
  rateLimit: {
    requests: 50,
    windowMs: 86400000, // 50 requests per day for community
  },
};

function validateApiKey(): boolean {
  return true; // Community API doesn't require a key
}

async function enrich(
  ioc: string,
  iocType: IOCType,
): Promise<EnrichmentResult> {
  if (iocType !== 'ip') {
    throw new Error('GreyNoise only supports IP addresses');
  }

  // Community API endpoint
  const url = `https://api.greynoise.io/v3/community/${encodeURIComponent(ioc)}`;

  const response = await fetch(url, {
    headers: {
      Accept: 'application/json',
    },
  });

  if (response.status === 404) {
    // IP not found in GreyNoise = not a known scanner
    return {
      source: 'greynoise',
      ioc,
      iocType,
      verdict: 'unknown',
      confidence: 60,
      summary: 'Not observed scanning the internet',
      details: {
        noise: false,
        riot: false,
        message: 'IP not found in GreyNoise database',
      },
      rawResponse: { ip: ioc, noise: false, riot: false },
      tags: [],
      references: [`https://viz.greynoise.io/ip/${ioc}`],
      timestamp: new Date().toISOString(),
    };
  }

  if (!response.ok) {
    throw new Error(`GreyNoise API error: ${response.status}`);
  }

  const data = await response.json();
  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const isNoise = data.noise === true;
  const isRiot = data.riot === true; // RIOT = Rule It OuT (benign services like Google, Microsoft)
  const classification = data.classification || 'unknown';

  let verdict: EnrichmentResult['verdict'] = 'unknown';
  let summary = '';
  const tags: string[] = [];

  if (isRiot) {
    verdict = 'clean';
    summary = `Known benign service: ${data.name || 'Legitimate infrastructure'}`;
    tags.push('RIOT', 'Benign');
  } else if (isNoise) {
    if (classification === 'malicious') {
      verdict = 'malicious';
      summary = 'Mass internet scanner with malicious classification';
      tags.push('Mass Scanner', 'Malicious');
    } else if (classification === 'benign') {
      verdict = 'clean';
      summary = 'Benign mass scanner (security researchers, search engines)';
      tags.push('Mass Scanner', 'Benign');
    } else {
      verdict = 'suspicious';
      summary = 'Mass internet scanner detected';
      tags.push('Mass Scanner');
    }
  } else {
    verdict = 'unknown';
    summary = 'Not observed in mass scanning activity';
  }

  // Add name as tag if present
  if (data.name) {
    tags.push(data.name);
  }

  const details: Record<string, unknown> = {
    noise: isNoise,
    riot: isRiot,
    classification,
  };

  if (data.name) details.name = data.name;
  if (data.link) details.link = data.link;
  if (data.last_seen) details.lastSeen = data.last_seen;
  if (data.message) details.message = data.message;

  const confidence = isRiot ? 95 : isNoise ? 85 : 50;

  return {
    source: 'greynoise',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags,
    references: [`https://viz.greynoise.io/ip/${ioc}`],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

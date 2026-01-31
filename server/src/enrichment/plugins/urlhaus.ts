/**
 * URLhaus enrichment plugin
 * https://urlhaus.abuse.ch/
 * Free API - malicious URL database from abuse.ch
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'urlhaus',
  name: 'URLhaus',
  description: 'Malicious URL database from abuse.ch (may require auth)',
  version: '1.0.0',
  supportedTypes: ['url', 'domain', 'ip'],
  requiresApiKey: false,
  rateLimit: {
    requests: 100,
    windowMs: 60000,
  },
  defaultEnabled: false, // Disabled by default - API may require authentication
};

function validateApiKey(): boolean {
  return true;
}

async function enrich(
  ioc: string,
  iocType: IOCType,
): Promise<EnrichmentResult> {
  let endpoint = '';
  let body = '';

  if (iocType === 'url') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/url/';
    body = `url=${encodeURIComponent(ioc)}`;
  } else if (iocType === 'domain') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/host/';
    body = `host=${encodeURIComponent(ioc)}`;
  } else if (iocType === 'ip') {
    endpoint = 'https://urlhaus-api.abuse.ch/v1/host/';
    body = `host=${encodeURIComponent(ioc)}`;
  } else {
    throw new Error(`URLhaus does not support IOC type: ${iocType}`);
  }

  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  });

  if (!response.ok) {
    throw new Error(`URLhaus API error: ${response.status}`);
  }

  const data = await response.json();
  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const queryStatus = data.query_status;

  // No results found
  if (queryStatus === 'no_results') {
    return {
      source: 'urlhaus',
      ioc,
      iocType,
      verdict: 'clean',
      confidence: 70,
      summary: 'Not found in URLhaus malware database',
      details: { status: 'Not listed' },
      rawResponse: data,
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  if (queryStatus !== 'ok') {
    throw new Error(`URLhaus query failed: ${queryStatus}`);
  }

  // For URL lookups
  if (data.url_status || data.threat) {
    return normalizeUrlResponse(ioc, iocType, data);
  }

  // For host lookups (domain/IP)
  return normalizeHostResponse(ioc, iocType, data);
}

function normalizeUrlResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const status = data.url_status || 'unknown';
  const threat = data.threat || 'unknown';
  const tags: string[] = data.tags || [];

  let verdict: EnrichmentResult['verdict'] = 'malicious';
  let summary = `Malicious URL distributing ${threat}`;

  if (status === 'offline') {
    summary += ' (currently offline)';
  }

  const details: Record<string, unknown> = {
    status,
    threat,
    dateAdded: data.date_added,
    urlhausReference: data.urlhaus_reference,
  };

  if (data.payloads && data.payloads.length > 0) {
    const payload = data.payloads[0];
    details.payloadType = payload.file_type;
    details.payloadSignature = payload.signature;
    if (payload.virustotal) {
      details.vtDetections = `${payload.virustotal.percent}% detection rate`;
    }
  }

  return {
    source: 'urlhaus',
    ioc,
    iocType,
    verdict,
    confidence: 95,
    summary,
    details,
    rawResponse: data,
    tags: [...tags, threat],
    references: data.urlhaus_reference ? [data.urlhaus_reference] : [],
    timestamp: new Date().toISOString(),
  };
}

function normalizeHostResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const urlCount = data.url_count || 0;
  const urls = data.urls || [];
  const blacklists = data.blacklists || {};

  const tags: string[] = [];
  const threats = new Set<string>();

  for (const url of urls) {
    if (url.threat) threats.add(url.threat);
    if (url.tags) {
      for (const tag of url.tags) {
        if (!tags.includes(tag)) tags.push(tag);
      }
    }
  }

  // Check blacklist status
  const isBlacklisted = Object.values(blacklists).some(v => v === 'listed');

  let verdict: EnrichmentResult['verdict'] = 'malicious';
  let confidence = 90;
  let summary = '';

  if (urlCount > 0) {
    summary = `Hosts ${urlCount} malicious URL${urlCount > 1 ? 's' : ''}`;
    if (threats.size > 0) {
      summary += ` (${Array.from(threats).join(', ')})`;
    }
  }

  const details: Record<string, unknown> = {
    urlCount,
    firstSeen: data.firstseen,
    blacklistStatus: blacklists,
  };

  if (urls.length > 0) {
    details.recentUrls = urls.slice(0, 3).map((u: any) => ({
      url: u.url,
      status: u.url_status,
      threat: u.threat,
    }));
  }

  return {
    source: 'urlhaus',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags: [...tags, ...Array.from(threats)],
    references: data.urlhaus_reference ? [data.urlhaus_reference] : [],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

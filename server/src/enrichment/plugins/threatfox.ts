/**
 * ThreatFox enrichment plugin
 * https://threatfox.abuse.ch/
 * Free API - IOC database from abuse.ch
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'threatfox',
  name: 'ThreatFox',
  description: 'IOC database tracking malware and botnets (may require auth)',
  version: '1.0.0',
  supportedTypes: ['ip', 'domain', 'hash_md5', 'hash_sha256'],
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
  const endpoint = 'https://threatfox-api.abuse.ch/api/v1/';

  if (!['ip', 'domain', 'hash_md5', 'hash_sha256'].includes(iocType)) {
    throw new Error(`ThreatFox does not support IOC type: ${iocType}`);
  }

  const requestBody = JSON.stringify({
    query: 'search_ioc',
    search_term: ioc,
  });

  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    },
    body: requestBody,
  });

  // ThreatFox returns 200 even for "not found" - check response body
  const data = await response.json();

  if (!response.ok && data.query_status !== 'no_result') {
    throw new Error(`ThreatFox API error: ${response.status}`);
  }

  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const queryStatus = data.query_status;

  // No results found
  if (queryStatus === 'no_result') {
    return {
      source: 'threatfox',
      ioc,
      iocType,
      verdict: 'clean',
      confidence: 65,
      summary: 'Not found in ThreatFox IOC database',
      details: { status: 'Not listed' },
      rawResponse: data,
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  if (queryStatus !== 'ok') {
    throw new Error(`ThreatFox query failed: ${queryStatus}`);
  }

  const results = data.data || [];
  if (results.length === 0) {
    return {
      source: 'threatfox',
      ioc,
      iocType,
      verdict: 'clean',
      confidence: 65,
      summary: 'Not found in ThreatFox IOC database',
      details: { status: 'Not listed' },
      rawResponse: data,
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  // Use the most recent/relevant result
  const result = results[0];
  const malwareFamily = result.malware || 'Unknown malware';
  const threatType = result.threat_type || 'unknown';
  const confidence_level = result.confidence_level || 50;

  const tags: string[] = [];
  if (result.malware) tags.push(result.malware);
  if (result.threat_type) tags.push(result.threat_type);
  if (result.tags && Array.isArray(result.tags)) {
    tags.push(...result.tags);
  }

  let verdict: EnrichmentResult['verdict'] = 'malicious';
  let summary = `Associated with ${malwareFamily}`;

  if (threatType === 'botnet_cc') {
    summary = `Botnet C2 server for ${malwareFamily}`;
    tags.push('C2', 'Botnet');
  } else if (threatType === 'payload_delivery') {
    summary = `Payload delivery for ${malwareFamily}`;
    tags.push('Payload Delivery');
  } else if (threatType === 'payload') {
    summary = `Malware payload: ${malwareFamily}`;
    tags.push('Malware');
  }

  const details: Record<string, unknown> = {
    malwareFamily,
    threatType,
    confidenceLevel: `${confidence_level}%`,
    firstSeen: result.first_seen,
    lastSeen: result.last_seen,
    reporter: result.reporter,
  };

  if (result.malware_printable) {
    details.malwareName = result.malware_printable;
  }

  if (result.reference) {
    details.reference = result.reference;
  }

  // Calculate our confidence based on ThreatFox's confidence
  const ourConfidence = Math.min(95, Math.max(70, confidence_level));

  return {
    source: 'threatfox',
    ioc,
    iocType,
    verdict,
    confidence: ourConfidence,
    summary,
    details,
    rawResponse: data,
    tags: [...new Set(tags)], // Dedupe tags
    references: result.reference ? [result.reference] : [],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

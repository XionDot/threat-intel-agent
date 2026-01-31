/**
 * Shodan enrichment plugin
 * https://shodan.io/
 * Requires API key - infrastructure and port scanning data
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'shodan',
  name: 'Shodan',
  description: 'Internet-wide scanning data for IP infrastructure',
  version: '1.0.0',
  supportedTypes: ['ip'],
  requiresApiKey: true,
  apiKeyUrl: 'https://account.shodan.io/',
  rateLimit: {
    requests: 1,
    windowMs: 1000, // 1 request per second for free tier
  },
};

function validateApiKey(apiKey: string): boolean {
  return /^[a-zA-Z0-9]{32}$/.test(apiKey);
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('Shodan requires an API key');
  }

  if (iocType !== 'ip') {
    throw new Error(`Shodan does not support IOC type: ${iocType}`);
  }

  const endpoint = `https://api.shodan.io/shodan/host/${encodeURIComponent(ioc)}?key=${apiKey}`;

  const response = await fetch(endpoint);

  if (response.status === 404) {
    return {
      source: 'shodan',
      ioc,
      iocType,
      verdict: 'unknown',
      confidence: 50,
      summary: 'No data found in Shodan',
      details: { status: 'Not indexed' },
      rawResponse: null,
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Shodan API error: ${response.status} - ${errorText}`);
  }

  const data = await response.json();
  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const ports = data.ports || [];
  const vulns = data.vulns || [];
  const hostnames = data.hostnames || [];
  const tags: string[] = [];

  // Determine verdict based on vulnerabilities and suspicious ports
  let verdict: EnrichmentResult['verdict'] = 'clean';
  let confidence = 60;

  const suspiciousPorts = [22, 23, 25, 445, 3389, 5900, 6379, 27017];
  const hasSuspiciousPorts = ports.some((p: number) => suspiciousPorts.includes(p));

  if (vulns.length > 0) {
    verdict = 'suspicious';
    confidence = 75;
    tags.push('Vulnerable');
    vulns.slice(0, 5).forEach((v: string) => tags.push(v));
  }

  if (hasSuspiciousPorts) {
    if (verdict === 'clean') verdict = 'suspicious';
    confidence = Math.max(confidence, 65);
    tags.push('Exposed Services');
  }

  // Build summary
  let summary = `${ports.length} open port${ports.length !== 1 ? 's' : ''}`;
  if (vulns.length > 0) {
    summary += `, ${vulns.length} known vulnerabilit${vulns.length !== 1 ? 'ies' : 'y'}`;
  }
  if (hostnames.length > 0) {
    summary += ` (${hostnames[0]})`;
  }

  const details: Record<string, unknown> = {
    openPorts: ports.slice(0, 10).join(', '),
    organization: data.org,
    asn: data.asn,
    isp: data.isp,
    country: data.country_name,
    city: data.city,
    lastUpdate: data.last_update,
  };

  if (hostnames.length > 0) {
    details.hostnames = hostnames.slice(0, 5).join(', ');
  }

  if (vulns.length > 0) {
    details.vulnerabilities = vulns.slice(0, 10).join(', ');
  }

  // Add service info
  if (data.data && data.data.length > 0) {
    const services = data.data
      .slice(0, 5)
      .map((d: any) => `${d.port}/${d.transport}: ${d.product || d._shodan?.module || 'unknown'}`)
      .join('; ');
    details.services = services;
  }

  return {
    source: 'shodan',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags: [...new Set(tags)],
    references: [`https://www.shodan.io/host/${ioc}`],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

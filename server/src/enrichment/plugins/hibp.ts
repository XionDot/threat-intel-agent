/**
 * Have I Been Pwned enrichment plugin
 * https://haveibeenpwned.com/
 * Requires API key - email breach data
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'hibp',
  name: 'Have I Been Pwned',
  description: 'Email breach and exposure data',
  version: '1.0.0',
  supportedTypes: ['email'],
  requiresApiKey: true,
  apiKeyUrl: 'https://haveibeenpwned.com/API/Key',
  rateLimit: {
    requests: 10,
    windowMs: 60000,
  },
};

function validateApiKey(apiKey: string): boolean {
  return apiKey.length >= 20;
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('Have I Been Pwned requires an API key');
  }

  if (iocType !== 'email') {
    throw new Error(`HIBP does not support IOC type: ${iocType}`);
  }

  // Check breaches
  const breachEndpoint = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(ioc)}?truncateResponse=false`;

  const response = await fetch(breachEndpoint, {
    headers: {
      'hibp-api-key': apiKey,
      'user-agent': 'ThreatIntelAgent',
    },
  });

  if (response.status === 404) {
    return {
      source: 'hibp',
      ioc,
      iocType,
      verdict: 'clean',
      confidence: 85,
      summary: 'No breaches found for this email',
      details: { status: 'Not breached' },
      rawResponse: null,
      tags: ['Clean'],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  if (response.status === 429) {
    throw new Error('HIBP rate limit exceeded. Please wait before retrying.');
  }

  if (!response.ok) {
    throw new Error(`HIBP API error: ${response.status}`);
  }

  const breaches = await response.json() as any[];
  return normalizeResponse(ioc, iocType, breaches);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  breaches: any[]
): EnrichmentResult {
  const tags: string[] = ['Breached'];
  let verdict: EnrichmentResult['verdict'] = 'suspicious';
  let confidence = 80;

  // Higher severity for more breaches or sensitive data
  const sensitiveBreaches = breaches.filter(b => b.IsSensitive);
  const recentBreaches = breaches.filter(b => {
    const breachDate = new Date(b.BreachDate);
    const oneYearAgo = new Date();
    oneYearAgo.setFullYear(oneYearAgo.getFullYear() - 1);
    return breachDate > oneYearAgo;
  });

  if (breaches.length >= 5 || sensitiveBreaches.length > 0) {
    verdict = 'malicious';
    confidence = 90;
  }

  if (recentBreaches.length > 0) {
    tags.push('Recent Breach');
  }

  // Extract data classes exposed
  const dataClasses = new Set<string>();
  breaches.forEach(breach => {
    if (breach.DataClasses) {
      breach.DataClasses.forEach((dc: string) => dataClasses.add(dc));
    }
  });

  // Add significant data classes as tags
  const sensitiveClasses = ['Passwords', 'Credit cards', 'Bank account numbers', 'Social security numbers'];
  sensitiveClasses.forEach(sc => {
    if (dataClasses.has(sc)) {
      tags.push(sc);
    }
  });

  // Build summary
  const breachNames = breaches.slice(0, 3).map(b => b.Name);
  let summary = `Found in ${breaches.length} breach${breaches.length !== 1 ? 'es' : ''}`;
  if (breachNames.length > 0) {
    summary += `: ${breachNames.join(', ')}`;
    if (breaches.length > 3) {
      summary += ` +${breaches.length - 3} more`;
    }
  }

  const details: Record<string, unknown> = {
    totalBreaches: breaches.length,
    sensitiveBreaches: sensitiveBreaches.length,
    recentBreaches: recentBreaches.length,
    dataExposed: Array.from(dataClasses).slice(0, 10).join(', '),
  };

  // Add breach timeline
  const dates = breaches.map(b => b.BreachDate).sort();
  if (dates.length > 0) {
    details.firstBreach = dates[0];
    details.latestBreach = dates[dates.length - 1];
  }

  // Add notable breaches
  details.notableBreaches = breaches
    .sort((a, b) => b.PwnCount - a.PwnCount)
    .slice(0, 5)
    .map(b => `${b.Name} (${new Date(b.BreachDate).getFullYear()})`)
    .join(', ');

  return {
    source: 'hibp',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: breaches,
    tags: [...new Set(tags)].slice(0, 10),
    references: ['https://haveibeenpwned.com/'],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

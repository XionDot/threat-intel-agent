/**
 * AbuseIPDB enrichment plugin
 * https://www.abuseipdb.com/
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'abuseipdb',
  name: 'AbuseIPDB',
  description: 'IP address abuse reports and blacklist checking',
  version: '1.0.0',
  supportedTypes: ['ip'],
  requiresApiKey: true,
  apiKeyUrl: 'https://www.abuseipdb.com/account/api',
  rateLimit: {
    requests: 1000,
    windowMs: 86400000, // Free tier: 1000 requests per day
  },
};

function validateApiKey(apiKey: string): boolean {
  // AbuseIPDB API keys are 80 hex characters
  return /^[a-f0-9]{80}$/i.test(apiKey);
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('AbuseIPDB API key is required');
  }

  if (iocType !== 'ip') {
    throw new Error('AbuseIPDB only supports IP addresses');
  }

  const url = new URL('https://api.abuseipdb.com/api/v2/check');
  url.searchParams.set('ipAddress', ioc);
  url.searchParams.set('maxAgeInDays', '90');
  url.searchParams.set('verbose', 'true');

  const response = await fetch(url.toString(), {
    headers: {
      Key: apiKey,
      Accept: 'application/json',
    },
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(
      `AbuseIPDB API error: ${response.status} - ${error.errors?.[0]?.detail || 'Unknown error'}`
    );
  }

  const data = await response.json();
  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const info = data.data || {};

  const abuseScore = info.abuseConfidenceScore || 0;
  const totalReports = info.totalReports || 0;

  // Determine verdict based on abuse confidence score
  let verdict: EnrichmentResult['verdict'];
  if (abuseScore >= 80) {
    verdict = 'malicious';
  } else if (abuseScore >= 25) {
    verdict = 'suspicious';
  } else if (totalReports === 0) {
    verdict = 'clean';
  } else {
    verdict = 'suspicious';
  }

  // Confidence is inverse of abuse score
  const confidence = 100 - abuseScore;

  // Extract categories from reports
  const categories: string[] = [];
  if (info.reports && Array.isArray(info.reports)) {
    const categorySet = new Set<number>();
    for (const report of info.reports) {
      if (report.categories) {
        for (const cat of report.categories) {
          categorySet.add(cat);
        }
      }
    }
    categories.push(...Array.from(categorySet).map(getCategoryName));
  }

  const details: Record<string, unknown> = {
    abuseConfidenceScore: `${abuseScore}%`,
    totalReports,
    countryCode: info.countryCode,
    isp: info.isp,
    domain: info.domain,
    usageType: info.usageType,
    isWhitelisted: info.isWhitelisted,
    isTor: info.isTor,
  };

  if (info.lastReportedAt) {
    details.lastReportedAt = info.lastReportedAt;
  }

  return {
    source: 'abuseipdb',
    ioc,
    iocType,
    verdict,
    confidence,
    summary: totalReports > 0
      ? `${abuseScore}% abuse confidence score from ${totalReports} reports`
      : 'No abuse reports found',
    details,
    rawResponse: data,
    tags: categories,
    references: [`https://www.abuseipdb.com/check/${ioc}`],
    timestamp: new Date().toISOString(),
  };
}

function getCategoryName(categoryId: number): string {
  const categories: Record<number, string> = {
    1: 'DNS Compromise',
    2: 'DNS Poisoning',
    3: 'Fraud Orders',
    4: 'DDoS Attack',
    5: 'FTP Brute-Force',
    6: 'Ping of Death',
    7: 'Phishing',
    8: 'Fraud VoIP',
    9: 'Open Proxy',
    10: 'Web Spam',
    11: 'Email Spam',
    12: 'Blog Spam',
    13: 'VPN IP',
    14: 'Port Scan',
    15: 'Hacking',
    16: 'SQL Injection',
    17: 'Spoofing',
    18: 'Brute-Force',
    19: 'Bad Web Bot',
    20: 'Exploited Host',
    21: 'Web App Attack',
    22: 'SSH',
    23: 'IoT Targeted',
  };
  return categories[categoryId] || `Category ${categoryId}`;
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

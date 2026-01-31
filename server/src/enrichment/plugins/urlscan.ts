/**
 * URLScan.io enrichment plugin
 * https://urlscan.io/
 * Free tier available - website screenshots and analysis
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'urlscan',
  name: 'URLScan.io',
  description: 'Website scanning and screenshot analysis',
  version: '1.0.0',
  supportedTypes: ['url', 'domain'],
  requiresApiKey: true,
  apiKeyUrl: 'https://urlscan.io/user/signup',
  rateLimit: {
    requests: 2,
    windowMs: 60000, // 2 requests per minute for free tier
  },
};

function validateApiKey(apiKey: string): boolean {
  return apiKey.length > 10;
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('URLScan.io requires an API key');
  }

  // Search for existing scans first
  const searchQuery = iocType === 'url' ? `page.url:"${ioc}"` : `domain:${ioc}`;
  const searchUrl = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(searchQuery)}&size=1`;

  const searchResponse = await fetch(searchUrl, {
    headers: {
      'API-Key': apiKey,
    },
  });

  if (!searchResponse.ok) {
    throw new Error(`URLScan.io API error: ${searchResponse.status}`);
  }

  const searchData = await searchResponse.json() as { results?: any[] };

  if (!searchData.results || searchData.results.length === 0) {
    return {
      source: 'urlscan',
      ioc,
      iocType,
      verdict: 'unknown',
      confidence: 40,
      summary: 'No previous scans found',
      details: { status: 'Not scanned' },
      rawResponse: null,
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
    };
  }

  // Get the most recent scan result
  const latestScan = searchData.results[0];
  const resultUrl = `https://urlscan.io/api/v1/result/${latestScan._id}/`;

  const resultResponse = await fetch(resultUrl, {
    headers: {
      'API-Key': apiKey,
    },
  });

  if (!resultResponse.ok) {
    // Return basic info from search if detailed result fails
    return normalizeSearchResult(ioc, iocType, latestScan);
  }

  const resultData = await resultResponse.json() as any;
  return normalizeResponse(ioc, iocType, resultData, latestScan);
}

function normalizeSearchResult(
  ioc: string,
  iocType: IOCType,
  scan: any
): EnrichmentResult {
  const verdict: EnrichmentResult['verdict'] = scan.verdicts?.overall?.malicious
    ? 'malicious'
    : scan.verdicts?.overall?.score > 0
    ? 'suspicious'
    : 'clean';

  return {
    source: 'urlscan',
    ioc,
    iocType,
    verdict,
    confidence: 60,
    summary: `Scanned ${new Date(scan.task.time).toLocaleDateString()}`,
    details: {
      url: scan.task.url,
      domain: scan.task.domain,
      country: scan.page?.country,
      server: scan.page?.server,
    },
    rawResponse: scan,
    tags: [],
    references: [`https://urlscan.io/result/${scan._id}/`],
    timestamp: new Date().toISOString(),
  };
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any,
  scan: any
): EnrichmentResult {
  const tags: string[] = [];
  let verdict: EnrichmentResult['verdict'] = 'clean';
  let confidence = 70;

  // Check verdicts
  const verdicts = data.verdicts || {};
  const overallVerdict = verdicts.overall || {};
  const urlscanVerdict = verdicts.urlscan || {};

  if (overallVerdict.malicious || urlscanVerdict.malicious) {
    verdict = 'malicious';
    confidence = 90;
    tags.push('Malicious');
  } else if (overallVerdict.score > 0 || urlscanVerdict.score > 0) {
    verdict = 'suspicious';
    confidence = 75;
    tags.push('Suspicious');
  }

  // Add categories
  if (urlscanVerdict.categories && urlscanVerdict.categories.length > 0) {
    tags.push(...urlscanVerdict.categories);
  }

  // Build summary
  const page = data.page || {};
  let summary = page.title || page.domain || ioc;
  if (verdict === 'malicious') {
    summary = `Malicious: ${summary}`;
  }

  const details: Record<string, unknown> = {
    title: page.title,
    domain: page.domain,
    ip: page.ip,
    country: page.country,
    server: page.server,
    tlsIssuer: page.tlsIssuer,
    redirected: page.redirected,
  };

  // Add stats
  const stats = data.stats || {};
  if (stats.requests) {
    details.requests = stats.requests;
  }
  if (stats.uniqIPs) {
    details.uniqueIPs = stats.uniqIPs;
  }
  if (stats.uniqCountries) {
    details.uniqueCountries = stats.uniqCountries;
  }

  // Add threat info if available
  const lists = data.lists || {};
  if (lists.urls && lists.urls.length > 0) {
    details.urlsLoaded = lists.urls.length;
  }

  return {
    source: 'urlscan',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags: [...new Set(tags)],
    references: [
      `https://urlscan.io/result/${scan._id}/`,
      data.task?.screenshotURL,
    ].filter(Boolean),
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

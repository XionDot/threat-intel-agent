/**
 * IP Geolocation enrichment plugin
 * Uses ip-api.com (free tier, no API key required)
 * https://ip-api.com/docs
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'ipgeolocation',
  name: 'IP Geolocation',
  description: 'Geographic location, ISP, and organization data for IP addresses',
  version: '1.0.0',
  supportedTypes: ['ip'],
  requiresApiKey: false,
  rateLimit: {
    requests: 45,
    windowMs: 60000, // Free tier: 45 requests per minute
  },
};

function validateApiKey(): boolean {
  // No API key required for free tier
  return true;
}

async function enrich(
  ioc: string,
  iocType: IOCType,
): Promise<EnrichmentResult> {
  if (iocType !== 'ip') {
    throw new Error('IP Geolocation only supports IP addresses');
  }

  // ip-api.com free endpoint (HTTP only, use pro for HTTPS)
  const url = `http://ip-api.com/json/${encodeURIComponent(ioc)}?fields=status,message,continent,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting,query`;

  const response = await fetch(url, {
    headers: {
      Accept: 'application/json',
    },
  });

  if (!response.ok) {
    throw new Error(`IP Geolocation API error: ${response.status}`);
  }

  const data = await response.json();

  if (data.status === 'fail') {
    throw new Error(`IP Geolocation error: ${data.message}`);
  }

  return normalizeResponse(ioc, iocType, data);
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  // Determine verdict based on proxy/hosting flags
  let verdict: EnrichmentResult['verdict'] = 'unknown';
  const tags: string[] = [];

  if (data.proxy) {
    verdict = 'suspicious';
    tags.push('Proxy/VPN');
  }
  if (data.hosting) {
    tags.push('Hosting/Datacenter');
  }
  if (data.mobile) {
    tags.push('Mobile');
  }

  // Build location string
  const locationParts = [data.city, data.regionName, data.country].filter(Boolean);
  const location = locationParts.join(', ');

  // Build summary
  let summary = location || 'Unknown location';
  if (data.isp) {
    summary += ` (${data.isp})`;
  }

  const details: Record<string, unknown> = {
    location: {
      continent: data.continent,
      country: data.country,
      countryCode: data.countryCode,
      region: data.regionName,
      regionCode: data.region,
      city: data.city,
      postalCode: data.zip,
      latitude: data.lat,
      longitude: data.lon,
      timezone: data.timezone,
    },
    network: {
      isp: data.isp,
      organization: data.org,
      asn: data.as,
      asName: data.asname,
    },
    flags: {
      isProxy: data.proxy,
      isHosting: data.hosting,
      isMobile: data.mobile,
    },
  };

  // Calculate confidence - geolocation is generally accurate
  const confidence = data.country ? 85 : 50;

  return {
    source: 'ipgeolocation',
    ioc,
    iocType,
    verdict,
    confidence,
    summary,
    details,
    rawResponse: data,
    tags,
    references: [],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

/**
 * VirusTotal enrichment plugin
 * https://www.virustotal.com/
 */

import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'virustotal',
  name: 'VirusTotal',
  description: 'Multi-engine antivirus scanner and URL analyzer',
  version: '1.0.0',
  supportedTypes: ['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256'],
  requiresApiKey: true,
  apiKeyUrl: 'https://www.virustotal.com/gui/my-apikey',
  rateLimit: {
    requests: 4,
    windowMs: 60000, // Free tier: 4 requests per minute
  },
};

function validateApiKey(apiKey: string): boolean {
  // VT API keys are 64 hex characters
  return /^[a-f0-9]{64}$/i.test(apiKey);
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('VirusTotal API key is required');
  }

  const endpoint = getEndpoint(ioc, iocType);
  const response = await fetch(`https://www.virustotal.com/api/v3/${endpoint}`, {
    headers: {
      'x-apikey': apiKey,
      'Accept': 'application/json',
    },
  });

  if (!response.ok) {
    if (response.status === 404) {
      return createNotFoundResult(ioc, iocType);
    }
    const error = await response.json().catch(() => ({}));
    throw new Error(
      `VirusTotal API error: ${response.status} - ${error.error?.message || 'Unknown error'}`
    );
  }

  const data = await response.json();
  return normalizeResponse(ioc, iocType, data);
}

function getEndpoint(ioc: string, iocType: IOCType): string {
  switch (iocType) {
    case 'ip':
      return `ip_addresses/${ioc}`;
    case 'domain':
      return `domains/${ioc}`;
    case 'url':
      // URLs need to be base64 encoded
      const urlId = Buffer.from(ioc).toString('base64').replace(/=/g, '');
      return `urls/${urlId}`;
    case 'hash_md5':
    case 'hash_sha1':
    case 'hash_sha256':
      return `files/${ioc}`;
    default:
      throw new Error(`Unsupported IOC type for VirusTotal: ${iocType}`);
  }
}

function normalizeResponse(
  ioc: string,
  iocType: IOCType,
  data: any
): EnrichmentResult {
  const attributes = data.data?.attributes || {};
  const stats = attributes.last_analysis_stats || {};

  const malicious = stats.malicious || 0;
  const suspicious = stats.suspicious || 0;
  const total =
    (stats.malicious || 0) +
    (stats.suspicious || 0) +
    (stats.undetected || 0) +
    (stats.harmless || 0);

  // Determine verdict
  let verdict: EnrichmentResult['verdict'];
  if (malicious > 0) {
    verdict = 'malicious';
  } else if (suspicious > 0) {
    verdict = 'suspicious';
  } else if (total > 0) {
    verdict = 'clean';
  } else {
    verdict = 'unknown';
  }

  // Calculate confidence (inverse of malicious ratio)
  const confidence =
    total > 0 ? Math.round(((total - malicious - suspicious) / total) * 100) : 0;

  // Extract relevant details based on IOC type
  const details: Record<string, unknown> = {
    detections: `${malicious}/${total}`,
  };

  if (iocType === 'ip') {
    details.asOwner = attributes.as_owner;
    details.country = attributes.country;
    details.network = attributes.network;
  } else if (iocType === 'domain') {
    details.registrar = attributes.registrar;
    details.creationDate = attributes.creation_date;
  } else if (['hash_md5', 'hash_sha1', 'hash_sha256'].includes(iocType)) {
    details.fileName = attributes.meaningful_name;
    details.fileType = attributes.type_description;
    details.fileSize = attributes.size;
  }

  // Extract tags
  const tags: string[] = [];
  if (attributes.tags) {
    tags.push(...attributes.tags);
  }
  if (attributes.popular_threat_classification?.suggested_threat_label) {
    tags.push(attributes.popular_threat_classification.suggested_threat_label);
  }

  return {
    source: 'virustotal',
    ioc,
    iocType,
    verdict,
    confidence,
    summary: `${malicious}/${total} security vendors flagged this as malicious`,
    details,
    rawResponse: data,
    tags,
    references: [getGuiUrl(ioc, iocType)],
    timestamp: new Date().toISOString(),
  };
}

function createNotFoundResult(ioc: string, iocType: IOCType): EnrichmentResult {
  return {
    source: 'virustotal',
    ioc,
    iocType,
    verdict: 'unknown',
    confidence: 0,
    summary: 'Not found in VirusTotal database',
    details: {},
    tags: [],
    references: [],
    timestamp: new Date().toISOString(),
  };
}

function getGuiUrl(ioc: string, iocType: IOCType): string {
  const typeMap: Record<string, string> = {
    ip: 'ip-address',
    domain: 'domain',
    url: 'url',
    hash_md5: 'file',
    hash_sha1: 'file',
    hash_sha256: 'file',
  };
  const vtType = typeMap[iocType] || iocType;
  return `https://www.virustotal.com/gui/${vtType}/${encodeURIComponent(ioc)}`;
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;

import type { IOCType } from '@threat-intel/shared';

const IOC_PATTERNS: Record<IOCType, RegExp> = {
  ip: /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/,
  domain: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i,
  url: /^https?:\/\/[^\s<>"]+$/i,
  hash_md5: /^[a-f0-9]{32}$/i,
  hash_sha1: /^[a-f0-9]{40}$/i,
  hash_sha256: /^[a-f0-9]{64}$/i,
  cve: /^CVE-\d{4}-\d{4,}$/i,
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
};

// Order matters: check more specific patterns first
const DETECTION_ORDER: IOCType[] = [
  'cve',
  'hash_sha256',
  'hash_sha1',
  'hash_md5',
  'url',
  'email',
  'ip',
  'domain',
];

export interface DetectedIOC {
  value: string;
  type: IOCType;
}

/**
 * Detect the type of an IOC from its value
 */
export function detectIOCType(input: string): IOCType | null {
  const trimmed = input.trim();

  for (const type of DETECTION_ORDER) {
    if (IOC_PATTERNS[type].test(trimmed)) {
      return type;
    }
  }

  return null;
}

/**
 * Parse multiple IOCs from input (newline, comma, or space separated)
 */
export function parseIOCs(input: string): DetectedIOC[] {
  const results: DetectedIOC[] = [];
  const seen = new Set<string>();

  // Split by newlines, commas, or multiple spaces
  const candidates = input
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  for (const candidate of candidates) {
    // Skip duplicates
    const normalized = candidate.toLowerCase();
    if (seen.has(normalized)) continue;

    const type = detectIOCType(candidate);
    if (type) {
      seen.add(normalized);
      results.push({ value: candidate, type });
    }
  }

  return results;
}

/**
 * Validate that a string matches a specific IOC type
 */
export function validateIOCType(value: string, expectedType: IOCType): boolean {
  return IOC_PATTERNS[expectedType].test(value.trim());
}

/**
 * Get a human-readable label for an IOC type
 */
export function getIOCTypeLabel(type: IOCType): string {
  const labels: Record<IOCType, string> = {
    ip: 'IP Address',
    domain: 'Domain',
    url: 'URL',
    hash_md5: 'MD5 Hash',
    hash_sha1: 'SHA1 Hash',
    hash_sha256: 'SHA256 Hash',
    cve: 'CVE',
    email: 'Email',
  };
  return labels[type];
}

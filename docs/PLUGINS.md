# Plugin Development Guide

This guide explains how to create enrichment plugins for Threat Intel Agent.

## Overview

Enrichment plugins query external threat intelligence sources to gather information about indicators of compromise (IOCs).

## Plugin Interface

Every plugin must implement the `EnrichmentPlugin` interface:

```typescript
interface EnrichmentPlugin {
  manifest: PluginManifest;
  validateApiKey?: (apiKey: string) => boolean;
  enrich(ioc: string, iocType: IOCType, apiKey?: string): Promise<EnrichmentResult>;
}
```

### PluginManifest

```typescript
interface PluginManifest {
  id: string;                    // Unique identifier (lowercase, no spaces)
  name: string;                  // Display name
  description: string;           // Brief description
  version: string;               // Semantic version
  author?: string;               // Plugin author
  supportedTypes: IOCType[];     // Which IOC types this plugin handles
  requiresApiKey: boolean;       // Whether an API key is needed
  apiKeyUrl?: string;            // URL where users can get an API key
  rateLimit?: {
    requests: number;            // Max requests per window
    windowMs: number;            // Window size in milliseconds
  };
}
```

### IOCType

Supported IOC types:
- `ip` - IPv4 addresses
- `domain` - Domain names
- `url` - Full URLs
- `hash_md5` - MD5 file hashes
- `hash_sha1` - SHA1 file hashes
- `hash_sha256` - SHA256 file hashes
- `cve` - CVE identifiers
- `email` - Email addresses

### EnrichmentResult

```typescript
interface EnrichmentResult {
  source: string;                // Plugin ID
  ioc: string;                   // The queried indicator
  iocType: IOCType;
  verdict: 'clean' | 'malicious' | 'suspicious' | 'unknown';
  confidence: number;            // 0-100
  summary: string;               // One-line human-readable summary
  details: Record<string, unknown>;  // Structured data for display
  rawResponse?: unknown;         // Full API response (optional)
  tags: string[];                // Relevant tags
  references: string[];          // URLs to external resources
  timestamp: string;             // ISO 8601 timestamp
  error?: string;                // Error message if enrichment failed
}
```

## Example Plugin

Here's a complete example plugin:

```typescript
// server/src/enrichment/plugins/example.ts
import type {
  EnrichmentPlugin,
  IOCType,
  EnrichmentResult,
  PluginManifest,
} from './_base.js';

const manifest: PluginManifest = {
  id: 'example',
  name: 'Example Service',
  description: 'Example threat intelligence service',
  version: '1.0.0',
  author: 'Your Name',
  supportedTypes: ['ip', 'domain'],
  requiresApiKey: true,
  apiKeyUrl: 'https://example.com/api-keys',
  rateLimit: {
    requests: 100,
    windowMs: 60000, // 100 requests per minute
  },
};

function validateApiKey(apiKey: string): boolean {
  // Validate API key format (not connectivity)
  return /^[a-zA-Z0-9]{32}$/.test(apiKey);
}

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  if (!apiKey) {
    throw new Error('API key is required');
  }

  // Make API request
  const response = await fetch(`https://api.example.com/lookup/${ioc}`, {
    headers: {
      'Authorization': `Bearer ${apiKey}`,
      'Accept': 'application/json',
    },
  });

  if (!response.ok) {
    throw new Error(`API error: ${response.status}`);
  }

  const data = await response.json();

  // Normalize response to EnrichmentResult
  return {
    source: 'example',
    ioc,
    iocType,
    verdict: data.isMalicious ? 'malicious' : 'clean',
    confidence: data.confidence || 0,
    summary: data.description || 'No description available',
    details: {
      category: data.category,
      firstSeen: data.firstSeen,
      lastSeen: data.lastSeen,
    },
    rawResponse: data,
    tags: data.tags || [],
    references: [`https://example.com/indicator/${ioc}`],
    timestamp: new Date().toISOString(),
  };
}

const plugin: EnrichmentPlugin = {
  manifest,
  validateApiKey,
  enrich,
};

export default plugin;
```

## Best Practices

### Error Handling

Always handle errors gracefully:

```typescript
async function enrich(ioc: string, iocType: IOCType, apiKey?: string): Promise<EnrichmentResult> {
  try {
    // API call
  } catch (error) {
    // Return a result with error, don't throw
    return {
      source: 'example',
      ioc,
      iocType,
      verdict: 'unknown',
      confidence: 0,
      summary: 'Enrichment failed',
      details: {},
      tags: [],
      references: [],
      timestamp: new Date().toISOString(),
      error: error instanceof Error ? error.message : 'Unknown error',
    };
  }
}
```

### Rate Limiting

Always specify rate limits to prevent hitting API quotas:

```typescript
rateLimit: {
  requests: 4,      // VirusTotal free tier: 4 req/min
  windowMs: 60000,
}
```

### Verdict Determination

Be conservative with verdicts:
- `malicious`: Clear evidence of malicious activity
- `suspicious`: Some indicators but not conclusive
- `clean`: No malicious indicators found
- `unknown`: Unable to determine (no data, error, etc.)

### Confidence Scores

- 100: Absolute certainty (rare)
- 80-99: High confidence
- 50-79: Medium confidence
- 20-49: Low confidence
- 0-19: Very low confidence

## Testing Your Plugin

1. Add your plugin to the registry
2. Start the dev server: `npm run dev`
3. Configure your API key in Settings
4. Test with known IOCs

## Submitting Your Plugin

1. Follow the code style guidelines
2. Test with multiple IOC types
3. Handle edge cases (empty responses, rate limits, errors)
4. Submit a pull request

## Community Plugins

Community-contributed plugins can be placed in `server/src/enrichment/plugins/community/`.

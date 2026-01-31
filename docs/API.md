# API Reference

This document describes the REST API for Threat Intel Agent.

## Base URL

```
http://localhost:3001/api
```

## Authentication

API keys are passed per-request in the request body. They are not stored on the server.

## Endpoints

### POST /api/analyze

Analyze one or more indicators of compromise.

#### Request

```json
{
  "iocs": ["8.8.8.8", "malware.com"],
  "sources": ["virustotal", "abuseipdb"],
  "llmProvider": "anthropic",
  "generateSummary": true,
  "apiKeys": {
    "virustotal": "your-vt-key",
    "abuseipdb": "your-abuseipdb-key",
    "anthropic": "your-anthropic-key"
  }
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `iocs` | string[] | Yes | List of IOCs to analyze (max 100) |
| `sources` | string[] | No | Plugin IDs to use (default: all configured) |
| `llmProvider` | string | No | LLM provider for AI summaries |
| `generateSummary` | boolean | No | Whether to generate AI summary (default: true) |
| `apiKeys` | object | No | API keys for sources and LLM provider |

#### Response

```json
{
  "results": [
    {
      "ioc": "8.8.8.8",
      "iocType": "ip",
      "verdict": "clean",
      "confidence": 95,
      "summary": "This IP belongs to Google Public DNS...",
      "enrichments": [
        {
          "source": "virustotal",
          "ioc": "8.8.8.8",
          "iocType": "ip",
          "verdict": "clean",
          "confidence": 100,
          "summary": "0/94 security vendors flagged this as malicious",
          "details": {
            "detections": "0/94",
            "asOwner": "Google LLC",
            "country": "US"
          },
          "tags": [],
          "references": ["https://www.virustotal.com/gui/ip-address/8.8.8.8"],
          "timestamp": "2025-01-30T12:00:00.000Z"
        }
      ],
      "attackMapping": [],
      "timestamp": "2025-01-30T12:00:00.000Z"
    }
  ],
  "errors": []
}
```

### GET /api/plugins

List available enrichment plugins.

#### Response

```json
{
  "plugins": [
    {
      "id": "virustotal",
      "name": "VirusTotal",
      "description": "Multi-engine antivirus scanner and URL analyzer",
      "version": "1.0.0",
      "supportedTypes": ["ip", "domain", "url", "hash_md5", "hash_sha1", "hash_sha256"],
      "requiresApiKey": true,
      "apiKeyUrl": "https://www.virustotal.com/gui/my-apikey"
    },
    {
      "id": "abuseipdb",
      "name": "AbuseIPDB",
      "description": "IP address abuse reports and blacklist checking",
      "version": "1.0.0",
      "supportedTypes": ["ip"],
      "requiresApiKey": true,
      "apiKeyUrl": "https://www.abuseipdb.com/account/api"
    }
  ]
}
```

### GET /api/providers

List available LLM providers.

#### Response

```json
{
  "providers": [
    {
      "id": "anthropic",
      "name": "Anthropic Claude",
      "models": ["claude-sonnet-4-20250514", "claude-3-5-haiku-20241022"],
      "requiresApiKey": true,
      "apiKeyUrl": "https://console.anthropic.com/account/keys"
    },
    {
      "id": "openai",
      "name": "OpenAI",
      "models": ["gpt-4o", "gpt-4o-mini"],
      "requiresApiKey": true,
      "apiKeyUrl": "https://platform.openai.com/api-keys"
    },
    {
      "id": "ollama",
      "name": "Ollama (Local)",
      "models": ["llama3.2", "mistral"],
      "requiresApiKey": false,
      "baseUrl": "http://localhost:11434"
    }
  ]
}
```

### POST /api/export

Export analysis results in a specified format.

#### Request

```json
{
  "results": [...],
  "format": "markdown"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `results` | AnalyzeResponse[] | Yes | Results to export |
| `format` | string | Yes | Export format: `markdown`, `json`, or `csv` |

#### Response

Returns the exported file with appropriate Content-Type and Content-Disposition headers.

### GET /health

Health check endpoint.

#### Response

```json
{
  "status": "ok",
  "timestamp": "2025-01-30T12:00:00.000Z"
}
```

## Error Responses

All errors follow this format:

```json
{
  "code": "VALIDATION_ERROR",
  "message": "Invalid request body",
  "details": {...}
}
```

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `VALIDATION_ERROR` | 400 | Invalid request body |
| `NOT_FOUND` | 404 | Resource not found |
| `RATE_LIMITED` | 429 | Rate limit exceeded |
| `INTERNAL_ERROR` | 500 | Server error |

## IOC Types

| Type | Description | Example |
|------|-------------|---------|
| `ip` | IPv4 address | `8.8.8.8` |
| `domain` | Domain name | `example.com` |
| `url` | Full URL | `https://evil.com/malware` |
| `hash_md5` | MD5 hash | `d41d8cd98f00b204e9800998ecf8427e` |
| `hash_sha1` | SHA1 hash | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |
| `hash_sha256` | SHA256 hash | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `cve` | CVE identifier | `CVE-2024-1234` |
| `email` | Email address | `attacker@evil.com` |

## Verdicts

| Verdict | Description |
|---------|-------------|
| `clean` | No malicious indicators |
| `suspicious` | Some concerning indicators |
| `malicious` | Clear malicious activity |
| `unknown` | Unable to determine |

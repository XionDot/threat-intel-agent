# Architecture

This document describes the high-level architecture of Threat Intel Agent.

## Overview

Threat Intel Agent is a monorepo containing three packages:

```
threat-intel-agent/
├── client/     # React frontend
├── server/     # Node.js backend
└── shared/     # Shared TypeScript types
```

## System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Frontend (React)                         │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌───────────┐ │
│  │  Input  │ │ Results │ │ Summary │ │ Export  │ │ Settings  │ │
│  └────┬────┘ └────▲────┘ └────▲────┘ └────▲────┘ └─────┬─────┘ │
└───────┼───────────┼───────────┼───────────┼───────────┼────────┘
        │           │           │           │           │
        ▼           │           │           │           ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Backend (Node.js)                          │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                    Core Orchestrator                      │   │
│  └──────────────────────────────────────────────────────────┘   │
│           │                    │                    │            │
│           ▼                    ▼                    ▼            │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐     │
│  │ Enrichment     │  │ LLM Adapter    │  │ ATT&CK         │     │
│  │ Plugin System  │  │                │  │ Mapper         │     │
│  └────────────────┘  └────────────────┘  └────────────────┘     │
└─────────────────────────────────────────────────────────────────┘
```

## Frontend (client/)

Built with React and TypeScript using Vite.

### Key Components

- **Layout**: App shell with header, theme toggle, settings button
- **Input**: IOC input field with auto-detection and bulk mode
- **Results**: Display analysis results with expandable source cards
- **Summary**: AI-generated plain-language summary
- **Settings**: API key and source configuration

### State Management

Uses Zustand for settings persistence (localStorage).

### Styling

- CSS custom properties for theming
- Grayscale-first palette with semantic colors
- Dark/light mode support

## Backend (server/)

Node.js with Express, TypeScript.

### Core Components

#### Orchestrator (`core/orchestrator.ts`)
Coordinates the analysis flow:
1. Parse and validate IOCs
2. Run enrichments in parallel
3. Aggregate verdicts
4. Generate AI summary
5. Return unified response

#### IOC Detector (`core/iocDetector.ts`)
Regex-based detection of IOC types:
- IP addresses
- Domains
- URLs
- File hashes (MD5, SHA1, SHA256)
- CVE identifiers
- Email addresses

#### Sanitizer (`core/sanitizer.ts`)
Security utilities:
- Input sanitization
- Prompt injection prevention
- URL defanging
- XSS prevention

#### Rate Limiter (`core/rateLimiter.ts`)
Per-plugin rate limiting to prevent API quota exhaustion.

### Plugin System

#### Enrichment Plugins (`enrichment/plugins/`)

Each plugin implements the `EnrichmentPlugin` interface:

```typescript
interface EnrichmentPlugin {
  manifest: PluginManifest;
  validateApiKey?: (apiKey: string) => boolean;
  enrich(ioc: string, iocType: IOCType, apiKey?: string): Promise<EnrichmentResult>;
}
```

Built-in plugins:
- VirusTotal
- AbuseIPDB

#### LLM Providers (`llm/providers/`)

Each provider implements the `LLMProvider` interface:

```typescript
interface LLMProvider {
  manifest: LLMProviderManifest;
  complete(request: LLMRequest, apiKey: string): Promise<LLMResponse>;
}
```

Built-in providers:
- Anthropic Claude
- OpenAI
- Ollama (local)

### API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze IOCs |
| GET | `/api/plugins` | List enrichment plugins |
| GET | `/api/providers` | List LLM providers |
| POST | `/api/export` | Export results |
| GET | `/health` | Health check |

## Data Flow

1. **User Input**: User enters IOC(s) in the frontend
2. **Request**: Frontend sends POST to `/api/analyze`
3. **Detection**: Backend detects IOC type(s)
4. **Enrichment**: Parallel queries to enabled sources
5. **Aggregation**: Combine results, calculate overall verdict
6. **AI Summary**: If LLM configured, generate summary
7. **Response**: Return unified results to frontend
8. **Display**: Frontend renders results with expandable details

## Security Considerations

### Input Sanitization
- All IOCs sanitized before processing
- Length limits enforced
- Control characters stripped

### Prompt Injection Prevention
- Enrichment data sanitized before LLM context
- Common injection patterns filtered

### API Key Security
- Keys stored in browser localStorage only
- Sent per-request, never logged
- Never stored on backend

### Safe Display
- URLs/domains defanged in exports
- No auto-linking of indicators
- XSS prevention via HTML escaping

## Deployment Options

### Local Development
```bash
npm run dev
```

### Docker
```bash
docker compose -f docker/docker-compose.yml up
```

### Production Considerations
- Use HTTPS (reverse proxy)
- Set `NODE_ENV=production`
- Consider rate limiting at load balancer

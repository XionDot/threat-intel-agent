# Contributing

Thank you for your interest in contributing to Threat Intel Agent!

## Quick Start

```bash
# Clone the repo
git clone https://github.com/yourorg/threat-intel-agent.git
cd threat-intel-agent

# Install dependencies
npm install

# Start development servers
npm run dev
```

The frontend runs at http://localhost:3000 and the backend at http://localhost:3001.

## Project Structure

```
threat-intel-agent/
├── client/          # React frontend
├── server/          # Node.js backend
├── shared/          # Shared TypeScript types
├── docker/          # Container configuration
└── docs/            # Documentation
```

## Development Workflow

### Making Changes

1. Create a feature branch: `git checkout -b feature/your-feature`
2. Make your changes
3. Run linting: `npm run lint`
4. Run type checking: `npm run typecheck`
5. Test your changes manually
6. Commit with conventional commit format

### Commit Message Format

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): description

feat(plugins): add Shodan integration
fix(client): handle empty API key gracefully
docs(readme): update installation instructions
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`

## Adding an Enrichment Plugin

1. Create a new file in `server/src/enrichment/plugins/`:

```typescript
// server/src/enrichment/plugins/myservice.ts
import type { EnrichmentPlugin, IOCType, EnrichmentResult, PluginManifest } from './_base.js';

const manifest: PluginManifest = {
  id: 'myservice',
  name: 'My Service',
  description: 'Description of what this service provides',
  version: '1.0.0',
  supportedTypes: ['ip', 'domain'],
  requiresApiKey: true,
  apiKeyUrl: 'https://myservice.com/api-keys',
  rateLimit: {
    requests: 10,
    windowMs: 60000,
  },
};

async function enrich(
  ioc: string,
  iocType: IOCType,
  apiKey?: string
): Promise<EnrichmentResult> {
  // Implementation
}

const plugin: EnrichmentPlugin = {
  manifest,
  enrich,
};

export default plugin;
```

2. Register it in `server/src/enrichment/plugins/index.ts`:

```typescript
import myservice from './myservice.js';

const builtInPlugins: EnrichmentPlugin[] = [
  virustotal,
  abuseipdb,
  myservice,  // Add here
];
```

3. Test your plugin manually
4. Submit a PR

## Adding an LLM Provider

1. Create a new file in `server/src/llm/providers/`:

```typescript
// server/src/llm/providers/myprovider.ts
import type { LLMProvider, LLMProviderManifest, LLMRequest, LLMResponse } from './_base.js';

const manifest: LLMProviderManifest = {
  id: 'myprovider',
  name: 'My Provider',
  models: ['model-a', 'model-b'],
  requiresApiKey: true,
  apiKeyUrl: 'https://myprovider.com/keys',
};

async function complete(request: LLMRequest, apiKey: string): Promise<LLMResponse> {
  // Implementation
}

const provider: LLMProvider = {
  manifest,
  complete,
};

export default provider;
```

2. Register it in `server/src/llm/providers/index.ts`
3. Submit a PR

## Code Style

- **TypeScript**: Strict mode enabled
- **Formatting**: Prettier (run `npm run format`)
- **Linting**: ESLint (run `npm run lint`)
- **Imports**: Use `.js` extensions for local imports (ESM)

## Pull Request Guidelines

1. **One feature/fix per PR** - Keep PRs focused
2. **Update docs** - If adding public APIs, update documentation
3. **Test manually** - Ensure your changes work as expected
4. **Describe changes** - Write a clear PR description

## Questions?

Open an issue for questions or discussion.

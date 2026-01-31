# Threat Intel Agent

Open-source threat intelligence agent for analyzing and enriching indicators of compromise (IOCs).

## Features

- **IOC Analysis** — Paste IPs, domains, URLs, hashes, or CVEs for instant enrichment
- **Multi-Source Enrichment** — Query 10+ threat intelligence sources including VirusTotal, AbuseIPDB, Shodan, GreyNoise, URLhaus, ThreatFox, URLScan, OTX AlienVault, HaveIBeenPwned, and IP Geolocation
- **AI-Powered Summaries** — Plain-language explanations powered by your choice of LLM
- **MITRE ATT&CK Mapping** — Automatic technique identification
- **Model Agnostic** — Bring your own API keys (OpenAI, Anthropic, Ollama)
- **Privacy First** — No telemetry, API keys stored locally

## Quick Start

```bash
# Clone the repo
git clone https://github.com/yourorg/threat-intel-agent.git
cd threat-intel-agent

# Install dependencies
npm install

# Copy environment template
cp .env.example .env
# Edit .env with your API keys

# Start development server
npm run dev
```

Open http://localhost:3000 in your browser.

## Docker

```bash
# Build and run
npm run docker:up
```

## Configuration

All configuration is optional. You can also configure API keys in the Settings UI.

| Variable | Description |
|----------|-------------|
| `LLM_PROVIDER` | `openai`, `anthropic`, or `ollama` |
| `LLM_API_KEY` | Your LLM provider API key |
| `VIRUSTOTAL_API_KEY` | VirusTotal API key |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key |
| `SHODAN_API_KEY` | Shodan API key |
| `GREYNOISE_API_KEY` | GreyNoise API key |
| `URLSCAN_API_KEY` | URLScan.io API key |
| `OTX_API_KEY` | AlienVault OTX API key |
| `HIBP_API_KEY` | HaveIBeenPwned API key |
| `IPGEOLOCATION_API_KEY` | IP Geolocation API key |

## Supported IOC Types

- IPv4/IPv6 addresses
- Domain names
- URLs
- File hashes (MD5, SHA1, SHA256)
- CVE identifiers
- Email addresses

## Architecture

```
threat-intel-agent/
├── client/          # React frontend
├── server/          # Node.js backend
├── shared/          # Shared TypeScript types
└── docker/          # Container configuration
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Contributing

See [CONTRIBUTING.md](docs/CONTRIBUTING.md) for guidelines.

### Adding a Plugin

1. Copy the plugin template from `server/src/enrichment/plugins/_base.ts`
2. Implement the `EnrichmentPlugin` interface
3. Submit a pull request

## License

MIT — see [LICENSE](LICENSE)

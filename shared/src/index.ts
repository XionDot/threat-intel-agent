// IOC Types
export type IOCType =
  | 'ip'
  | 'domain'
  | 'url'
  | 'hash_md5'
  | 'hash_sha1'
  | 'hash_sha256'
  | 'cve'
  | 'email';

export type Verdict = 'clean' | 'malicious' | 'suspicious' | 'unknown';

// Enrichment Types
export interface PluginManifest {
  id: string;
  name: string;
  description: string;
  version: string;
  author?: string;
  supportedTypes: IOCType[];
  requiresApiKey: boolean;
  apiKeyUrl?: string;
  rateLimit?: {
    requests: number;
    windowMs: number;
  };
  /** If false, source is disabled by default in settings. Defaults to true. */
  defaultEnabled?: boolean;
}

export interface EnrichmentResult {
  source: string;
  ioc: string;
  iocType: IOCType;
  verdict: Verdict;
  confidence: number;
  summary: string;
  details: Record<string, unknown>;
  rawResponse?: unknown;
  tags: string[];
  references: string[];
  timestamp: string;
  error?: string;
}

// LLM Types
export interface LLMProviderManifest {
  id: string;
  name: string;
  models: string[];
  requiresApiKey: boolean;
  apiKeyUrl?: string;
  baseUrl?: string;
}

export interface LLMRequest {
  prompt: string;
  systemPrompt?: string;
  model?: string;
  maxTokens?: number;
  temperature?: number;
}

export interface LLMResponse {
  content: string;
  model: string;
  usage?: {
    promptTokens: number;
    completionTokens: number;
  };
}

// ATT&CK Types
export interface AttackTechnique {
  id: string;
  name: string;
  tactic: string;
  description?: string;
  url: string;
}

// API Request/Response Types
export interface AnalyzeRequest {
  iocs: string[];
  sources?: string[];
  llmProvider?: string;
  generateSummary?: boolean;
  apiKeys?: Record<string, string>;
}

export interface AnalyzeResponse {
  ioc: string;
  iocType: IOCType;
  verdict: Verdict;
  confidence: number;
  summary?: string;
  enrichments: EnrichmentResult[];
  attackMapping: AttackTechnique[];
  timestamp: string;
}

export interface AnalyzeBulkResponse {
  results: AnalyzeResponse[];
  errors: Array<{ ioc: string; error: string }>;
}

export interface ExportRequest {
  results: AnalyzeResponse[];
  format: 'markdown' | 'json' | 'csv';
}

// Settings Types
export interface UserSettings {
  llmProvider: string;
  llmModel?: string;
  enabledSources: string[];
  theme: 'light' | 'dark' | 'system';
  apiKeys: Record<string, string>;
}

// API Error
export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

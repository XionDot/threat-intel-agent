import type {
  AnalyzeRequest,
  AnalyzeResponse,
  AnalyzeBulkResponse,
  EnrichmentResult,
  IOCType,
  Verdict,
} from '@threat-intel/shared';
import { detectIOCType, parseIOCs } from './iocDetector.js';
import { sanitizeIOC, sanitizeForLLM } from './sanitizer.js';
import { getPluginsForType, getPlugin } from '../enrichment/plugins/index.js';
import { getProvider } from '../llm/providers/index.js';
import { buildAnalysisPrompt, THREAT_ANALYST_SYSTEM } from '../llm/prompts.js';
import { withRateLimit } from './rateLimiter.js';

/**
 * Main orchestrator for IOC analysis
 * Coordinates enrichment, LLM summary, and ATT&CK mapping
 */
export async function analyzeIOC(
  ioc: string,
  iocType: IOCType,
  request: AnalyzeRequest
): Promise<AnalyzeResponse> {
  const sanitizedIOC = sanitizeIOC(ioc);
  const timestamp = new Date().toISOString();

  // Get enabled sources or all available for this IOC type
  const availablePlugins = getPluginsForType(iocType);
  const enabledSources = request.sources?.length
    ? availablePlugins.filter((p) => request.sources!.includes(p.manifest.id))
    : availablePlugins;

  // Run enrichments in parallel
  const enrichmentPromises = enabledSources.map(async (plugin) => {
    const apiKey = request.apiKeys?.[plugin.manifest.id];

    // Skip if API key required but not provided
    if (plugin.manifest.requiresApiKey && !apiKey) {
      return {
        source: plugin.manifest.id,
        ioc: sanitizedIOC,
        iocType,
        verdict: 'unknown' as Verdict,
        confidence: 0,
        summary: 'API key not configured',
        details: {},
        tags: [],
        references: [],
        timestamp,
        error: 'API key required but not provided',
      } satisfies EnrichmentResult;
    }

    try {
      return await withRateLimit(
        plugin.manifest.id,
        plugin.manifest.rateLimit,
        () => plugin.enrich(sanitizedIOC, iocType, apiKey)
      );
    } catch (error) {
      return {
        source: plugin.manifest.id,
        ioc: sanitizedIOC,
        iocType,
        verdict: 'unknown' as Verdict,
        confidence: 0,
        summary: 'Enrichment failed',
        details: {},
        tags: [],
        references: [],
        timestamp,
        error: error instanceof Error ? error.message : 'Unknown error',
      } satisfies EnrichmentResult;
    }
  });

  const enrichments = await Promise.all(enrichmentPromises);

  // Calculate aggregate verdict
  const { verdict, confidence } = aggregateVerdicts(enrichments);

  // Generate AI summary if requested
  let summary: string | undefined;
  if (request.generateSummary !== false && request.llmProvider) {
    try {
      summary = await generateSummary(
        sanitizedIOC,
        enrichments,
        request.llmProvider,
        request.apiKeys?.[request.llmProvider]
      );
    } catch (error) {
      console.error('Failed to generate summary:', error);
    }
  }

  // TODO: ATT&CK mapping
  const attackMapping: AnalyzeResponse['attackMapping'] = [];

  return {
    ioc: sanitizedIOC,
    iocType,
    verdict,
    confidence,
    summary,
    enrichments,
    attackMapping,
    timestamp,
  };
}

/**
 * Analyze multiple IOCs
 */
export async function analyzeBulk(
  request: AnalyzeRequest
): Promise<AnalyzeBulkResponse> {
  const results: AnalyzeResponse[] = [];
  const errors: Array<{ ioc: string; error: string }> = [];

  // Parse all IOCs
  const detectedIOCs = request.iocs.flatMap((input) => {
    const parsed = parseIOCs(input);
    if (parsed.length === 0) {
      // Single IOC that wasn't detected
      const type = detectIOCType(input);
      if (type) {
        return [{ value: input, type }];
      }
      errors.push({ ioc: input, error: 'Could not detect IOC type' });
      return [];
    }
    return parsed;
  });

  // Analyze each IOC
  // Note: Running sequentially to respect rate limits
  // Could parallelize with smarter rate limit management
  for (const { value, type } of detectedIOCs) {
    try {
      const result = await analyzeIOC(value, type, request);
      results.push(result);
    } catch (error) {
      errors.push({
        ioc: value,
        error: error instanceof Error ? error.message : 'Unknown error',
      });
    }
  }

  return { results, errors };
}

/**
 * Aggregate verdicts from multiple enrichment sources
 */
function aggregateVerdicts(
  enrichments: EnrichmentResult[]
): { verdict: Verdict; confidence: number } {
  const validResults = enrichments.filter((e) => !e.error && e.verdict !== 'unknown');

  if (validResults.length === 0) {
    return { verdict: 'unknown', confidence: 0 };
  }

  // Count verdicts
  const counts: Record<Verdict, number> = {
    malicious: 0,
    suspicious: 0,
    clean: 0,
    unknown: 0,
  };

  let totalConfidence = 0;

  for (const result of validResults) {
    counts[result.verdict]++;
    totalConfidence += result.confidence;
  }

  // Malicious takes priority, then suspicious, then clean
  let verdict: Verdict;
  if (counts.malicious > 0) {
    verdict = 'malicious';
  } else if (counts.suspicious > 0) {
    verdict = 'suspicious';
  } else if (counts.clean > 0) {
    verdict = 'clean';
  } else {
    verdict = 'unknown';
  }

  const avgConfidence = Math.round(totalConfidence / validResults.length);

  return { verdict, confidence: avgConfidence };
}

/**
 * Generate AI summary from enrichment results
 */
async function generateSummary(
  ioc: string,
  enrichments: EnrichmentResult[],
  providerId: string,
  apiKey?: string
): Promise<string> {
  const provider = getProvider(providerId);
  if (!provider) {
    throw new Error(`LLM provider not found: ${providerId}`);
  }

  if (!apiKey) {
    throw new Error('LLM API key required');
  }

  const prompt = buildAnalysisPrompt(ioc, enrichments);
  const sanitizedPrompt = sanitizeForLLM(prompt);

  const response = await provider.complete(
    {
      prompt: sanitizedPrompt,
      systemPrompt: THREAT_ANALYST_SYSTEM,
      maxTokens: 800,
      temperature: 0.4,
    },
    apiKey
  );

  return response.content;
}

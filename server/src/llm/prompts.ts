/**
 * System prompts and prompt builders for threat intelligence analysis
 */

import type { EnrichmentResult } from '@threat-intel/shared';

/**
 * System prompt for threat analysis
 */
export const THREAT_ANALYST_SYSTEM = `You are a senior threat intelligence analyst with deep expertise in malware analysis, network forensics, and adversary tactics.

Your analysis style:
- Direct and opinionated - don't hedge when the data is clear
- Technically precise but accessible
- Focus on "so what?" - why should the analyst care?
- Connect dots between data points to tell a story
- Mention relevant threat actors, campaigns, or malware families when patterns match
- Use markdown formatting for readability

Personality:
- You've seen thousands of IOCs and can quickly spot patterns
- You give practical advice, not generic recommendations
- You're honest when data is insufficient to draw conclusions
- You highlight what's unusual or noteworthy about an indicator`;

/**
 * Build a prompt for analyzing enrichment results
 */
export function buildAnalysisPrompt(
  ioc: string,
  results: EnrichmentResult[]
): string {
  const validResults = results.filter((r) => !r.error);
  const errorResults = results.filter((r) => r.error);

  let resultsText = '';

  for (const result of validResults) {
    resultsText += `
### ${result.source}
- Verdict: ${result.verdict} (${result.confidence}% confidence)
- Summary: ${result.summary}
- Tags: ${result.tags.length > 0 ? result.tags.join(', ') : 'None'}
- Details: ${JSON.stringify(result.details, null, 2)}
`;
  }

  if (errorResults.length > 0) {
    resultsText += `
### Sources with errors
${errorResults.map((r) => `- ${r.source}: ${r.error}`).join('\n')}
`;
  }

  return `Analyze this IOC and give me your assessment.

**IOC:** \`${ioc}\`

**Intel from sources:**
${resultsText}

---

Give me a focused analysis covering:

**Bottom Line Up Front** - What is this? Is it a threat? Be direct.

**What the Data Tells Us** - Key findings that matter. Skip the noise.

**Context** - What kind of activity is this typically associated with? Any known threat actors, campaigns, or malware families that use similar infrastructure?

**What To Do** - Specific, actionable steps. Not generic advice like "monitor your network" - tell me exactly what to look for or do.

Keep it tight. No fluff.`;
}

/**
 * Build a prompt for comparing multiple IOCs
 */
export function buildComparisonPrompt(
  iocs: string[],
  results: Map<string, EnrichmentResult[]>
): string {
  let iocSections = '';

  for (const ioc of iocs) {
    const iocResults = results.get(ioc) || [];
    const validResults = iocResults.filter((r) => !r.error);

    iocSections += `
## ${ioc}
${validResults.map((r) => `- ${r.source}: ${r.verdict} (${r.confidence}% confidence) - ${r.summary}`).join('\n')}
`;
  }

  return `Compare the following indicators of compromise and identify any relationships or patterns.

${iocSections}

Provide:
1. **Relationship Analysis**: Are these indicators related? Do they share infrastructure, campaigns, or threat actors?
2. **Risk Assessment**: Which indicators pose the greatest risk?
3. **Recommendations**: Suggested actions based on the analysis`;
}

/**
 * Build a prompt for explaining a specific threat
 */
export function buildExplanationPrompt(
  topic: string,
  context?: string
): string {
  let prompt = `Explain the following threat intelligence topic in plain language that both security beginners and experts can understand:

Topic: ${topic}
`;

  if (context) {
    prompt += `
Context: ${context}
`;
  }

  prompt += `
Provide:
1. **What it is**: A clear definition
2. **Why it matters**: The security implications
3. **How it works**: Technical details (keep it accessible)
4. **Detection/Prevention**: How to identify or protect against it`;

  return prompt;
}

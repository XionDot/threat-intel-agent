/**
 * Export functions for analysis results
 */

import type { AnalyzeResponse } from '@threat-intel/shared';
import { defangIndicator } from '../core/sanitizer.js';

/**
 * Export results to Markdown format
 */
export function exportToMarkdown(results: AnalyzeResponse[]): string {
  const lines: string[] = [
    '# Threat Intelligence Report',
    '',
    `Generated: ${new Date().toISOString()}`,
    '',
    '---',
    '',
  ];

  for (const result of results) {
    lines.push(`## ${defangIndicator(result.ioc)}`);
    lines.push('');
    lines.push(`**Type:** ${result.iocType}`);
    lines.push(`**Verdict:** ${getVerdictEmoji(result.verdict)} ${result.verdict.toUpperCase()}`);
    lines.push(`**Confidence:** ${result.confidence}%`);
    lines.push('');

    if (result.summary) {
      lines.push('### Summary');
      lines.push('');
      lines.push(result.summary);
      lines.push('');
    }

    if (result.enrichments.length > 0) {
      lines.push('### Enrichment Sources');
      lines.push('');

      for (const enrichment of result.enrichments) {
        if (enrichment.error) {
          lines.push(`- **${enrichment.source}:** Error - ${enrichment.error}`);
        } else {
          lines.push(`- **${enrichment.source}:** ${enrichment.verdict} (${enrichment.confidence}%)`);
          lines.push(`  - ${enrichment.summary}`);
          if (enrichment.tags.length > 0) {
            lines.push(`  - Tags: ${enrichment.tags.join(', ')}`);
          }
        }
      }
      lines.push('');
    }

    if (result.attackMapping.length > 0) {
      lines.push('### MITRE ATT&CK Mapping');
      lines.push('');
      for (const technique of result.attackMapping) {
        lines.push(`- **${technique.id}**: ${technique.name} (${technique.tactic})`);
      }
      lines.push('');
    }

    lines.push('---');
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Export results to JSON format
 */
export function exportToJSON(results: AnalyzeResponse[]): string {
  const exportData = {
    generatedAt: new Date().toISOString(),
    count: results.length,
    results: results.map((r) => ({
      ...r,
      ioc: defangIndicator(r.ioc),
    })),
  };

  return JSON.stringify(exportData, null, 2);
}

/**
 * Export results to CSV format
 */
export function exportToCSV(results: AnalyzeResponse[]): string {
  const headers = [
    'IOC',
    'Type',
    'Verdict',
    'Confidence',
    'Summary',
    'Sources',
    'Tags',
    'Timestamp',
  ];

  const rows = results.map((result) => {
    const sources = result.enrichments
      .filter((e) => !e.error)
      .map((e) => e.source)
      .join('; ');

    const tags = result.enrichments
      .flatMap((e) => e.tags)
      .filter((t, i, arr) => arr.indexOf(t) === i)
      .join('; ');

    return [
      defangIndicator(result.ioc),
      result.iocType,
      result.verdict,
      result.confidence.toString(),
      escapeCsvField(result.summary || ''),
      sources,
      tags,
      result.timestamp,
    ];
  });

  const csvLines = [
    headers.join(','),
    ...rows.map((row) => row.map(escapeCsvField).join(',')),
  ];

  return csvLines.join('\n');
}

function escapeCsvField(field: string): string {
  if (field.includes(',') || field.includes('"') || field.includes('\n')) {
    return `"${field.replace(/"/g, '""')}"`;
  }
  return field;
}

function getVerdictEmoji(verdict: string): string {
  switch (verdict) {
    case 'malicious':
      return '🔴';
    case 'suspicious':
      return '🟠';
    case 'clean':
      return '🟢';
    default:
      return '⚪';
  }
}

/**
 * API routes for the threat intelligence agent
 */

import { Router } from 'express';
import { z } from 'zod';
import type { AnalyzeRequest, ExportRequest } from '@threat-intel/shared';
import { analyzeBulk } from '../core/orchestrator.js';
import { listPlugins } from '../enrichment/plugins/index.js';
import { listProviders } from '../llm/providers/index.js';
import { exportToMarkdown, exportToJSON, exportToCSV } from './export.js';

export const apiRouter = Router();

// Request validation schemas
const analyzeRequestSchema = z.object({
  iocs: z.array(z.string().min(1)).min(1).max(100),
  sources: z.array(z.string()).optional(),
  llmProvider: z.string().optional(),
  generateSummary: z.boolean().optional(),
  apiKeys: z.record(z.string()).optional(),
});

const exportRequestSchema = z.object({
  results: z.array(z.any()),
  format: z.enum(['markdown', 'json', 'csv']),
});

/**
 * POST /api/analyze
 * Analyze one or more IOCs
 */
apiRouter.post('/analyze', async (req, res, next) => {
  try {
    const validation = analyzeRequestSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({
        code: 'VALIDATION_ERROR',
        message: 'Invalid request body',
        details: validation.error.flatten(),
      });
    }

    const request: AnalyzeRequest = validation.data;
    const results = await analyzeBulk(request);

    return res.json(results);
  } catch (error) {
    next(error);
  }
});

/**
 * GET /api/plugins
 * List available enrichment plugins
 */
apiRouter.get('/plugins', (_req, res) => {
  const plugins = listPlugins();
  res.json({ plugins });
});

/**
 * GET /api/providers
 * List available LLM providers
 */
apiRouter.get('/providers', (_req, res) => {
  const providers = listProviders();
  res.json({ providers });
});

/**
 * POST /api/export
 * Export analysis results in specified format
 */
apiRouter.post('/export', async (req, res, next) => {
  try {
    const validation = exportRequestSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({
        code: 'VALIDATION_ERROR',
        message: 'Invalid request body',
        details: validation.error.flatten(),
      });
    }

    const request: ExportRequest = validation.data;
    let content: string;
    let contentType: string;
    let filename: string;

    switch (request.format) {
      case 'markdown':
        content = exportToMarkdown(request.results);
        contentType = 'text/markdown';
        filename = 'threat-intel-report.md';
        break;
      case 'json':
        content = exportToJSON(request.results);
        contentType = 'application/json';
        filename = 'threat-intel-report.json';
        break;
      case 'csv':
        content = exportToCSV(request.results);
        contentType = 'text/csv';
        filename = 'threat-intel-report.csv';
        break;
    }

    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    return res.send(content);
  } catch (error) {
    next(error);
  }
});

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { apiRouter } from './api/routes.js';
import { loadPlugins } from './enrichment/plugins/index.js';
import { loadProviders } from './llm/providers/index.js';

const PORT = process.env.PORT || 3001;

async function main() {
  // Load plugins and providers
  await loadPlugins();
  await loadProviders();

  const app = express();

  // Security middleware
  app.use(helmet());
  app.use(cors());
  app.use(express.json({ limit: '1mb' }));

  // Health check
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });

  // API routes
  app.use('/api', apiRouter);

  // Error handler
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error('Server error:', err);
    res.status(500).json({
      code: 'INTERNAL_ERROR',
      message: 'An unexpected error occurred',
    });
  });

  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

main().catch(console.error);

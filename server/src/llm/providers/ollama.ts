/**
 * Ollama LLM provider (local models)
 * https://ollama.ai/
 */

import type { LLMProvider, LLMProviderManifest, LLMRequest, LLMResponse } from './_base.js';

const manifest: LLMProviderManifest = {
  id: 'ollama',
  name: 'Ollama (Local)',
  models: ['llama3.2', 'mistral', 'codellama', 'phi3'],
  requiresApiKey: false,
  baseUrl: 'http://localhost:11434',
};

async function complete(request: LLMRequest, _apiKey: string): Promise<LLMResponse> {
  const baseUrl = process.env.OLLAMA_BASE_URL || manifest.baseUrl;
  const model = request.model || 'llama3.2';

  let prompt = request.prompt;
  if (request.systemPrompt) {
    prompt = `${request.systemPrompt}\n\n${prompt}`;
  }

  const body = {
    model,
    prompt,
    stream: false,
    options: {
      num_predict: request.maxTokens || 1000,
      temperature: request.temperature ?? 0.3,
    },
  };

  const response = await fetch(`${baseUrl}/api/generate`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const error = await response.text();
    throw new Error(`Ollama API error: ${response.status} - ${error}`);
  }

  const data = await response.json();

  return {
    content: data.response || '',
    model: data.model || model,
    usage: {
      promptTokens: data.prompt_eval_count || 0,
      completionTokens: data.eval_count || 0,
    },
  };
}

const provider: LLMProvider = {
  manifest,
  complete,
};

export default provider;

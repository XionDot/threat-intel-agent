/**
 * OpenAI LLM provider
 * https://openai.com/
 */

import type { LLMProvider, LLMProviderManifest, LLMRequest, LLMResponse } from './_base.js';

const manifest: LLMProviderManifest = {
  id: 'openai',
  name: 'OpenAI',
  models: ['gpt-4o', 'gpt-4o-mini', 'gpt-4-turbo', 'gpt-3.5-turbo'],
  requiresApiKey: true,
  apiKeyUrl: 'https://platform.openai.com/api-keys',
};

function validateApiKey(apiKey: string): boolean {
  return apiKey.startsWith('sk-');
}

async function complete(request: LLMRequest, apiKey: string): Promise<LLMResponse> {
  const model = request.model || 'gpt-4o-mini';

  const messages: Array<{ role: string; content: string }> = [];

  if (request.systemPrompt) {
    messages.push({ role: 'system', content: request.systemPrompt });
  }

  messages.push({ role: 'user', content: request.prompt });

  const body: Record<string, unknown> = {
    model,
    messages,
    max_tokens: request.maxTokens || 1000,
  };

  if (request.temperature !== undefined) {
    body.temperature = request.temperature;
  }

  const response = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(
      `OpenAI API error: ${response.status} - ${error.error?.message || 'Unknown error'}`
    );
  }

  const data = await response.json();

  return {
    content: data.choices[0]?.message?.content || '',
    model: data.model,
    usage: {
      promptTokens: data.usage?.prompt_tokens || 0,
      completionTokens: data.usage?.completion_tokens || 0,
    },
  };
}

const provider: LLMProvider = {
  manifest,
  validateApiKey,
  complete,
};

export default provider;

/**
 * Anthropic Claude LLM provider
 * https://www.anthropic.com/
 */

import type { LLMProvider, LLMProviderManifest, LLMRequest, LLMResponse } from './_base.js';

const manifest: LLMProviderManifest = {
  id: 'anthropic',
  name: 'Anthropic Claude',
  models: [
    'claude-sonnet-4-20250514',
    'claude-3-5-haiku-20241022',
    'claude-3-5-sonnet-20241022',
  ],
  requiresApiKey: true,
  apiKeyUrl: 'https://console.anthropic.com/account/keys',
};

function validateApiKey(apiKey: string): boolean {
  return apiKey.startsWith('sk-ant-');
}

async function complete(request: LLMRequest, apiKey: string): Promise<LLMResponse> {
  const model = request.model || 'claude-sonnet-4-20250514';

  const body: Record<string, unknown> = {
    model,
    max_tokens: request.maxTokens || 1000,
    messages: [{ role: 'user', content: request.prompt }],
  };

  if (request.systemPrompt) {
    body.system = request.systemPrompt;
  }

  if (request.temperature !== undefined) {
    body.temperature = request.temperature;
  }

  const response = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(
      `Anthropic API error: ${response.status} - ${error.error?.message || 'Unknown error'}`
    );
  }

  const data = await response.json();

  return {
    content: data.content[0]?.text || '',
    model: data.model,
    usage: {
      promptTokens: data.usage?.input_tokens || 0,
      completionTokens: data.usage?.output_tokens || 0,
    },
  };
}

const provider: LLMProvider = {
  manifest,
  validateApiKey,
  complete,
};

export default provider;

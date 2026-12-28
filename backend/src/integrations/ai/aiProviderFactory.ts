import { IAIProvider } from './ai.provider.js';
import { MockAIProvider } from './providers/mock.provider.js';
import { OpenAIProvider } from './providers/openai.provider.js';
import { GeminiProvider } from './providers/gemini.provider.js';
import { env } from '../../config/env.js';
import { logger } from '../../utils/logger.js';

export function getAIProvider(providerName?: string): IAIProvider {
  const geminiKey = (env.GEMINI_API_KEY || process.env.GEMINI_API_KEY || env.AI_API_KEY || '').trim();
  const geminiModel = (env.GEMINI_MODEL || process.env.GEMINI_MODEL || env.AI_MODEL || 'gemini-3.8-flash').trim();

  const defaultProvider = geminiKey ? 'gemini' : (env.AI_PROVIDER || 'mock');
  const selected = (providerName || defaultProvider).toLowerCase().trim();

  switch (selected) {
    case 'gemini':
      if (!geminiKey) {
        logger.warn('AI_PROVIDER set to gemini but GEMINI_API_KEY is missing. Using MockAIProvider.');
        return new MockAIProvider();
      }
      return new GeminiProvider(geminiKey, geminiModel);

    case 'openai':
      const openAiKey = (env.AI_API_KEY || '').trim();
      if (!openAiKey) {
        logger.warn('AI_PROVIDER set to openai but AI_API_KEY is missing. Using MockAIProvider.');
        return new MockAIProvider();
      }
      return new OpenAIProvider(openAiKey, env.AI_MODEL, env.AI_TEMPERATURE, env.AI_MAX_TOKENS);

    case 'mock':
    default:
      return new MockAIProvider();
  }
}

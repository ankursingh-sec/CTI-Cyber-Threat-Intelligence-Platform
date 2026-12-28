import { describe, it, expect } from 'vitest';
import { GeminiProvider } from '../../src/integrations/ai/providers/gemini.provider.js';
import { IAIEvidenceContext } from '../../src/integrations/ai/ai.types.js';

describe('Google Gemini SDK Provider (gemini-3.8-flash) Unit Tests', () => {
  it('should initialize Gemini provider with gemini-3.8-flash model', () => {
    const provider = new GeminiProvider(undefined, 'gemini-3.8-flash');
    expect(provider).toBeDefined();
    expect(provider.name).toContain('Google Gemini');
  });

  it('should fall back to Mock provider when API key is missing without throwing exceptions', async () => {
    const provider = new GeminiProvider('', 'gemini-3.8-flash');
    const sampleEvidence: IAIEvidenceContext = {
      indicator: {
        value: '1.1.1.1',
        type: 'IPv4',
        riskScore: 10,
        riskLevel: 'LOW',
      },
      virusTotal: {
        status: 'SUCCESS',
        detections: 0,
        total: 90,
      },
    };

    const result = await provider.generateAnalysis(sampleEvidence);
    expect(result).toBeDefined();
    expect(result.summary).toBeDefined();
    expect(Array.isArray(result.keyFindings)).toBe(true);
    expect(Array.isArray(result.recommendations)).toBe(true);
  });
});

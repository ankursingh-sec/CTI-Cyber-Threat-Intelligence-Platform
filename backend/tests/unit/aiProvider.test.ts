import { describe, it, expect } from 'vitest';
import { MockAIProvider } from '../../src/integrations/ai/providers/mock.provider.js';
import { getAIProvider } from '../../src/integrations/ai/aiProviderFactory.js';
import { IAIEvidenceContext } from '../../src/integrations/ai/ai.types.js';

describe('AI Provider Abstraction Unit Tests', () => {
  it('should initialize AI provider factory with default mock provider', () => {
    const provider = getAIProvider('mock');
    expect(provider).toBeDefined();
    expect(provider.name).toContain('Mock');
  });

  it('should generate valid structured AI analysis from evidence context', async () => {
    const mockProvider = new MockAIProvider();
    const sampleEvidence: IAIEvidenceContext = {
      indicator: {
        value: '185.220.101.7',
        type: 'IPv4',
        riskScore: 85,
        riskLevel: 'HIGH',
      },
      virusTotal: {
        status: 'SUCCESS',
        detections: 45,
        total: 90,
        malicious: 45,
        suspicious: 0,
        maliciousNames: ['CobaltStrike', 'Trojan.Generic'],
      },
      abuseIPDB: {
        status: 'SUCCESS',
        score: 95,
        totalReports: 120,
      },
      otx: {
        status: 'SUCCESS',
        pulsesCount: 4,
      },
    };

    const result = await mockProvider.generateAnalysis(sampleEvidence);

    expect(result).toBeDefined();
    expect(result.summary).toBeTypeOf('string');
    expect(result.summary).toContain('185.220.101.7');
    expect(result.confidence).toBe('HIGH');
    expect(Array.isArray(result.keyFindings)).toBe(true);
    expect(result.keyFindings.length).toBeGreaterThan(0);
    expect(Array.isArray(result.recommendations)).toBe(true);
    expect(result.recommendations.length).toBeGreaterThan(0);
    expect(result.explanation.riskAnalysis).toBeDefined();
  });
});

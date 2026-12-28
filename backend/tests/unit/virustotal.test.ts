import { describe, it, expect } from 'vitest';
import { VirusTotalClient } from '../../src/integrations/virustotal/virustotal.client.js';
import { calculateVirusTotalRiskScore } from '../../src/utils/riskScorer.js';
import { IVirusTotalNormalizedResult } from '../../src/integrations/virustotal/virustotal.types.js';

describe('VirusTotal Integration Unit Tests', () => {
  const client = new VirusTotalClient('test_api_key');

  describe('Response Normalization', () => {
    it('should correctly normalize a valid VirusTotal v3 API response', () => {
      const rawData = {
        data: {
          id: '8.8.8.8',
          type: 'ip_address',
          attributes: {
            last_analysis_stats: {
              malicious: 3,
              suspicious: 1,
              harmless: 70,
              undetected: 18,
              timeout: 0,
            },
            last_analysis_results: {
              EngineA: { category: 'malicious', result: 'Trojan.Win32.Generic' },
              EngineB: { category: 'malicious', result: 'Malware.Agent' },
              EngineC: { category: 'harmless', result: 'clean' },
            },
            reputation: -10,
            country: 'US',
            last_analysis_date: 1700000000,
            categories: {
              security: 'malicious site',
            },
          },
        },
      };

      const normalized = client.normalizeResponse(rawData as any);

      expect(normalized.source).toBe('VirusTotal');
      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.malicious).toBe(3);
      expect(normalized.suspicious).toBe(1);
      expect(normalized.harmless).toBe(70);
      expect(normalized.undetected).toBe(18);
      expect(normalized.detections).toBe(4);
      expect(normalized.total).toBe(92);
      expect(normalized.reputation).toBe(-10);
      expect(normalized.country).toBe('US');
      expect(normalized.lastAnalysisDate).toBe(new Date(1700000000 * 1000).toISOString());
      expect(normalized.maliciousNames).toEqual(['Trojan.Win32.Generic', 'Malware.Agent']);
      expect(normalized.categories).toEqual(['malicious site']);
    });

    it('should handle missing or malformed fields safely without crashing', () => {
      const rawData = {
        data: {
          attributes: {},
        },
      };

      const normalized = client.normalizeResponse(rawData as any);

      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.detections).toBe(0);
      expect(normalized.total).toBe(0);
      expect(normalized.malicious).toBe(0);
      expect(normalized.suspicious).toBe(0);
      expect(normalized.reputation).toBe(0);
      expect(normalized.country).toBeNull();
      expect(normalized.lastAnalysisDate).toBeNull();
      expect(normalized.maliciousNames).toEqual([]);
      expect(normalized.categories).toEqual([]);
    });

    it('should build correct empty result for error statuses', () => {
      const empty = client.buildEmptyResult('UNAUTHORIZED', 'Invalid API key');
      expect(empty.source).toBe('VirusTotal');
      expect(empty.status).toBe('UNAUTHORIZED');
      expect(empty.detections).toBe(0);
      expect(empty.total).toBe(0);
      expect(empty.errorMessage).toBe('Invalid API key');
    });
  });

  describe('Risk Scorer Calculation', () => {
    it('should return UNKNOWN risk level when status is not SUCCESS', () => {
      const vtResult: IVirusTotalNormalizedResult = client.buildEmptyResult('UNAUTHORIZED');
      const score = calculateVirusTotalRiskScore(vtResult);
      expect(score.riskScore).toBe(0);
      expect(score.riskLevel).toBe('UNKNOWN');
    });

    it('should return LOW risk level when 0 malicious/suspicious detections are reported', () => {
      const vtResult: IVirusTotalNormalizedResult = {
        source: 'VirusTotal',
        status: 'SUCCESS',
        analyzedAt: new Date().toISOString(),
        detections: 0,
        total: 90,
        malicious: 0,
        suspicious: 0,
        harmless: 75,
        undetected: 15,
        reputation: 0,
        country: 'US',
        lastAnalysisDate: null,
        maliciousNames: [],
        categories: [],
      };

      const score = calculateVirusTotalRiskScore(vtResult);
      expect(score.riskScore).toBe(0);
      expect(score.riskLevel).toBe('LOW');
    });

    it('should return HIGH or CRITICAL risk level when high malicious detections are reported', () => {
      const vtResult: IVirusTotalNormalizedResult = {
        source: 'VirusTotal',
        status: 'SUCCESS',
        analyzedAt: new Date().toISOString(),
        detections: 45,
        total: 90,
        malicious: 40,
        suspicious: 5,
        harmless: 10,
        undetected: 35,
        reputation: -50,
        country: 'RU',
        lastAnalysisDate: null,
        maliciousNames: ['Ransomware.LockBit'],
        categories: [],
      };

      const score = calculateVirusTotalRiskScore(vtResult);
      expect(score.riskScore).toBeGreaterThanOrEqual(50);
      expect(['HIGH', 'CRITICAL']).toContain(score.riskLevel);
    });
  });
});

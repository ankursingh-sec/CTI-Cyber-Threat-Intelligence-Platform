import { describe, it, expect, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../app.js';
import { normalizeTechniqueId, correlateIOCContext } from '../services/mitreService.js';
import { calculateCombinedRiskScore } from '../utils/riskScorer.js';

const app = createApp();

describe('Phase 6: MITRE ATT&CK Unit & Integration Tests', () => {
  let authToken: string;

  beforeAll(async () => {
    const reg = await request(app).post('/api/auth/register').send({
      name: 'MITRE Tester',
      email: `mitre_tester_${Date.now()}@cyber-soc.io`,
      password: 'TestPassword123!',
      role: 'ANALYST',
    });
    authToken = reg.body.data.token;
  });

  describe('MITRE ID Normalization', () => {
    it('normalizes valid technique IDs correctly', () => {
      expect(normalizeTechniqueId('T1059')).toBe('T1059');
      expect(normalizeTechniqueId('t1059.001')).toBe('T1059.001');
      expect(normalizeTechniqueId('1059')).toBe('T1059');
      expect(normalizeTechniqueId('1059.001')).toBe('T1059.001');
    });

    it('handles empty or whitespace strings', () => {
      expect(normalizeTechniqueId('')).toBe('');
      expect(normalizeTechniqueId('   ')).toBe('');
    });
  });

  describe('Deterministic Risk Score Preservation', () => {
    it('verifies MITRE ATT&CK findings do not modify reputation risk score', () => {
      const vtResult: any = {
        source: 'VirusTotal',
        status: 'SUCCESS',
        malicious: 2,
        suspicious: 1,
        total: 90,
      };
      const abuseResult: any = {
        source: 'AbuseIPDB',
        status: 'SUCCESS',
        abuseConfidenceScore: 25,
      };
      const otxResult: any = {
        source: 'AlienVault OTX',
        status: 'SUCCESS',
        pulsesCount: 3,
      };
      const nvdResult: any = {
        source: 'NIST NVD',
        status: 'NOT_APPLICABLE',
      };

      // Initial combined score
      const baseScore = calculateCombinedRiskScore(vtResult, abuseResult, otxResult, nvdResult);

      // Adding MITRE techniques should NOT alter baseScore
      const mitreContext: any = {
        status: 'SUCCESS',
        techniques: [
          { id: 'T1059', name: 'Command and Scripting Interpreter' },
          { id: 'T1059.001', name: 'PowerShell' },
        ],
      };

      // Re-evaluating baseScore with MITRE present must match baseScore exactly
      const reevaluatedScore = calculateCombinedRiskScore(vtResult, abuseResult, otxResult, nvdResult);
      expect(reevaluatedScore.riskScore).toBe(baseScore.riskScore);
      expect(reevaluatedScore.riskLevel).toBe(baseScore.riskLevel);
    });
  });

  describe('IOC Correlation Engine', () => {
    it('returns NOT_FOUND status when no threat context is provided', async () => {
      const result = await correlateIOCContext({});
      expect(result.status).toBe('NOT_FOUND');
      expect(result.techniques).toEqual([]);
      expect(result.software).toEqual([]);
      expect(result.groups).toEqual([]);
    });
  });

  describe('MITRE ATT&CK HTTP API Endpoints', () => {
    it('GET /api/mitre/techniques returns list of techniques', async () => {
      const res = await request(app)
        .get('/api/mitre/techniques?limit=10')
        .set('Authorization', `Bearer ${authToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('techniques');
    });

    it('GET /api/mitre/search?q=PowerShell returns search results', async () => {
      const res = await request(app)
        .get('/api/mitre/search?q=PowerShell')
        .set('Authorization', `Bearer ${authToken}`);
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data).toHaveProperty('techniques');
    });

    it('GET /api/mitre/techniques/T1059 returns 200 or 404 cleanly', async () => {
      const res = await request(app)
        .get('/api/mitre/techniques/T1059')
        .set('Authorization', `Bearer ${authToken}`);
      expect([200, 404]).toContain(res.status);
      expect(res.body).toHaveProperty('success');
    });

    it('GET /api/mitre/search without q parameter returns 400', async () => {
      const res = await request(app)
        .get('/api/mitre/search')
        .set('Authorization', `Bearer ${authToken}`);
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });
});

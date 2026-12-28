import { describe, it, expect, vi, beforeEach, afterEach, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { OTXClient } from '../../src/integrations/otx/otx.client.js';
import { processIOCAnalysisJob } from '../../src/jobs/worker.js';

describe('AlienVault OTX Integration Tests (Mocked API & Partial Failures)', () => {
  const app = createApp();

  describe('OTX Client HTTP Responses', () => {
    let client: OTXClient;

    beforeEach(() => {
      client = new OTXClient('test_otx_key', 200);
    });

    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should return SUCCESS status for 200 OK HTTP response', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue({
          ok: true,
          status: 200,
          json: async () => ({
            pulse_info: {
              count: 3,
              pulses: [
                { name: 'Malicious Pulse 1', author_name: 'ThreatIntel' },
                { name: 'Malicious Pulse 2', author_name: 'AlienVault' },
              ],
            },
          }),
        })
      );

      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('SUCCESS');
      expect(res.pulseCount).toBe(3);
      expect(res.pulses.length).toBe(2);
      expect(res.pulses[0].name).toBe('Malicious Pulse 1');
    });

    it('should handle HTTP 401 Unauthorized', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 401 }));
      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('UNAUTHORIZED');
    });

    it('should handle HTTP 403 Forbidden', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 403 }));
      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('FORBIDDEN');
    });

    it('should handle HTTP 404 Not Found', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }));
      const res = await client.fetchIntelligence('IPv4', '192.168.1.1');
      expect(res.status).toBe('NOT_FOUND');
    });

    it('should handle HTTP 429 Rate Limited', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 429 }));
      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('RATE_LIMITED');
    });

    it('should handle HTTP 500 Internal Server Error', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }));
      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('UNAVAILABLE');
    });

    it('should handle network timeout', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation(
          () =>
            new Promise((_, reject) => {
              const err = new Error('Aborted');
              err.name = 'AbortError';
              setTimeout(() => reject(err), 20);
            })
        )
      );

      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('TIMEOUT');
    });
  });

  describe('Source Applicability via API Endpoint', () => {
    let authToken: string;

    beforeAll(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        name: 'OTX Tester',
        email: `otx_tester_${Date.now()}@cyber-soc.io`,
        password: 'TestPassword123!',
        role: 'ANALYST',
      });
      authToken = reg.body.data.token;
    });

    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should mark OTX as NOT_APPLICABLE for CVE indicator', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'CVE-2024-5678',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.sources.otx).toBeDefined();
      expect(detailRes.body.data.ioc.sources.otx.status).toBe('NOT_APPLICABLE');
    });
  });

  describe('Partial Failure Handling (3-Way Multi-Source Resilience)', () => {
    let originalOtxKey: string | undefined;
    let originalAbuseKey: string | undefined;
    let authToken: string;
    let userId: string;

    beforeAll(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        name: 'OTX Tester 2',
        email: `otx_tester2_${Date.now()}@cyber-soc.io`,
        password: 'TestPassword123!',
        role: 'ANALYST',
      });
      authToken = reg.body.data.token;
      userId = reg.body.data.user.id;
    });

    beforeEach(() => {
      originalOtxKey = process.env.OTX_API_KEY;
      originalAbuseKey = process.env.ABUSEIPDB_API_KEY;
      process.env.OTX_API_KEY = 'mock_otx_key_123';
      process.env.ABUSEIPDB_API_KEY = 'mock_abuse_key_123';
    });

    afterEach(() => {
      process.env.OTX_API_KEY = originalOtxKey;
      process.env.ABUSEIPDB_API_KEY = originalAbuseKey;
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should complete POST /api/ioc/analyze successfully even if OTX returns RATE_LIMITED while VT and AbuseIPDB succeed', async () => {
      vi.stubGlobal('fetch', vi.fn().mockImplementation(async (url: string) => {
        if (typeof url === 'string' && url.includes('virustotal.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              data: {
                id: '1.1.1.1',
                type: 'ip_address',
                attributes: {
                  last_analysis_stats: { malicious: 1, suspicious: 0, harmless: 80, undetected: 5 },
                },
              },
            }),
          };
        }
        if (typeof url === 'string' && url.includes('abuseipdb.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              data: {
                ipAddress: '1.1.1.1',
                abuseConfidenceScore: 15,
                totalReports: 2,
              },
            }),
          };
        }
        if (typeof url === 'string' && url.includes('otx.alienvault.com')) {
          return {
            ok: false,
            status: 429,
          };
        }
        return { ok: false, status: 500 };
      }));

      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: '1.1.1.1',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);

      const { jobId, investigationId, iocId } = res.body.data;

      // Run worker directly to process with mocked fetch
      await processIOCAnalysisJob({
        jobId,
        userId,
        investigationId,
        iocId,
        indicator: '1.1.1.1',
        type: 'IPv4',
      });

      const detailRes = await request(app)
        .get(`/api/ioc/${investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      const sources = detailRes.body.data.ioc.sources;
      expect(sources.virusTotal).toBeDefined();
      expect(sources.virusTotal.status).toBe('SUCCESS');
      expect(sources.abuseIPDB).toBeDefined();
      expect(sources.abuseIPDB.status).toBe('SUCCESS');

      // OTX failure must be captured gracefully without breaking overall API
      expect(sources.otx).toBeDefined();
      expect(sources.otx.status).toBe('RATE_LIMITED');
    });
  });
});

import { describe, it, expect, vi, beforeEach, afterEach, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { AbuseIPDBClient } from '../../src/integrations/abuseipdb/abuseipdb.client.js';
import { processIOCAnalysisJob } from '../../src/jobs/worker.js';

describe('AbuseIPDB Integration Tests (Mocked API & Partial Failures)', () => {
  const app = createApp();

  describe('AbuseIPDB Client HTTP Responses', () => {
    let client: AbuseIPDBClient;

    beforeEach(() => {
      client = new AbuseIPDBClient('test_api_key', 200);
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
            data: {
              ipAddress: '1.1.1.1',
              abuseConfidenceScore: 25,
              totalReports: 4,
              countryCode: 'AU',
              isp: 'Cloudflare',
            },
          }),
        })
      );

      const res = await client.fetchIntelligence('IPv4', '1.1.1.1');
      expect(res.status).toBe('SUCCESS');
      expect(res.abuseConfidenceScore).toBe(25);
      expect(res.totalReports).toBe(4);
      expect(res.countryCode).toBe('AU');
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

  describe('Source Applicability for Non-IP IOC Types', () => {
    let authToken: string;

    beforeAll(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        name: 'AbuseIPDB Tester',
        email: `abuseipdb_tester_${Date.now()}@cyber-soc.io`,
        password: 'TestPassword123!',
        role: 'ANALYST',
      });
      authToken = reg.body.data.token;
    });

    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should mark AbuseIPDB as NOT_APPLICABLE for DOMAIN IOC', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'abuseipdb-test-domain.org',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.sources.abuseIPDB).toBeDefined();
      expect(detailRes.body.data.ioc.sources.abuseIPDB.status).toBe('NOT_APPLICABLE');
    });

    it('should mark AbuseIPDB as NOT_APPLICABLE for SHA256 hash', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.sources.abuseIPDB.status).toBe('NOT_APPLICABLE');
    });
  });

  describe('Partial Failure Handling via API Endpoint', () => {
    let originalEnvKey: string | undefined;
    let authToken: string;
    let userId: string;

    beforeAll(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        name: 'AbuseIPDB Tester 2',
        email: `abuseipdb_tester2_${Date.now()}@cyber-soc.io`,
        password: 'TestPassword123!',
        role: 'ANALYST',
      });
      authToken = reg.body.data.token;
      userId = reg.body.data.user.id;
    });

    beforeEach(() => {
      originalEnvKey = process.env.ABUSEIPDB_API_KEY;
      process.env.ABUSEIPDB_API_KEY = 'mock_test_key_123';
    });

    afterEach(() => {
      process.env.ABUSEIPDB_API_KEY = originalEnvKey;
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should complete POST /api/ioc/analyze with success even when AbuseIPDB fails (RATE_LIMITED)', async () => {
      // Mock fetch so VirusTotal succeeds but AbuseIPDB returns 429 Rate Limit
      vi.stubGlobal('fetch', vi.fn().mockImplementation(async (url: string) => {
        if (typeof url === 'string' && url.includes('virustotal.com')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              data: {
                id: '9.9.9.9',
                type: 'ip_address',
                attributes: {
                  last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 80, undetected: 5 },
                  country: 'US',
                },
              },
            }),
          };
        }
        if (typeof url === 'string' && url.includes('abuseipdb.com')) {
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
          value: '9.9.9.9',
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
        indicator: '9.9.9.9',
        type: 'IPv4',
      });

      const detailRes = await request(app)
        .get(`/api/ioc/${investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      const sources = detailRes.body.data.ioc.sources;

      // VirusTotal data must be preserved and successful
      expect(sources.virusTotal).toBeDefined();
      expect(sources.virusTotal.status).toBe('SUCCESS');
      expect(sources.virusTotal.malicious).toBe(2);

      // AbuseIPDB failure should be captured gracefully without breaking overall API
      expect(sources.abuseIPDB).toBeDefined();
      expect(sources.abuseIPDB.status).toBe('RATE_LIMITED');
    });
  });
});

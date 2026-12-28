import { describe, it, expect, vi, beforeEach, afterEach, beforeAll } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { NVDClient } from '../../src/integrations/nvd/nvd.client.js';
import { processIOCAnalysisJob } from '../../src/jobs/worker.js';

describe('NIST NVD Integration Tests (Mocked API & Partial Failures)', () => {
  const app = createApp();

  describe('NVD Client HTTP Responses', () => {
    let client: NVDClient;

    beforeEach(() => {
      client = new NVDClient('test_nvd_key', 200);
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
            totalResults: 1,
            vulnerabilities: [
              {
                cve: {
                  id: 'CVE-2024-3094',
                  descriptions: [{ lang: 'en', value: 'XZ Utils Backdoor' }],
                  metrics: {
                    cvssMetricV31: [
                      {
                        cvssData: {
                          version: '3.1',
                          baseScore: 10.0,
                          baseSeverity: 'CRITICAL',
                          vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                        },
                      },
                    ],
                  },
                },
              },
            ],
          }),
        })
      );

      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('SUCCESS');
      expect(res.cveId).toBe('CVE-2024-3094');
      expect(res.cvss?.baseScore).toBe(10.0);
      expect(res.cvss?.severity).toBe('CRITICAL');
    });

    it('should handle HTTP 401 Unauthorized', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 401 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('UNAUTHORIZED');
    });

    it('should handle HTTP 403 Forbidden', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 403 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('FORBIDDEN');
    });

    it('should handle HTTP 404 Not Found', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue({
          ok: true,
          status: 200,
          json: async () => ({ totalResults: 0, vulnerabilities: [] }),
        })
      );
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-999999');
      expect(res.status).toBe('NOT_FOUND');
    });

    it('should handle HTTP 429 Rate Limited', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 429 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('RATE_LIMITED');
    });

    it('should handle HTTP 500 Internal Server Error', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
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

      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('TIMEOUT');
    });
  });

  describe('Source Applicability & Case Normalization via API Endpoint', () => {
    let authToken: string;
    let userId: string;

    beforeAll(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        name: 'NVD Tester',
        email: `nvd_tester_${Date.now()}@cyber-soc.io`,
        password: 'TestPassword123!',
        role: 'ANALYST',
      });
      authToken = reg.body.data.token;
      userId = reg.body.data.user.id;
    });

    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should normalize lowercase cve-2024-3094 to uppercase CVE-2024-3094 and bypass non-CVE sources', async () => {
      vi.stubGlobal('fetch', vi.fn().mockImplementation(async (url: string) => {
        if (typeof url === 'string' && url.includes('services.nvd.nist.gov')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              totalResults: 1,
              vulnerabilities: [
                {
                  cve: {
                    id: 'CVE-2024-3094',
                    descriptions: [{ lang: 'en', value: 'XZ Utils Backdoor' }],
                    metrics: {
                      cvssMetricV31: [
                        {
                          cvssData: {
                            version: '3.1',
                            baseScore: 10.0,
                            baseSeverity: 'CRITICAL',
                            vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                          },
                        },
                      ],
                    },
                  },
                },
              ],
            }),
          };
        }
        return { ok: false, status: 500 };
      }));

      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: 'cve-2024-3094',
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
        indicator: 'cve-2024-3094',
        type: 'CVE',
      });

      const detailRes = await request(app)
        .get(`/api/ioc/${investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      const ioc = detailRes.body.data.ioc;

      expect(ioc.type).toBe('CVE');
      expect(ioc.normalizedValue).toBe('CVE-2024-3094');
      expect(ioc.riskScore).toBe(100);

      // Verify NVD data present
      expect(ioc.sources.nvd).toBeDefined();
      expect(ioc.sources.nvd.status).toBe('SUCCESS');

      // Verify non-CVE sources returned NOT_APPLICABLE
      expect(ioc.sources.virusTotal.status).toBe('NOT_APPLICABLE');
      expect(ioc.sources.abuseIPDB.status).toBe('NOT_APPLICABLE');
      expect(ioc.sources.otx.status).toBe('NOT_APPLICABLE');
    });

    it('should mark NVD as NOT_APPLICABLE when analyzing IPv4 or Domain indicators', async () => {
      const res = await request(app)
        .post('/api/ioc/analyze')
        .set('Authorization', `Bearer ${authToken}`)
        .send({
          value: '8.8.8.8',
        });

      expect(res.status).toBe(202);
      expect(res.body.success).toBe(true);

      const detailRes = await request(app)
        .get(`/api/ioc/${res.body.data.investigationId}`)
        .set('Authorization', `Bearer ${authToken}`);

      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.ioc.sources.nvd).toBeDefined();
      expect(detailRes.body.data.ioc.sources.nvd.status).toBe('NOT_APPLICABLE');
    });
  });
});

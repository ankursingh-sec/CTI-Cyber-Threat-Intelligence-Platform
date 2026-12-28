import { describe, it, expect, vi, afterEach } from 'vitest';
import { NVDClient } from '../../src/integrations/nvd/nvd.client.js';

describe('NIST NVD Vulnerability Integration Unit Tests', () => {
  const client = new NVDClient('test_nvd_key');

  describe('Response Normalization', () => {
    it('should correctly normalize a valid NIST NVD v2 API response for CVE-2024-3094', () => {
      const rawData = {
        totalResults: 1,
        vulnerabilities: [
          {
            cve: {
              id: 'CVE-2024-3094',
              published: '2024-03-29T17:15:21.150',
              lastModified: '2026-06-17T07:43:17.830',
              descriptions: [
                { lang: 'en', value: 'Malicious code was discovered in the upstream tarballs of xz.' },
              ],
              metrics: {
                cvssMetricV31: [
                  {
                    cvssData: {
                      version: '3.1',
                      vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                      baseScore: 10.0,
                      baseSeverity: 'CRITICAL',
                    },
                  },
                ],
              },
              weaknesses: [
                { description: [{ lang: 'en', value: 'CWE-506' }] },
              ],
              configurations: [
                {
                  nodes: [
                    {
                      cpeMatch: [
                        { criteria: 'cpe:2.3:a:xz_project:xz:5.6.0:*:*:*:*:*:*:*' },
                      ],
                    },
                  ],
                },
              ],
              references: [
                { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094' },
              ],
            },
          },
        ],
      };

      const normalized = client.normalizeResponse(rawData as any, 'CVE-2024-3094');

      expect(normalized.source).toBe('NIST NVD');
      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.cveId).toBe('CVE-2024-3094');
      expect(normalized.description).toContain('xz');
      expect(normalized.publishedAt).toBe(new Date('2024-03-29T17:15:21.150').toISOString());
      expect(normalized.lastModifiedAt).toBe(new Date('2026-06-17T07:43:17.830').toISOString());
      expect(normalized.cvss).toEqual({
        version: '3.1',
        baseScore: 10.0,
        severity: 'CRITICAL',
        vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
      });
      expect(normalized.cwes).toEqual(['CWE-506']);
      expect(normalized.affectedProducts).toEqual(['cpe:2.3:a:xz_project:xz:5.6.0:*:*:*:*:*:*:*']);
      expect(normalized.references).toEqual(['https://nvd.nist.gov/vuln/detail/CVE-2024-3094']);
    });

    it('should return NOT_FOUND status when totalResults is 0 or vulnerabilities array is empty', () => {
      const rawData = { totalResults: 0, vulnerabilities: [] };
      const normalized = client.normalizeResponse(rawData as any, 'CVE-2099-99999');

      expect(normalized.status).toBe('NOT_FOUND');
      expect(normalized.cveId).toBe('CVE-2099-99999');
      expect(normalized.description).toBeNull();
      expect(normalized.cvss).toBeNull();
    });

    it('should handle missing CVSS metrics safely without crashing', () => {
      const rawData = {
        totalResults: 1,
        vulnerabilities: [
          {
            cve: {
              id: 'CVE-2024-0001',
              published: '2024-01-01T00:00:00.000',
              descriptions: [{ lang: 'en', value: 'Vulnerability without CVSS score yet' }],
            },
          },
        ],
      };

      const normalized = client.normalizeResponse(rawData as any, 'CVE-2024-0001');
      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.cveId).toBe('CVE-2024-0001');
      expect(normalized.cvss).toBeNull();
      expect(normalized.cwes).toEqual([]);
    });

    it('should derive severity from base score properly', () => {
      expect(NVDClient.deriveSeverityFromScore(9.8)).toBe('CRITICAL');
      expect(NVDClient.deriveSeverityFromScore(7.5)).toBe('HIGH');
      expect(NVDClient.deriveSeverityFromScore(5.4)).toBe('MEDIUM');
      expect(NVDClient.deriveSeverityFromScore(2.1)).toBe('LOW');
      expect(NVDClient.deriveSeverityFromScore(0.0)).toBe('UNKNOWN');
    });
  });

  describe('Indicator Type Applicability', () => {
    it('should return NOT_APPLICABLE for IPv4 indicators without making network requests', async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('NOT_APPLICABLE');
      expect(fetchSpy).not.toHaveBeenCalled();

      vi.unstubAllGlobals();
    });

    it('should return NOT_APPLICABLE for DOMAIN indicators', async () => {
      const res = await client.fetchIntelligence('DOMAIN', 'example.com');
      expect(res.status).toBe('NOT_APPLICABLE');
    });
  });

  describe('Mocked HTTP Communication & Error Handling', () => {
    afterEach(() => {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    });

    it('should handle HTTP 200 OK response', async () => {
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
                },
              },
            ],
          }),
        })
      );

      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('SUCCESS');
      expect(res.cveId).toBe('CVE-2024-3094');
    });

    it('should map HTTP 400 or 404 to NOT_FOUND', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2099-99999');
      expect(res.status).toBe('NOT_FOUND');
    });

    it('should map HTTP 401 to UNAUTHORIZED', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 401 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('UNAUTHORIZED');
    });

    it('should map HTTP 429 to RATE_LIMITED', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 429 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('RATE_LIMITED');
    });

    it('should map HTTP 500 to UNAVAILABLE', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }));
      const res = await client.fetchIntelligence('CVE', 'CVE-2024-3094');
      expect(res.status).toBe('UNAVAILABLE');
    });

    it('should map request timeout to TIMEOUT', async () => {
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
});

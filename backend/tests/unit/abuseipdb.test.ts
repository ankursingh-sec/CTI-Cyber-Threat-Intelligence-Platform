import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AbuseIPDBClient } from '../../src/integrations/abuseipdb/abuseipdb.client.js';

describe('AbuseIPDB Unit Tests', () => {
  const client = new AbuseIPDBClient('test_abuseipdb_key');

  describe('Response Normalization', () => {
    it('should correctly normalize a valid AbuseIPDB v2 API response', () => {
      const rawData = {
        data: {
          ipAddress: '1.1.1.1',
          isPublic: true,
          ipVersion: 4,
          isWhitelisted: false,
          abuseConfidenceScore: 85,
          countryCode: 'AU',
          usageType: 'DNS',
          isp: 'Cloudflare, Inc.',
          domain: 'cloudflare.com',
          totalReports: 12,
          numDistinctUsers: 5,
          lastReportedAt: '2026-09-01T10:00:00+00:00',
          reports: [
            { categories: [18, 22] },
            { categories: [18, 15] },
          ],
        },
      };

      const normalized = client.normalizeResponse(rawData as any, '1.1.1.1');

      expect(normalized.source).toBe('AbuseIPDB');
      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.ipAddress).toBe('1.1.1.1');
      expect(normalized.abuseConfidenceScore).toBe(85);
      expect(normalized.totalReports).toBe(12);
      expect(normalized.numDistinctUsers).toBe(5);
      expect(normalized.countryCode).toBe('AU');
      expect(normalized.usageType).toBe('DNS');
      expect(normalized.isp).toBe('Cloudflare, Inc.');
      expect(normalized.domain).toBe('cloudflare.com');
      expect(normalized.isWhitelisted).toBe(false);
      expect(normalized.categories.sort()).toEqual([15, 18, 22]);
    });

    it('should handle zero abuse confidence score properly', () => {
      const rawData = {
        data: {
          ipAddress: '8.8.8.8',
          isWhitelisted: true,
          abuseConfidenceScore: 0,
          totalReports: 0,
          numDistinctUsers: 0,
          countryCode: 'US',
          isp: 'Google LLC',
        },
      };

      const normalized = client.normalizeResponse(rawData as any, '8.8.8.8');

      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.abuseConfidenceScore).toBe(0);
      expect(normalized.totalReports).toBe(0);
      expect(normalized.isWhitelisted).toBe(true);
    });

    it('should handle missing or malformed fields safely without crashing', () => {
      const rawData = {
        data: {},
      };

      const normalized = client.normalizeResponse(rawData as any, '127.0.0.1');

      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.ipAddress).toBe('127.0.0.1');
      expect(normalized.abuseConfidenceScore).toBe(0);
      expect(normalized.totalReports).toBe(0);
      expect(normalized.numDistinctUsers).toBe(0);
      expect(normalized.lastReportedAt).toBeNull();
      expect(normalized.countryCode).toBeNull();
      expect(normalized.usageType).toBeNull();
      expect(normalized.isp).toBeNull();
      expect(normalized.domain).toBeNull();
      expect(normalized.isWhitelisted).toBe(false);
      expect(normalized.categories).toEqual([]);
    });

    it('should build empty result structure for error statuses', () => {
      const empty = client.buildEmptyResult('RATE_LIMITED', 'Rate limit exceeded', '8.8.8.8');
      expect(empty.source).toBe('AbuseIPDB');
      expect(empty.status).toBe('RATE_LIMITED');
      expect(empty.ipAddress).toBe('8.8.8.8');
      expect(empty.abuseConfidenceScore).toBe(0);
      expect(empty.errorMessage).toBe('Rate limit exceeded');
    });
  });

  describe('Indicator Type Applicability', () => {
    it('should return NOT_APPLICABLE for DOMAIN', async () => {
      const result = await client.fetchIntelligence('DOMAIN', 'example.com');
      expect(result.status).toBe('NOT_APPLICABLE');
    });

    it('should return NOT_APPLICABLE for URL', async () => {
      const result = await client.fetchIntelligence('URL', 'http://example.com');
      expect(result.status).toBe('NOT_APPLICABLE');
    });

    it('should return NOT_APPLICABLE for MD5', async () => {
      const result = await client.fetchIntelligence('MD5', '44d88612fea8a8f36de82e1278abb02f');
      expect(result.status).toBe('NOT_APPLICABLE');
    });

    it('should return NOT_APPLICABLE for SHA1', async () => {
      const result = await client.fetchIntelligence('SHA1', '3395856ce81f2b7382dee72602f798b642f14140');
      expect(result.status).toBe('NOT_APPLICABLE');
    });

    it('should return NOT_APPLICABLE for SHA256', async () => {
      const result = await client.fetchIntelligence('SHA256', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
      expect(result.status).toBe('NOT_APPLICABLE');
    });

    it('should return NOT_APPLICABLE for CVE', async () => {
      const result = await client.fetchIntelligence('CVE', 'CVE-2024-1234');
      expect(result.status).toBe('NOT_APPLICABLE');
    });
  });

  describe('Mocked HTTP Communication & Error Handling', () => {
    const originalFetch = global.fetch;

    afterEach(() => {
      global.fetch = originalFetch;
      vi.restoreAllMocks();
    });

    it('should handle HTTP 200 OK successfully', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => ({
          data: {
            ipAddress: '8.8.8.8',
            abuseConfidenceScore: 10,
            totalReports: 2,
            countryCode: 'US',
          },
        }),
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('SUCCESS');
      expect(res.abuseConfidenceScore).toBe(10);
      expect(res.totalReports).toBe(2);
    });

    it('should map HTTP 401 to UNAUTHORIZED', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAUTHORIZED');
    });

    it('should map HTTP 403 to FORBIDDEN', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('FORBIDDEN');
    });

    it('should map HTTP 404 to NOT_FOUND', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 404,
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('NOT_FOUND');
    });

    it('should map HTTP 429 to RATE_LIMITED', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 429,
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('RATE_LIMITED');
    });

    it('should map HTTP 500/503 to UNAVAILABLE', async () => {
      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 503,
      } as Response);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAVAILABLE');
    });

    it('should map fetch timeout (AbortError) to TIMEOUT', async () => {
      const abortError = new Error('The operation was aborted');
      abortError.name = 'AbortError';

      global.fetch = vi.fn().mockRejectedValue(abortError);

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('TIMEOUT');
    });

    it('should map general network failure to UNAVAILABLE', async () => {
      global.fetch = vi.fn().mockRejectedValue(new Error('Network connection error'));

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAVAILABLE');
    });
  });
});

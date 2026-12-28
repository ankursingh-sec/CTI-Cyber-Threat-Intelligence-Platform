import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { VirusTotalClient } from '../../src/integrations/virustotal/virustotal.client.js';

describe('VirusTotal Client HTTP Integration Tests (Mocked)', () => {
  const apiKey = 'test_mock_api_key_12345';
  let client: VirusTotalClient;

  beforeEach(() => {
    client = new VirusTotalClient(apiKey, 500); // 500ms timeout for test
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should handle 200 OK success response from VirusTotal API', async () => {
    const mockSuccessBody = {
      data: {
        id: '1.1.1.1',
        type: 'ip_address',
        attributes: {
          last_analysis_stats: {
            malicious: 0,
            suspicious: 0,
            harmless: 85,
            undetected: 5,
          },
          reputation: 15,
          country: 'AU',
        },
      },
    };

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => mockSuccessBody,
      })
    );

    const result = await client.fetchIntelligence('IPv4', '1.1.1.1');
    expect(result.status).toBe('SUCCESS');
    expect(result.malicious).toBe(0);
    expect(result.harmless).toBe(85);
    expect(result.country).toBe('AU');
  });

  it('should handle HTTP 401 (Invalid API key) -> UNAUTHORIZED', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
      })
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('UNAUTHORIZED');
    expect(result.errorMessage).toBe('Invalid VirusTotal API key');
  });

  it('should handle HTTP 403 (Forbidden) -> FORBIDDEN', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
      })
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('FORBIDDEN');
  });

  it('should handle HTTP 404 (Not Found) -> NOT_FOUND', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 404,
      })
    );

    const result = await client.fetchIntelligence('DOMAIN', 'unknown-domain-test-123.org');
    expect(result.status).toBe('NOT_FOUND');
    expect(result.errorMessage).toBe('Indicator not found in VirusTotal database');
  });

  it('should handle HTTP 429 (Rate Limited) -> RATE_LIMITED', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 429,
      })
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('RATE_LIMITED');
    expect(result.errorMessage).toBe('VirusTotal API rate limit exceeded');
  });

  it('should handle HTTP 500 (Server Error) -> UNAVAILABLE', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 500,
      })
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('UNAVAILABLE');
  });

  it('should handle request TIMEOUT -> TIMEOUT', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(
        () =>
          new Promise((_, reject) => {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            setTimeout(() => reject(err), 50);
          })
      )
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('TIMEOUT');
    expect(result.errorMessage).toBe('VirusTotal API request timed out');
  });

  it('should handle network errors -> UNAVAILABLE', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('DNS resolution failed'))
    );

    const result = await client.fetchIntelligence('IPv4', '8.8.8.8');
    expect(result.status).toBe('UNAVAILABLE');
    expect(result.errorMessage).toContain('DNS resolution failed');
  });

  it('should return NOT_APPLICABLE status for CVE indicators without making network requests', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const result = await client.fetchIntelligence('CVE', 'CVE-2024-1234');
    expect(result.status).toBe('NOT_APPLICABLE');
    expect(result.errorMessage).toBe('VirusTotal not applicable for this IOC type');
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

import { describe, it, expect, vi, afterEach } from 'vitest';
import { OTXClient } from '../../src/integrations/otx/otx.client.js';

describe('AlienVault OTX Unit Tests', () => {
  const client = new OTXClient('test_otx_key');

  describe('Response Normalization', () => {
    it('should correctly normalize a valid AlienVault OTX general API response', () => {
      const rawData = {
        indicator: '185.220.101.7',
        type: 'IPv4',
        reputation: 0,
        pulse_info: {
          count: 2,
          pulses: [
            {
              id: 'pulse_id_1',
              name: 'Webscanners and Probing',
              description: 'Automated web scanner activity targeting web applications',
              created: '2026-01-10T12:00:00.000',
              modified: '2026-09-01T15:30:00.000',
              author_name: 'SecurityAnalyst1',
              tags: ['webscanner', 'probing', 'tor'],
              references: ['https://example.org/report1'],
              adversary: 'APT29',
              malware_families: [{ name: 'Mirai' }, 'Cobalt Strike'],
              attack_ids: [{ id: 'T1059', name: 'Command Line' }, 'T1071'],
            },
            {
              id: 'pulse_id_2',
              name: 'Malicious IP Feed',
              description: 'Reported malicious traffic',
              created: '2026-02-01T10:00:00.000',
              modified: '2026-08-15T08:00:00.000',
              author_name: 'ThreatHunter',
              tags: ['scanner'],
              references: ['https://example.org/report2'],
            },
          ],
        },
      };

      const normalized = client.normalizeResponse(rawData as any, '185.220.101.7');

      expect(normalized.source).toBe('AlienVault OTX');
      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.indicator).toBe('185.220.101.7');
      expect(normalized.pulseCount).toBe(2);
      expect(normalized.pulses.length).toBe(2);
      expect(normalized.pulses[0].id).toBe('pulse_id_1');
      expect(normalized.pulses[0].name).toBe('Webscanners and Probing');

      expect(normalized.tags.sort()).toEqual(['probing', 'scanner', 'tor', 'webscanner']);
      expect(normalized.malware.sort()).toEqual(['Cobalt Strike', 'Mirai']);
      expect(normalized.threatActors).toEqual(['APT29']);
      expect(normalized.mitreTechniques.sort()).toEqual(['T1059', 'T1071']);
      expect(normalized.references).toEqual(['https://example.org/report1', 'https://example.org/report2']);
      expect(normalized.firstSeen).toBe(new Date('2026-01-10T12:00:00.000').toISOString());
      expect(normalized.lastSeen).toBe(new Date('2026-09-01T15:30:00.000').toISOString());
    });

    it('should limit stored pulses to max 10 to avoid bloated database payload', () => {
      const pulsesArray = Array.from({ length: 25 }, (_, i) => ({
        id: `pulse_${i}`,
        name: `Pulse ${i}`,
        description: `Description ${i}`,
        created: '2026-01-01T00:00:00.000',
      }));

      const rawData = {
        indicator: '1.1.1.1',
        pulse_info: {
          count: 25,
          pulses: pulsesArray,
        },
      };

      const normalized = client.normalizeResponse(rawData as any, '1.1.1.1');
      expect(normalized.pulseCount).toBe(25);
      expect(normalized.pulses.length).toBe(10);
    });

    it('should handle missing or malformed fields safely without crashing', () => {
      const rawData = {};
      const normalized = client.normalizeResponse(rawData as any, '8.8.8.8');

      expect(normalized.status).toBe('SUCCESS');
      expect(normalized.indicator).toBe('8.8.8.8');
      expect(normalized.pulseCount).toBe(0);
      expect(normalized.pulses).toEqual([]);
      expect(normalized.tags).toEqual([]);
      expect(normalized.malware).toEqual([]);
      expect(normalized.threatActors).toEqual([]);
      expect(normalized.mitreTechniques).toEqual([]);
      expect(normalized.references).toEqual([]);
      expect(normalized.firstSeen).toBeNull();
      expect(normalized.lastSeen).toBeNull();
      expect(normalized.reputation).toBeNull();
    });

    it('should build correct empty result for error statuses', () => {
      const empty = client.buildEmptyResult('UNAUTHORIZED', 'Invalid OTX API key', '8.8.8.8');
      expect(empty.source).toBe('AlienVault OTX');
      expect(empty.status).toBe('UNAUTHORIZED');
      expect(empty.indicator).toBe('8.8.8.8');
      expect(empty.pulseCount).toBe(0);
      expect(empty.errorMessage).toBe('Invalid OTX API key');
    });
  });

  describe('Indicator Type Applicability', () => {
    it('should return NOT_APPLICABLE for CVE indicators without making network requests', async () => {
      const fetchSpy = vi.fn();
      vi.stubGlobal('fetch', fetchSpy);

      const res = await client.fetchIntelligence('CVE', 'CVE-2024-1234');
      expect(res.status).toBe('NOT_APPLICABLE');
      expect(res.errorMessage).toBe('AlienVault OTX is not applicable for CVE indicators');
      expect(fetchSpy).not.toHaveBeenCalled();

      vi.unstubAllGlobals();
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
            indicator: '8.8.8.8',
            pulse_info: { count: 0, pulses: [] },
          }),
        })
      );

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('SUCCESS');
      expect(res.indicator).toBe('8.8.8.8');
      expect(res.pulseCount).toBe(0);
    });

    it('should map HTTP 401 to UNAUTHORIZED', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 401 }));
      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAUTHORIZED');
    });

    it('should map HTTP 403 to FORBIDDEN', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 403 }));
      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('FORBIDDEN');
    });

    it('should map HTTP 404 to NOT_FOUND', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }));
      const res = await client.fetchIntelligence('DOMAIN', 'non-existent-domain-test-123.com');
      expect(res.status).toBe('NOT_FOUND');
    });

    it('should map HTTP 429 to RATE_LIMITED', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 429 }));
      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('RATE_LIMITED');
    });

    it('should map HTTP 500 to UNAVAILABLE', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }));
      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAVAILABLE');
    });

    it('should map timeout (AbortError) to TIMEOUT', async () => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockImplementation(
          () =>
            new Promise((_, reject) => {
              const err = new Error('The operation was aborted');
              err.name = 'AbortError';
              setTimeout(() => reject(err), 20);
            })
        )
      );

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('TIMEOUT');
    });

    it('should map network failure to UNAVAILABLE', async () => {
      vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Connection refused')));

      const res = await client.fetchIntelligence('IPv4', '8.8.8.8');
      expect(res.status).toBe('UNAVAILABLE');
    });
  });
});

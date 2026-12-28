import { describe, it, expect } from 'vitest';
import { calculateCombinedRiskScore, calculateOtxComponentScore } from '../../src/utils/riskScorer.js';
import { IVirusTotalNormalizedResult } from '../../src/integrations/virustotal/virustotal.types.js';
import { IAbuseIPDBNormalizedResult } from '../../src/integrations/abuseipdb/abuseipdb.types.js';
import { IOTXNormalizedResult } from '../../src/integrations/otx/otx.types.js';
import { INVDNormalizedResult } from '../../src/integrations/nvd/nvd.types.js';

describe('Combined Multi-Source Risk Scorer Unit Tests', () => {
  const createVT = (overrides: Partial<IVirusTotalNormalizedResult> = {}): IVirusTotalNormalizedResult => ({
    source: 'VirusTotal',
    status: 'SUCCESS',
    analyzedAt: new Date().toISOString(),
    detections: 0,
    total: 90,
    malicious: 0,
    suspicious: 0,
    harmless: 80,
    undetected: 10,
    reputation: 0,
    country: 'US',
    lastAnalysisDate: null,
    maliciousNames: [],
    categories: [],
    ...overrides,
  });

  const createAbuse = (overrides: Partial<IAbuseIPDBNormalizedResult> = {}): IAbuseIPDBNormalizedResult => ({
    source: 'AbuseIPDB',
    status: 'SUCCESS',
    analyzedAt: new Date().toISOString(),
    ipAddress: '1.1.1.1',
    abuseConfidenceScore: 0,
    totalReports: 0,
    numDistinctUsers: 0,
    lastReportedAt: null,
    countryCode: 'US',
    usageType: null,
    isp: 'Cloudflare',
    domain: 'cloudflare.com',
    isWhitelisted: false,
    categories: [],
    ...overrides,
  });

  const createOTX = (overrides: Partial<IOTXNormalizedResult> = {}): IOTXNormalizedResult => ({
    source: 'AlienVault OTX',
    status: 'SUCCESS',
    indicator: '1.1.1.1',
    pulseCount: 0,
    pulses: [],
    tags: [],
    malware: [],
    threatActors: [],
    mitreTechniques: [],
    references: [],
    firstSeen: null,
    lastSeen: null,
    reputation: null,
    analyzedAt: new Date().toISOString(),
    ...overrides,
  });

  const createNVD = (overrides: Partial<INVDNormalizedResult> = {}): INVDNormalizedResult => ({
    source: 'NIST NVD',
    status: 'SUCCESS',
    cveId: 'CVE-2024-3094',
    description: 'XZ Utils backdoor',
    publishedAt: new Date().toISOString(),
    lastModifiedAt: new Date().toISOString(),
    cvss: {
      version: '3.1',
      baseScore: 10.0,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    },
    cwes: ['CWE-506'],
    affectedProducts: [],
    references: [],
    analyzedAt: new Date().toISOString(),
    ...overrides,
  });

  describe('CVE Vulnerability Risk Calculation (NIST NVD)', () => {
    it('should map CVSS 10.0 score to 100 riskScore and CRITICAL riskLevel', () => {
      const nvd = createNVD({ cvss: { version: '3.1', baseScore: 10.0, severity: 'CRITICAL', vector: '' } });
      const score = calculateCombinedRiskScore(null, null, null, nvd);
      expect(score.riskScore).toBe(100);
      expect(score.riskLevel).toBe('CRITICAL');
    });

    it('should map CVSS 8.8 score to 88 riskScore and CRITICAL riskLevel', () => {
      const nvd = createNVD({ cvss: { version: '3.1', baseScore: 8.8, severity: 'HIGH', vector: '' } });
      const score = calculateCombinedRiskScore(null, null, null, nvd);
      expect(score.riskScore).toBe(88);
      expect(score.riskLevel).toBe('CRITICAL');
    });

    it('should map CVSS 5.4 score to 54 riskScore and HIGH riskLevel', () => {
      const nvd = createNVD({ cvss: { version: '3.1', baseScore: 5.4, severity: 'MEDIUM', vector: '' } });
      const score = calculateCombinedRiskScore(null, null, null, nvd);
      expect(score.riskScore).toBe(54);
      expect(score.riskLevel).toBe('HIGH');
    });

    it('should return UNKNOWN if NVD lookup status is not SUCCESS', () => {
      const nvd = createNVD({ status: 'NOT_FOUND', cvss: null });
      const score = calculateCombinedRiskScore(null, null, null, nvd);
      expect(score.riskScore).toBe(0);
      expect(score.riskLevel).toBe('UNKNOWN');
    });
  });

  describe('AlienVault OTX Component Calculation', () => {
    it('should return 0 points when status is not SUCCESS or pulseCount is 0', () => {
      const otxFailed = createOTX({ status: 'TIMEOUT', pulseCount: 5 });
      expect(calculateOtxComponentScore(otxFailed, 20)).toBe(0);

      const otxZero = createOTX({ pulseCount: 0 });
      expect(calculateOtxComponentScore(otxZero, 20)).toBe(0);
    });

    it('should add points for pulse presence, malware, threat actors, and MITRE techniques up to max points', () => {
      const otxHigh = createOTX({
        pulseCount: 5,
        malware: ['Mirai'],
        threatActors: ['APT29'],
        mitreTechniques: ['T1059'],
      });
      expect(calculateOtxComponentScore(otxHigh, 20)).toBe(20);
      expect(calculateOtxComponentScore(otxHigh, 30)).toBe(25);
    });
  });

  describe('Non-IP Indicator (AbuseIPDB NOT_APPLICABLE)', () => {
    it('should combine VirusTotal and AlienVault OTX evidence for non-IP indicators', () => {
      const vt = createVT({ malicious: 15, suspicious: 2, detections: 17, total: 90 });
      const abuse = createAbuse({ status: 'NOT_APPLICABLE' });
      const otx = createOTX({ pulseCount: 3, malware: ['Ransomware.LockBit'] });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBeGreaterThan(0);
      expect(['MEDIUM', 'HIGH', 'CRITICAL']).toContain(score.riskLevel);
    });
  });

  describe('IP Indicator 3-Way Multi-Source Risk Calculation', () => {
    it('should return LOW risk level (0 score) when all sources report zero threat', () => {
      const vt = createVT({ malicious: 0, suspicious: 0, detections: 0 });
      const abuse = createAbuse({ abuseConfidenceScore: 0, totalReports: 0 });
      const otx = createOTX({ pulseCount: 0 });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBe(0);
      expect(score.riskLevel).toBe('LOW');
    });

    it('should aggregate VT, AbuseIPDB, and OTX evidence', () => {
      const vt = createVT({ malicious: 30, suspicious: 5, detections: 35, total: 90 });
      const abuse = createAbuse({ abuseConfidenceScore: 80 });
      const otx = createOTX({ pulseCount: 6, threatActors: ['Lazarus'] });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBeGreaterThanOrEqual(60);
      expect(['HIGH', 'CRITICAL']).toContain(score.riskLevel);
    });

    it('should return CRITICAL for maximum malicious threat across all 3 sources', () => {
      const vt = createVT({ malicious: 80, suspicious: 5, detections: 85, total: 90 });
      const abuse = createAbuse({ abuseConfidenceScore: 100 });
      const otx = createOTX({ pulseCount: 20, malware: ['LockBit'], threatActors: ['APT28'] });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBeGreaterThanOrEqual(70);
      expect(score.riskLevel).toBe('CRITICAL');
    });
  });

  describe('Partial Source Failure Scenarios', () => {
    it('should compute score based on VT and OTX if AbuseIPDB is RATE_LIMITED', () => {
      const vt = createVT({ malicious: 20, detections: 20, total: 90 });
      const abuse = createAbuse({ status: 'RATE_LIMITED', abuseConfidenceScore: 0 });
      const otx = createOTX({ pulseCount: 4 });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBeGreaterThan(0);
      expect(['MEDIUM', 'HIGH']).toContain(score.riskLevel);
    });

    it('should return UNKNOWN if all 3 sources fail or are UNAVAILABLE', () => {
      const vt = createVT({ status: 'UNAVAILABLE', total: 0 });
      const abuse = createAbuse({ status: 'TIMEOUT' });
      const otx = createOTX({ status: 'RATE_LIMITED' });

      const score = calculateCombinedRiskScore(vt, abuse, otx);
      expect(score.riskScore).toBe(0);
      expect(score.riskLevel).toBe('UNKNOWN');
    });
  });
});

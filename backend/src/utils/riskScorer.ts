import { RiskLevel } from '../types/index.js';
import { IVirusTotalNormalizedResult } from '../integrations/virustotal/virustotal.types.js';
import { IAbuseIPDBNormalizedResult } from '../integrations/abuseipdb/abuseipdb.types.js';
import { IOTXNormalizedResult } from '../integrations/otx/otx.types.js';
import { INVDNormalizedResult } from '../integrations/nvd/nvd.types.js';

export interface IRiskCalculationResult {
  riskScore: number;
  riskLevel: RiskLevel;
}

/**
 * Calculates initial deterministic VirusTotal risk score and maps to RiskLevel.
 */
export function calculateVirusTotalRiskScore(
  vtResult?: IVirusTotalNormalizedResult | null
): IRiskCalculationResult {
  if (!vtResult || vtResult.status !== 'SUCCESS' || vtResult.total <= 0) {
    return {
      riskScore: 0,
      riskLevel: 'UNKNOWN',
    };
  }

  const { malicious, suspicious, total } = vtResult;

  if (malicious === 0 && suspicious === 0) {
    return {
      riskScore: 0,
      riskLevel: 'LOW',
    };
  }

  const weightedRatio = (malicious + suspicious * 0.5) / Math.max(1, total);
  const rawScore = Math.round(weightedRatio * 85 + Math.min(malicious, 10) * 1.5);
  const riskScore = Math.min(100, Math.max(1, rawScore));

  let riskLevel: RiskLevel = 'LOW';
  if (riskScore >= 70) {
    riskLevel = 'CRITICAL';
  } else if (riskScore >= 40) {
    riskLevel = 'HIGH';
  } else if (riskScore >= 20) {
    riskLevel = 'MEDIUM';
  } else {
    riskLevel = 'LOW';
  }

  return {
    riskScore,
    riskLevel,
  };
}

/**
 * Helper to map numerical risk score (0-100) to RiskLevel.
 */
export function mapScoreToRiskLevel(score: number, isClean: boolean = false): RiskLevel {
  if (score >= 70) return 'CRITICAL';
  if (score >= 40) return 'HIGH';
  if (score >= 20) return 'MEDIUM';
  if (score >= 1) return 'LOW';
  return isClean ? 'LOW' : 'UNKNOWN';
}

/**
 * Calculates OTX threat intelligence component score (0 - 20 points max for IPs, 0 - 30 max for non-IPs)
 */
export function calculateOtxComponentScore(
  otxResult?: IOTXNormalizedResult | null,
  maxPoints: number = 20
): number {
  if (!otxResult || otxResult.status !== 'SUCCESS' || otxResult.pulseCount <= 0) {
    return 0;
  }

  // Base pulse presence score: 2 points per pulse up to 10 points
  let score = Math.min(10, otxResult.pulseCount * 2);

  // Additional threat context evidence
  if (otxResult.malware && otxResult.malware.length > 0) {
    score += 5;
  }
  if (otxResult.threatActors && otxResult.threatActors.length > 0) {
    score += 5;
  }
  if (otxResult.mitreTechniques && otxResult.mitreTechniques.length > 0) {
    score += 5;
  }

  return Math.min(maxPoints, Math.max(0, score));
}

/**
 * Calculates combined multi-source risk score (0-100) and risk level
 * using VirusTotal, AbuseIPDB, AlienVault OTX, and NIST NVD evidence.
 */
export function calculateCombinedRiskScore(
  vtResult?: IVirusTotalNormalizedResult | null,
  abuseResult?: IAbuseIPDBNormalizedResult | null,
  otxResult?: IOTXNormalizedResult | null,
  nvdResult?: INVDNormalizedResult | null
): IRiskCalculationResult {
  // Case 0: CVE Indicator (NIST NVD is applicable)
  const isNvdApplicable = Boolean(nvdResult && nvdResult.status !== 'NOT_APPLICABLE');
  if (isNvdApplicable) {
    if (!nvdResult || nvdResult.status !== 'SUCCESS') {
      return {
        riskScore: 0,
        riskLevel: 'UNKNOWN',
      };
    }

    if (nvdResult.cvss && typeof nvdResult.cvss.baseScore === 'number') {
      const baseScore = nvdResult.cvss.baseScore;
      const riskScore = Math.min(100, Math.max(0, Math.round(baseScore * 10)));
      const isClean = baseScore === 0;

      return {
        riskScore,
        riskLevel: mapScoreToRiskLevel(riskScore, isClean),
      };
    }

    return {
      riskScore: 0,
      riskLevel: 'LOW',
    };
  }

  const isVtSuccess = Boolean(vtResult && vtResult.status === 'SUCCESS' && vtResult.total > 0);
  const isAbuseApplicable = Boolean(abuseResult && abuseResult.status !== 'NOT_APPLICABLE');
  const isAbuseSuccess = Boolean(abuseResult && abuseResult.status === 'SUCCESS');
  const isOtxApplicable = Boolean(otxResult && otxResult.status !== 'NOT_APPLICABLE');
  const isOtxSuccess = Boolean(otxResult && otxResult.status === 'SUCCESS');

  // Check if any source succeeded
  if (!isVtSuccess && !isAbuseSuccess && !isOtxSuccess) {
    return {
      riskScore: 0,
      riskLevel: 'UNKNOWN',
    };
  }

  // Case 1: IP Indicators (AbuseIPDB is applicable)
  if (isAbuseApplicable) {
    let vtPoints = 0;
    if (isVtSuccess && vtResult) {
      if (vtResult.malicious > 0 || vtResult.suspicious > 0) {
        const weightedRatio = (vtResult.malicious + vtResult.suspicious * 0.5) / Math.max(1, vtResult.total);
        const rawVt = weightedRatio * 40 + Math.min(vtResult.malicious, 10) * 1.0;
        vtPoints = Math.min(50, Math.max(1, Math.round(rawVt)));
      }
    }

    let abusePoints = 0;
    if (isAbuseSuccess && abuseResult) {
      abusePoints = Math.min(30, Math.round((abuseResult.abuseConfidenceScore / 100) * 30));
    }

    let otxPoints = 0;
    if (isOtxSuccess && otxResult) {
      otxPoints = calculateOtxComponentScore(otxResult, 20);
    }

    // Scale if one of the IP sources failed/unavailable
    let maxPossiblePoints = 0;
    if (isVtSuccess) maxPossiblePoints += 50;
    if (isAbuseSuccess) maxPossiblePoints += 30;
    if (isOtxSuccess) maxPossiblePoints += 20;

    let finalScore = vtPoints + abusePoints + otxPoints;
    if (maxPossiblePoints < 100 && maxPossiblePoints > 0) {
      finalScore = Math.round((finalScore / maxPossiblePoints) * 100);
    }

    const combinedScore = Math.min(100, Math.max(0, finalScore));
    const isClean =
      (!isVtSuccess || (vtResult?.malicious === 0 && vtResult?.suspicious === 0)) &&
      (!isAbuseSuccess || abuseResult?.abuseConfidenceScore === 0) &&
      (!isOtxSuccess || otxResult?.pulseCount === 0);

    return {
      riskScore: combinedScore,
      riskLevel: mapScoreToRiskLevel(combinedScore, isClean),
    };
  }

  // Case 2: Non-IP Indicators (AbuseIPDB is NOT_APPLICABLE: Domain, URL, Hashes)
  let vtPoints = 0;
  if (isVtSuccess && vtResult) {
    if (vtResult.malicious > 0 || vtResult.suspicious > 0) {
      const weightedRatio = (vtResult.malicious + vtResult.suspicious * 0.5) / Math.max(1, vtResult.total);
      const rawVt = weightedRatio * 60 + Math.min(vtResult.malicious, 10) * 1.0;
      vtPoints = Math.min(70, Math.max(1, Math.round(rawVt)));
    }
  }

  let otxPoints = 0;
  if (isOtxSuccess && otxResult) {
    otxPoints = calculateOtxComponentScore(otxResult, 30);
  }

  let maxPossiblePoints = 0;
  if (isVtSuccess) maxPossiblePoints += 70;
  if (isOtxSuccess) maxPossiblePoints += 30;

  let finalScore = vtPoints + otxPoints;
  if (maxPossiblePoints < 100 && maxPossiblePoints > 0) {
    finalScore = Math.round((finalScore / maxPossiblePoints) * 100);
  }

  const combinedScore = Math.min(100, Math.max(0, finalScore));
  const isClean =
    (!isVtSuccess || (vtResult?.malicious === 0 && vtResult?.suspicious === 0)) &&
    (!isOtxSuccess || otxResult?.pulseCount === 0);

  return {
    riskScore: combinedScore,
    riskLevel: mapScoreToRiskLevel(combinedScore, isClean),
  };
}

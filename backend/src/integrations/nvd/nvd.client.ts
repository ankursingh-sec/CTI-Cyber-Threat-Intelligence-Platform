import { IOCType } from '../../types/index.js';
import { env } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import {
  INVDNormalizedResult,
  NVDSourceStatus,
  INvdApiSuccessResponse,
  ICVSCalculatedData,
} from './nvd.types.js';

const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const DEFAULT_TIMEOUT_MS = 10000;

export class NVDClient {
  private apiKey: string;
  private timeoutMs: number;

  constructor(apiKey?: string, timeoutMs: number = DEFAULT_TIMEOUT_MS) {
    this.apiKey = (apiKey || process.env.NVD_API_KEY || env.NVD_API_KEY || '').trim();
    this.timeoutMs = timeoutMs;
  }

  /**
   * Helper to build empty normalized NIST NVD structure
   */
  public buildEmptyResult(
    status: NVDSourceStatus,
    errorMessage?: string,
    cveId: string | null = null
  ): INVDNormalizedResult {
    return {
      source: 'NIST NVD',
      status,
      cveId,
      description: null,
      publishedAt: null,
      lastModifiedAt: null,
      cvss: null,
      cwes: [],
      affectedProducts: [],
      references: [],
      analyzedAt: new Date().toISOString(),
      ...(errorMessage ? { errorMessage } : {}),
    };
  }

  /**
   * Executes GET request to NIST NVD API v2 with timeout and error mapping
   */
  public async fetchIntelligence(
    type: IOCType,
    normalizedValue: string
  ): Promise<INVDNormalizedResult> {
    // 1. Check if indicator type is applicable (CVE ONLY)
    if (type !== 'CVE') {
      return this.buildEmptyResult(
        'NOT_APPLICABLE',
        'NIST NVD is only applicable for CVE indicators'
      );
    }

    const targetUrl = `${NVD_BASE_URL}?cveId=${encodeURIComponent(normalizedValue)}`;
    const startTime = Date.now();

    logger.info(
      { type, indicator: normalizedValue },
      'Sending request to NIST NVD API'
    );

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };

    if (this.apiKey) {
      headers['apiKey'] = this.apiKey;
    }

    try {
      const response = await fetch(targetUrl, {
        method: 'GET',
        headers,
        signal: controller.signal,
      });

      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (!response.ok) {
        let errorStatus: NVDSourceStatus = 'ERROR';
        let msg = `NIST NVD API error (HTTP ${response.status})`;

        switch (response.status) {
          case 400:
            errorStatus = 'NOT_FOUND';
            msg = 'Invalid or non-existent CVE identifier';
            break;
          case 401:
            errorStatus = 'UNAUTHORIZED';
            msg = 'Invalid NIST NVD API key';
            break;
          case 403:
            errorStatus = 'FORBIDDEN';
            msg = 'Access forbidden by NIST NVD';
            break;
          case 404:
            errorStatus = 'NOT_FOUND';
            msg = 'CVE identifier not found in NIST NVD database';
            break;
          case 429:
            errorStatus = 'RATE_LIMITED';
            msg = 'NIST NVD API rate limit exceeded';
            break;
          default:
            if (response.status >= 500) {
              errorStatus = 'UNAVAILABLE';
              msg = 'NIST NVD service currently unavailable';
            }
            break;
        }

        logger.warn(
          { type, indicator: normalizedValue, statusCode: response.status, durationMs },
          `NIST NVD API request returned error status: ${errorStatus}`
        );

        return this.buildEmptyResult(errorStatus, msg, normalizedValue);
      }

      const rawData: INvdApiSuccessResponse = (await response.json()) as any;
      logger.info(
        { type, indicator: normalizedValue, durationMs },
        'NIST NVD API request completed successfully'
      );

      return this.normalizeResponse(rawData, normalizedValue);
    } catch (error: any) {
      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (error.name === 'AbortError') {
        logger.warn(
          { type, indicator: normalizedValue, durationMs },
          'NIST NVD API request timed out'
        );
        return this.buildEmptyResult(
          'TIMEOUT',
          'NIST NVD API request timed out',
          normalizedValue
        );
      }

      logger.error(
        { type, indicator: normalizedValue, error: error.message, durationMs },
        'Network failure when contacting NIST NVD API'
      );
      return this.buildEmptyResult(
        'UNAVAILABLE',
        `Network error: ${error.message}`,
        normalizedValue
      );
    }
  }

  /**
   * Helper to derive severity label from CVSS base score
   */
  public static deriveSeverityFromScore(score: number): string {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    if (score > 0.0) return 'LOW';
    return 'UNKNOWN';
  }

  /**
   * Converts raw NIST NVD API v2 response into clean normalized application structure
   */
  public normalizeResponse(
    rawData: INvdApiSuccessResponse,
    fallbackCveId?: string
  ): INVDNormalizedResult {
    if (!rawData || !rawData.vulnerabilities || rawData.vulnerabilities.length === 0) {
      return this.buildEmptyResult(
        'NOT_FOUND',
        'CVE identifier not found in NIST NVD database',
        fallbackCveId
      );
    }

    const cveObj = rawData.vulnerabilities[0]?.cve;
    if (!cveObj) {
      return this.buildEmptyResult(
        'NOT_FOUND',
        'CVE payload missing vulnerability details',
        fallbackCveId
      );
    }

    const cveId = cveObj.id || fallbackCveId || null;

    // Extract English description
    let description: string | null = null;
    if (Array.isArray(cveObj.descriptions)) {
      const enDesc = cveObj.descriptions.find((d) => d.lang === 'en') || cveObj.descriptions[0];
      if (enDesc && enDesc.value) {
        description = enDesc.value.trim();
      }
    }

    const publishedAt = cveObj.published ? new Date(cveObj.published).toISOString() : null;
    const lastModifiedAt = cveObj.lastModified ? new Date(cveObj.lastModified).toISOString() : null;

    // Extract CVSS metric (v3.1 -> v3.0 -> v2)
    let cvss: ICVSCalculatedData | null = null;
    const metrics = cveObj.metrics;
    if (metrics) {
      if (Array.isArray(metrics.cvssMetricV31) && metrics.cvssMetricV31.length > 0) {
        const item = metrics.cvssMetricV31[0];
        const data = item.cvssData;
        if (data && typeof data.baseScore === 'number') {
          const score = data.baseScore;
          const severity = data.baseSeverity || item.baseSeverity || NVDClient.deriveSeverityFromScore(score);
          cvss = {
            version: data.version || '3.1',
            baseScore: score,
            severity,
            vector: data.vectorString || '',
          };
        }
      } else if (Array.isArray(metrics.cvssMetricV30) && metrics.cvssMetricV30.length > 0) {
        const item = metrics.cvssMetricV30[0];
        const data = item.cvssData;
        if (data && typeof data.baseScore === 'number') {
          const score = data.baseScore;
          const severity = data.baseSeverity || item.baseSeverity || NVDClient.deriveSeverityFromScore(score);
          cvss = {
            version: data.version || '3.0',
            baseScore: score,
            severity,
            vector: data.vectorString || '',
          };
        }
      } else if (Array.isArray(metrics.cvssMetricV2) && metrics.cvssMetricV2.length > 0) {
        const item = metrics.cvssMetricV2[0];
        const data = item.cvssData;
        if (data && typeof data.baseScore === 'number') {
          const score = data.baseScore;
          const severity = item.baseSeverity || NVDClient.deriveSeverityFromScore(score);
          cvss = {
            version: data.version || '2.0',
            baseScore: score,
            severity,
            vector: data.vectorString || '',
          };
        }
      }
    }

    // Extract CWEs
    const cwesSet = new Set<string>();
    if (Array.isArray(cveObj.weaknesses)) {
      for (const w of cveObj.weaknesses) {
        if (Array.isArray(w.description)) {
          for (const d of w.description) {
            if (d && d.value && typeof d.value === 'string' && d.value.startsWith('CWE-')) {
              cwesSet.add(d.value.trim());
            }
          }
        }
      }
    }

    // Extract affected CPE product criteria strings (up to 10)
    const productsSet = new Set<string>();
    if (Array.isArray(cveObj.configurations)) {
      for (const config of cveObj.configurations) {
        if (Array.isArray(config.nodes)) {
          for (const node of config.nodes) {
            if (Array.isArray(node.cpeMatch)) {
              for (const match of node.cpeMatch) {
                if (match && match.criteria) {
                  productsSet.add(match.criteria);
                }
                if (productsSet.size >= 10) break;
              }
            }
            if (productsSet.size >= 10) break;
          }
        }
        if (productsSet.size >= 10) break;
      }
    }

    // Extract reference URLs (up to 10)
    const referencesSet = new Set<string>();
    if (Array.isArray(cveObj.references)) {
      for (const ref of cveObj.references) {
        if (ref && ref.url && typeof ref.url === 'string') {
          referencesSet.add(ref.url.trim());
        }
        if (referencesSet.size >= 10) break;
      }
    }

    return {
      source: 'NIST NVD',
      status: 'SUCCESS',
      cveId,
      description,
      publishedAt,
      lastModifiedAt,
      cvss,
      cwes: Array.from(cwesSet),
      affectedProducts: Array.from(productsSet),
      references: Array.from(referencesSet),
      analyzedAt: new Date().toISOString(),
    };
  }
}

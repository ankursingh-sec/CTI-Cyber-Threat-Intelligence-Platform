import { IOCType } from '../../types/index.js';
import { env } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import {
  IAbuseIPDBNormalizedResult,
  AbuseIPDBSourceStatus,
  IAbuseIPDPApiSuccessResponse,
} from './abuseipdb.types.js';

const ABUSEIPDB_BASE_URL = 'https://api.abuseipdb.com/api/v2/check';
const DEFAULT_TIMEOUT_MS = 10000;

export class AbuseIPDBClient {
  private apiKey: string;
  private timeoutMs: number;

  constructor(apiKey?: string, timeoutMs: number = DEFAULT_TIMEOUT_MS) {
    this.apiKey = (apiKey || process.env.ABUSEIPDB_API_KEY || env.ABUSEIPDB_API_KEY || '').trim();
    this.timeoutMs = timeoutMs;
  }

  /**
   * Helper to build empty normalized AbuseIPDB structure
   */
  public buildEmptyResult(
    status: AbuseIPDBSourceStatus,
    errorMessage?: string,
    ipAddress: string | null = null
  ): IAbuseIPDBNormalizedResult {
    return {
      source: 'AbuseIPDB',
      status,
      analyzedAt: new Date().toISOString(),
      ipAddress,
      abuseConfidenceScore: 0,
      totalReports: 0,
      numDistinctUsers: 0,
      lastReportedAt: null,
      countryCode: null,
      usageType: null,
      isp: null,
      domain: null,
      isWhitelisted: false,
      categories: [],
      ...(errorMessage ? { errorMessage } : {}),
    };
  }

  /**
   * Executes GET request to AbuseIPDB v2 check API with timeout and error mapping
   */
  public async fetchIntelligence(
    type: IOCType,
    normalizedValue: string
  ): Promise<IAbuseIPDBNormalizedResult> {
    // 1. Check if indicator type is applicable (IPv4 / IPv6 ONLY)
    if (type !== 'IPv4' && type !== 'IPv6') {
      return this.buildEmptyResult(
        'NOT_APPLICABLE',
        'AbuseIPDB is only applicable for IP indicators'
      );
    }

    // 2. Check if API key is configured
    if (!this.apiKey) {
      logger.warn(
        { type, normalizedValue },
        'AbuseIPDB API request skipped: ABUSEIPDB_API_KEY is not configured'
      );
      return this.buildEmptyResult(
        'UNAUTHORIZED',
        'AbuseIPDB API key is not configured',
        normalizedValue
      );
    }

    const targetUrl = `${ABUSEIPDB_BASE_URL}?ipAddress=${encodeURIComponent(
      normalizedValue
    )}&maxAgeInDays=90&verbose=true`;
    const startTime = Date.now();

    logger.info(
      { type, indicator: normalizedValue },
      'Sending request to AbuseIPDB API'
    );

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(targetUrl, {
        method: 'GET',
        headers: {
          Key: this.apiKey,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (!response.ok) {
        let errorStatus: AbuseIPDBSourceStatus = 'ERROR';
        let msg = `AbuseIPDB API error (HTTP ${response.status})`;

        switch (response.status) {
          case 401:
            errorStatus = 'UNAUTHORIZED';
            msg = 'Invalid AbuseIPDB API key';
            break;
          case 403:
            errorStatus = 'FORBIDDEN';
            msg = 'Access forbidden by AbuseIPDB';
            break;
          case 404:
            errorStatus = 'NOT_FOUND';
            msg = 'IP address not found in AbuseIPDB database';
            break;
          case 429:
            errorStatus = 'RATE_LIMITED';
            msg = 'AbuseIPDB API rate limit exceeded';
            break;
          default:
            if (response.status >= 500) {
              errorStatus = 'UNAVAILABLE';
              msg = 'AbuseIPDB service currently unavailable';
            }
            break;
        }

        logger.warn(
          { type, indicator: normalizedValue, statusCode: response.status, durationMs },
          `AbuseIPDB API request returned error status: ${errorStatus}`
        );

        return this.buildEmptyResult(errorStatus, msg, normalizedValue);
      }

      const rawData: IAbuseIPDPApiSuccessResponse = (await response.json()) as any;
      logger.info(
        { type, indicator: normalizedValue, durationMs },
        'AbuseIPDB API request completed successfully'
      );

      return this.normalizeResponse(rawData, normalizedValue);
    } catch (error: any) {
      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (error.name === 'AbortError') {
        logger.warn(
          { type, indicator: normalizedValue, durationMs },
          'AbuseIPDB API request timed out'
        );
        return this.buildEmptyResult(
          'TIMEOUT',
          'AbuseIPDB API request timed out',
          normalizedValue
        );
      }

      logger.error(
        { type, indicator: normalizedValue, error: error.message, durationMs },
        'Network failure when contacting AbuseIPDB API'
      );
      return this.buildEmptyResult(
        'UNAVAILABLE',
        `Network error: ${error.message}`,
        normalizedValue
      );
    }
  }

  /**
   * Converts raw AbuseIPDB v2 API response into clean normalized application structure
   */
  public normalizeResponse(
    rawData: IAbuseIPDPApiSuccessResponse,
    fallbackIp?: string
  ): IAbuseIPDBNormalizedResult {
    const data = rawData?.data;

    const ipAddress = data?.ipAddress || fallbackIp || null;
    const abuseConfidenceScore = data?.abuseConfidenceScore ?? 0;
    const totalReports = data?.totalReports ?? 0;
    const numDistinctUsers = data?.numDistinctUsers ?? 0;
    const lastReportedAt = data?.lastReportedAt || null;
    const countryCode = data?.countryCode || null;
    const usageType = data?.usageType || null;
    const isp = data?.isp || null;
    const domain = data?.domain || null;
    const isWhitelisted = Boolean(data?.isWhitelisted);

    // Extract unique category IDs reported
    const categorySet = new Set<number>();
    if (Array.isArray(data?.reports)) {
      for (const report of data.reports) {
        if (Array.isArray(report.categories)) {
          for (const catId of report.categories) {
            if (typeof catId === 'number') {
              categorySet.add(catId);
            }
          }
        }
      }
    }

    return {
      source: 'AbuseIPDB',
      status: 'SUCCESS',
      analyzedAt: new Date().toISOString(),
      ipAddress,
      abuseConfidenceScore,
      totalReports,
      numDistinctUsers,
      lastReportedAt,
      countryCode,
      usageType,
      isp,
      domain,
      isWhitelisted,
      categories: Array.from(categorySet),
    };
  }
}

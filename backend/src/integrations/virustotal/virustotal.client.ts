import { IOCType } from '../../types/index.js';
import { env } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import {
  IVirusTotalNormalizedResult,
  VTSourceStatus,
  IVtApiSuccessResponse,
} from './virustotal.types.js';

const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const DEFAULT_TIMEOUT_MS = 10000;

export class VirusTotalClient {
  private apiKey: string;
  private timeoutMs: number;

  constructor(apiKey?: string, timeoutMs: number = DEFAULT_TIMEOUT_MS) {
    this.apiKey = (apiKey || env.VIRUSTOTAL_API_KEY || '').trim();
    this.timeoutMs = timeoutMs;
  }

  /**
   * Encodes a URL to VirusTotal v3 URL Identifier (URL-safe base64 without '=' padding)
   */
  public static encodeUrlId(urlStr: string): string {
    return Buffer.from(urlStr)
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  }

  /**
   * Helper to build empty normalized VT structure
   */
  public buildEmptyResult(
    status: VTSourceStatus,
    errorMessage?: string
  ): IVirusTotalNormalizedResult {
    return {
      source: 'VirusTotal',
      status,
      analyzedAt: new Date().toISOString(),
      detections: 0,
      total: 0,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      reputation: 0,
      country: null,
      lastAnalysisDate: null,
      maliciousNames: [],
      categories: [],
      ...(errorMessage ? { errorMessage } : {}),
    };
  }

  /**
   * Executes GET request to VirusTotal API with timeout and error mapping
   */
  public async fetchIntelligence(
    type: IOCType,
    normalizedValue: string
  ): Promise<IVirusTotalNormalizedResult> {
    // 1. Check if type is applicable
    if (type === 'CVE') {
      return this.buildEmptyResult(
        'NOT_APPLICABLE',
        'VirusTotal not applicable for this IOC type'
      );
    }

    // 2. Check if API key is configured
    if (!this.apiKey) {
      logger.warn(
        { type, normalizedValue },
        'VirusTotal API request skipped: VIRUSTOTAL_API_KEY is not configured'
      );
      return this.buildEmptyResult(
        'UNAUTHORIZED',
        'VirusTotal API key is not configured'
      );
    }

    // 3. Resolve VT Endpoint path
    let endpointPath = '';
    switch (type) {
      case 'IPv4':
      case 'IPv6':
        endpointPath = `/ip_addresses/${encodeURIComponent(normalizedValue)}`;
        break;
      case 'DOMAIN':
        endpointPath = `/domains/${encodeURIComponent(normalizedValue)}`;
        break;
      case 'URL':
        endpointPath = `/urls/${VirusTotalClient.encodeUrlId(normalizedValue)}`;
        break;
      case 'MD5':
      case 'SHA1':
      case 'SHA256':
        endpointPath = `/files/${encodeURIComponent(normalizedValue)}`;
        break;
      default:
        return this.buildEmptyResult(
          'NOT_APPLICABLE',
          `VirusTotal not supported for type ${type}`
        );
    }

    const targetUrl = `${VT_BASE_URL}${endpointPath}`;
    const startTime = Date.now();

    logger.info(
      { type, indicator: normalizedValue, endpoint: endpointPath },
      'Sending request to VirusTotal API'
    );

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(targetUrl, {
        method: 'GET',
        headers: {
          'x-apikey': this.apiKey,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (!response.ok) {
        let errorStatus: VTSourceStatus = 'ERROR';
        let msg = `VirusTotal API error (HTTP ${response.status})`;

        switch (response.status) {
          case 401:
            errorStatus = 'UNAUTHORIZED';
            msg = 'Invalid VirusTotal API key';
            break;
          case 403:
            errorStatus = 'FORBIDDEN';
            msg = 'Access forbidden by VirusTotal';
            break;
          case 404:
            errorStatus = 'NOT_FOUND';
            msg = 'Indicator not found in VirusTotal database';
            break;
          case 429:
            errorStatus = 'RATE_LIMITED';
            msg = 'VirusTotal API rate limit exceeded';
            break;
          default:
            if (response.status >= 500) {
              errorStatus = 'UNAVAILABLE';
              msg = 'VirusTotal service currently unavailable';
            }
            break;
        }

        logger.warn(
          { type, indicator: normalizedValue, statusCode: response.status, durationMs },
          `VirusTotal API request returned error status: ${errorStatus}`
        );

        return this.buildEmptyResult(errorStatus, msg);
      }

      const rawData: IVtApiSuccessResponse = (await response.json()) as any;
      logger.info(
        { type, indicator: normalizedValue, durationMs },
        'VirusTotal API request completed successfully'
      );

      return this.normalizeResponse(rawData);
    } catch (error: any) {
      clearTimeout(timeoutId);
      const durationMs = Date.now() - startTime;

      if (error.name === 'AbortError') {
        logger.warn(
          { type, indicator: normalizedValue, durationMs },
          'VirusTotal API request timed out'
        );
        return this.buildEmptyResult('TIMEOUT', 'VirusTotal API request timed out');
      }

      logger.error(
        { type, indicator: normalizedValue, error: error.message, durationMs },
        'Network failure when contacting VirusTotal API'
      );
      return this.buildEmptyResult('UNAVAILABLE', `Network error: ${error.message}`);
    }
  }

  /**
   * Converts raw VirusTotal API v3 response into clean normalized application structure
   */
  public normalizeResponse(
    rawData: IVtApiSuccessResponse
  ): IVirusTotalNormalizedResult {
    const attr = rawData?.data?.attributes;
    const stats = attr?.last_analysis_stats || {};
    const results = attr?.last_analysis_results || {};

    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const harmless = stats.harmless || 0;
    const undetected = stats.undetected || 0;
    const timeoutCount = stats.timeout || 0;

    const detections = malicious + suspicious;
    const total = malicious + suspicious + harmless + undetected + timeoutCount;
    const reputation = attr?.reputation ?? 0;
    const country = attr?.country || null;

    let lastAnalysisDate: string | null = null;
    if (attr?.last_analysis_date && typeof attr.last_analysis_date === 'number') {
      lastAnalysisDate = new Date(attr.last_analysis_date * 1000).toISOString();
    }

    // Extract distinct malicious names reported by AV engines (up to 10)
    const maliciousNamesSet = new Set<string>();
    for (const engineRes of Object.values(results)) {
      if (engineRes?.category === 'malicious' && engineRes.result) {
        maliciousNamesSet.add(engineRes.result.trim());
      }
      if (maliciousNamesSet.size >= 10) break;
    }

    // Extract category names if available
    const categoriesSet = new Set<string>();
    if (attr?.categories && typeof attr.categories === 'object') {
      for (const catVal of Object.values(attr.categories)) {
        if (catVal && typeof catVal === 'string') {
          categoriesSet.add(catVal.trim());
        }
      }
    }

    return {
      source: 'VirusTotal',
      status: 'SUCCESS',
      analyzedAt: new Date().toISOString(),
      detections,
      total,
      malicious,
      suspicious,
      harmless,
      undetected,
      reputation,
      country,
      lastAnalysisDate,
      maliciousNames: Array.from(maliciousNamesSet),
      categories: Array.from(categoriesSet),
    };
  }
}

import { IOCType } from '../../types/index.js';
import { env } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import {
  IOTXNormalizedResult,
  OTXSourceStatus,
  IOtxApiGeneralResponse,
  IOTXPulseSummary,
} from './otx.types.js';

const OTX_BASE_URL = 'https://otx.alienvault.com/api/v1';
const DEFAULT_TIMEOUT_MS = 15000;
const MAX_PULSES_TO_STORE = 10;

function isPrivateOrReservedIP(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  return (
    /^10\./.test(clean) ||
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(clean) ||
    /^192\.168\./.test(clean) ||
    /^127\./.test(clean) ||
    /^169\.254\./.test(clean) ||
    /^0\./.test(clean) ||
    clean === '::1' ||
    clean.startsWith('fc') ||
    clean.startsWith('fd') ||
    clean.startsWith('fe80:')
  );
}

export class OTXClient {
  private apiKey: string;
  private timeoutMs: number;

  constructor(apiKey?: string, timeoutMs?: number) {
    this.apiKey = (apiKey || process.env.OTX_API_KEY || env.OTX_API_KEY || '').trim();
    this.timeoutMs = timeoutMs || env.OTX_TIMEOUT_MS || DEFAULT_TIMEOUT_MS;
  }

  /**
   * Helper to build empty normalized AlienVault OTX structure
   */
  public buildEmptyResult(
    status: OTXSourceStatus,
    errorMessage?: string,
    indicator: string | null = null
  ): IOTXNormalizedResult {
    return {
      source: 'AlienVault OTX',
      status,
      indicator,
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
      ...(errorMessage ? { errorMessage } : {}),
    };
  }

  /**
   * Executes GET request to AlienVault OTX API v1 with timeout, retries, and error mapping
   */
  public async fetchIntelligence(
    type: IOCType,
    normalizedValue: string
  ): Promise<IOTXNormalizedResult> {
    // 1. Check if indicator type is applicable (CVE and private IPs are NOT supported by OTX)
    if (type === 'CVE') {
      return this.buildEmptyResult(
        'NOT_APPLICABLE',
        'AlienVault OTX is not applicable for CVE indicators'
      );
    }

    if ((type === 'IPv4' || type === 'IPv6') && isPrivateOrReservedIP(normalizedValue)) {
      return this.buildEmptyResult(
        'NOT_APPLICABLE',
        'AlienVault OTX only tracks public routable IP addresses (private/reserved IP skipped)',
        normalizedValue
      );
    }

    // 2. Check if API key is configured
    if (!this.apiKey) {
      logger.warn(
        { type, normalizedValue },
        'AlienVault OTX API request skipped: OTX_API_KEY is not configured'
      );
      return this.buildEmptyResult(
        'UNAUTHORIZED',
        'OTX API key is not configured',
        normalizedValue
      );
    }

    // 3. Resolve OTX Endpoint path based on IOC type
    let endpointPath = '';
    switch (type) {
      case 'IPv4':
        endpointPath = `/indicators/IPv4/${encodeURIComponent(normalizedValue)}/general`;
        break;
      case 'IPv6':
        endpointPath = `/indicators/IPv6/${encodeURIComponent(normalizedValue)}/general`;
        break;
      case 'DOMAIN':
        endpointPath = `/indicators/domain/${encodeURIComponent(normalizedValue)}/general`;
        break;
      case 'URL':
        endpointPath = `/indicators/url/${encodeURIComponent(normalizedValue)}/general`;
        break;
      case 'MD5':
      case 'SHA1':
      case 'SHA256':
        endpointPath = `/indicators/file/${encodeURIComponent(normalizedValue)}/general`;
        break;
      default:
        return this.buildEmptyResult(
          'NOT_APPLICABLE',
          `AlienVault OTX not supported for type ${type}`,
          normalizedValue
        );
    }

    const targetUrl = `${OTX_BASE_URL}${endpointPath}`;
    const startTime = Date.now();
    const maxAttempts = 2;
    let lastResult: IOTXNormalizedResult | null = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      logger.info(
        { type, indicator: normalizedValue, endpoint: endpointPath, attempt },
        `Sending request to AlienVault OTX API (Attempt ${attempt}/${maxAttempts})`
      );

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const response = await fetch(targetUrl, {
          method: 'GET',
          headers: {
            'X-OTX-API-KEY': this.apiKey,
            Accept: 'application/json',
          },
          signal: controller.signal,
        });

        clearTimeout(timeoutId);
        const durationMs = Date.now() - startTime;

        if (!response.ok) {
          let errorStatus: OTXSourceStatus = 'ERROR';
          let msg = `AlienVault OTX API error (HTTP ${response.status})`;

          switch (response.status) {
            case 401:
              errorStatus = 'UNAUTHORIZED';
              msg = 'Invalid AlienVault OTX API key';
              break;
            case 403:
              errorStatus = 'FORBIDDEN';
              msg = 'Access forbidden by AlienVault OTX';
              break;
            case 404:
              errorStatus = 'NOT_FOUND';
              msg = 'Indicator not found in AlienVault OTX database';
              break;
            case 429:
              errorStatus = 'RATE_LIMITED';
              msg = 'AlienVault OTX API rate limit exceeded';
              break;
            default:
              if (response.status >= 500) {
                errorStatus = 'UNAVAILABLE';
                msg = 'AlienVault OTX service currently unavailable';
              }
              break;
          }

          logger.warn(
            { type, indicator: normalizedValue, statusCode: response.status, durationMs, attempt },
            `AlienVault OTX API request returned error status: ${errorStatus}`
          );

          lastResult = this.buildEmptyResult(errorStatus, msg, normalizedValue);

          if ((response.status === 429 || response.status >= 500) && attempt < maxAttempts) {
            await new Promise((resolve) => setTimeout(resolve, 1500));
            continue;
          }

          return lastResult;
        }

        const rawData: IOtxApiGeneralResponse = (await response.json()) as any;
        logger.info(
          { type, indicator: normalizedValue, durationMs },
          'AlienVault OTX API request completed successfully'
        );

        return this.normalizeResponse(rawData, normalizedValue);
      } catch (error: any) {
        clearTimeout(timeoutId);
        const durationMs = Date.now() - startTime;

        if (error.name === 'AbortError') {
          logger.warn(
            { type, indicator: normalizedValue, durationMs, attempt },
            'AlienVault OTX API request timed out'
          );
          lastResult = this.buildEmptyResult(
            'TIMEOUT',
            'AlienVault OTX API request timed out',
            normalizedValue
          );
          if (attempt < maxAttempts) {
            await new Promise((resolve) => setTimeout(resolve, 1500));
            continue;
          }
          return lastResult;
        }

        logger.error(
          { type, indicator: normalizedValue, error: error.message, durationMs },
          'Network failure when contacting AlienVault OTX API'
        );
        lastResult = this.buildEmptyResult(
          'UNAVAILABLE',
          `Network error: ${error.message}`,
          normalizedValue
        );
        if (attempt < maxAttempts) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          continue;
        }
        return lastResult;
      }
    }

    return lastResult || this.buildEmptyResult('UNAVAILABLE', 'AlienVault OTX fetch failed', normalizedValue);
  }

  /**
   * Converts raw AlienVault OTX general API response into clean normalized application structure
   */
  public normalizeResponse(
    rawData: IOtxApiGeneralResponse,
    fallbackIndicator?: string
  ): IOTXNormalizedResult {
    const indicator = rawData?.indicator || fallbackIndicator || null;
    const pulseCount = rawData?.pulse_info?.count ?? rawData?.pulse_info?.pulses?.length ?? 0;
    const rawPulses = rawData?.pulse_info?.pulses || [];

    const pulsesSummaryList: IOTXPulseSummary[] = [];
    const tagsSet = new Set<string>();
    const malwareSet = new Set<string>();
    const threatActorsSet = new Set<string>();
    const mitreTechniquesSet = new Set<string>();
    const referencesSet = new Set<string>();

    let earliestCreated: Date | null = null;
    let latestModified: Date | null = null;

    // Process pulses up to MAX_PULSES_TO_STORE to avoid oversized JSON in DB
    for (let i = 0; i < rawPulses.length; i++) {
      const p = rawPulses[i];

      // Extract timestamps
      if (p.created) {
        const d = new Date(p.created);
        if (!isNaN(d.getTime())) {
          if (!earliestCreated || d < earliestCreated) earliestCreated = d;
          if (!latestModified || d > latestModified) latestModified = d;
        }
      }
      if (p.modified) {
        const d = new Date(p.modified);
        if (!isNaN(d.getTime())) {
          if (!latestModified || d > latestModified) latestModified = d;
        }
      }

      // Extract pulse tags
      const pulseTags: string[] = [];
      if (Array.isArray(p.tags)) {
        for (const t of p.tags) {
          if (typeof t === 'string' && t.trim()) {
            const cleanTag = t.trim();
            pulseTags.push(cleanTag);
            tagsSet.add(cleanTag);
          }
        }
      }

      // Extract references
      const pulseRefs: string[] = [];
      if (Array.isArray(p.references)) {
        for (const ref of p.references) {
          if (typeof ref === 'string' && ref.trim()) {
            const cleanRef = ref.trim();
            pulseRefs.push(cleanRef);
            referencesSet.add(cleanRef);
          }
        }
      }

      // Extract malware families
      if (Array.isArray(p.malware_families)) {
        for (const mf of p.malware_families) {
          if (typeof mf === 'string' && mf.trim()) {
            malwareSet.add(mf.trim());
          } else if (mf && typeof mf === 'object' && typeof mf.name === 'string' && mf.name.trim()) {
            malwareSet.add(mf.name.trim());
          }
        }
      }

      // Extract adversary / threat actor
      if (typeof p.adversary === 'string' && p.adversary.trim()) {
        threatActorsSet.add(p.adversary.trim());
      }

      // Extract ATT&CK / MITRE techniques
      if (Array.isArray(p.attack_ids)) {
        for (const att of p.attack_ids) {
          if (typeof att === 'string' && att.trim()) {
            mitreTechniquesSet.add(att.trim());
          } else if (att && typeof att === 'object') {
            if (typeof att.id === 'string' && att.id.trim()) {
              mitreTechniquesSet.add(att.id.trim());
            } else if (typeof att.name === 'string' && att.name.trim()) {
              mitreTechniquesSet.add(att.name.trim());
            }
          }
        }
      }

      // Only add up to MAX_PULSES_TO_STORE to the pulses array
      if (pulsesSummaryList.length < MAX_PULSES_TO_STORE) {
        pulsesSummaryList.push({
          id: p.id || '',
          name: p.name || 'Unnamed Pulse',
          description: p.description ? p.description.substring(0, 200).trim() : null,
          created: p.created || null,
          modified: p.modified || null,
          author: p.author_name || p.author?.username || null,
          tags: pulseTags,
          references: pulseRefs.slice(0, 5),
        });
      }
    }

    const reputation = typeof rawData.reputation === 'number' ? rawData.reputation : null;

    return {
      source: 'AlienVault OTX',
      status: 'SUCCESS',
      indicator,
      pulseCount,
      pulses: pulsesSummaryList,
      tags: Array.from(tagsSet),
      malware: Array.from(malwareSet),
      threatActors: Array.from(threatActorsSet),
      mitreTechniques: Array.from(mitreTechniquesSet),
      references: Array.from(referencesSet).slice(0, 15),
      firstSeen: earliestCreated ? earliestCreated.toISOString() : null,
      lastSeen: latestModified ? latestModified.toISOString() : null,
      reputation,
      analyzedAt: new Date().toISOString(),
    };
  }
}

import net from 'node:net';
import { IIOCDetectionResult, IOCType } from '../types/index.js';
import { AppError } from './apiResponse.js';

// Hex hash patterns
const MD5_REGEX = /^[a-fA-F0-9]{32}$/;
const SHA1_REGEX = /^[a-fA-F0-9]{40}$/;
const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;

// CVE pattern: CVE-YYYY-NNNN+
const CVE_REGEX = /^CVE-\d{4}-\d{4,7}$/i;

// Domain pattern: standard FQDN
const DOMAIN_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

/**
 * Refangs common defanged security indicators (e.g. hxxp:// -> http://, example[.]com -> example.com)
 */
export function refangIOC(input: string): string {
  let cleaned = input.trim();

  // Fix defanged protocols
  cleaned = cleaned.replace(/^hxxps?:\/\//i, (match) =>
    match.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'
  );
  cleaned = cleaned.replace(/^fxps?:\/\//i, 'ftp://');

  // Fix defanged brackets in domains/IPs/URLs: [.] -> .  (.) -> .
  cleaned = cleaned.replace(/\[\.\]|\(\.\)/g, '.');
  cleaned = cleaned.replace(/\[:\]|\(:\)/g, ':');
  cleaned = cleaned.replace(/\[at\]|\(at\)/gi, '@');

  return cleaned;
}

/**
 * Detects the IOC type and returns normalized value and detected type.
 * Detection order:
 * 1. CVE
 * 2. URL
 * 3. IPv4
 * 4. IPv6
 * 5. MD5
 * 6. SHA1
 * 7. SHA256
 * 8. DOMAIN
 *
 * Returns null if input is not a recognized valid IOC format.
 */
export function detectIOC(input: string): IIOCDetectionResult | null {
  if (!input || typeof input !== 'string') {
    return null;
  }

  const raw = refangIOC(input);
  if (!raw) return null;

  // 1. CVE Detection
  if (CVE_REGEX.test(raw)) {
    const parts = raw.toUpperCase().split('-');
    const normalizedValue = `CVE-${parts[1]}-${parts[2]}`;
    return {
      value: input.trim(),
      type: 'CVE',
      normalizedValue,
    };
  }

  // 2. URL Detection (Must start with explicit protocol scheme)
  const hasUrlScheme = /^(https?|ftp):\/\//i.test(raw);
  if (hasUrlScheme) {
    try {
      const parsedUrl = new URL(raw);
      return {
        value: input.trim(),
        type: 'URL',
        normalizedValue: parsedUrl.href,
      };
    } catch {
      // Invalid URL format
      return null;
    }
  }

  // 3. IPv4 Detection (Using Node.js standard networking utility)
  if (net.isIPv4(raw)) {
    return {
      value: input.trim(),
      type: 'IPv4',
      normalizedValue: raw,
    };
  }

  // 4. IPv6 Detection (Using Node.js standard networking utility)
  if (net.isIPv6(raw)) {
    return {
      value: input.trim(),
      type: 'IPv6',
      normalizedValue: raw.toLowerCase(),
    };
  }

  // 5. MD5 Detection (32 hex characters)
  if (MD5_REGEX.test(raw)) {
    return {
      value: input.trim(),
      type: 'MD5',
      normalizedValue: raw.toLowerCase(),
    };
  }

  // 6. SHA1 Detection (40 hex characters)
  if (SHA1_REGEX.test(raw)) {
    return {
      value: input.trim(),
      type: 'SHA1',
      normalizedValue: raw.toLowerCase(),
    };
  }

  // 7. SHA256 Detection (64 hex characters)
  if (SHA256_REGEX.test(raw)) {
    return {
      value: input.trim(),
      type: 'SHA256',
      normalizedValue: raw.toLowerCase(),
    };
  }

  // 8. DOMAIN Detection
  if (DOMAIN_REGEX.test(raw) && !net.isIPv4(raw) && !net.isIPv6(raw)) {
    return {
      value: input.trim(),
      type: 'DOMAIN',
      normalizedValue: raw.toLowerCase().replace(/\/+$/, ''),
    };
  }

  return null;
}

/**
 * Detects IOC or throws an INVALID_IOC AppError if unidentified.
 */
export function detectAndNormalizeIOC(input: string): IIOCDetectionResult {
  const result = detectIOC(input);
  if (!result) {
    throw new AppError(
      'Unable to identify the supplied indicator',
      400,
      'INVALID_IOC'
    );
  }
  return result;
}

import { logger } from './logger.js';

export interface IIPLocationResult {
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  source: string;
}

function isPrivateIP(ip: string): boolean {
  if (!ip) return false;
  const clean = ip.trim();
  return (
    /^10\./.test(clean) ||
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(clean) ||
    /^192\.168\./.test(clean) ||
    /^127\./.test(clean) ||
    /^169\.254\./.test(clean) ||
    clean === '::1' ||
    clean === 'localhost'
  );
}

/**
 * Resolves IP geolocation (Country, City, Region, ISP, Lat/Lon) for IPv4/IPv6 indicators.
 * Combines AbuseIPDB/VirusTotal telemetry with lightweight IP-API lookup.
 */
export async function resolveIPLocation(
  ipAddress: string,
  vtData?: any,
  abuseData?: any
): Promise<IIPLocationResult> {
  if (isPrivateIP(ipAddress)) {
    return {
      country: 'Private Network (RFC 1918)',
      countryCode: 'PRIVATE',
      region: 'Local Subnet',
      city: 'Internal LAN',
      latitude: null,
      longitude: null,
      isp: 'Internal Network',
      org: 'Local Area Network',
      asn: 'RFC1918',
      source: 'Private Network Range (RFC 1918)',
    };
  }

  const countryCode = abuseData?.countryCode || vtData?.country || null;
  const isp = abuseData?.isp || null;

  // Attempt lightweight HTTPS geolocation lookup via ipwho.is with 3s timeout
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);

    const response = await fetch(`https://ipwho.is/${encodeURIComponent(ipAddress)}`, {
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (response.ok) {
      const data: any = await response.json();
      if (data && data.success === true) {
        const resolvedIsp = data.connection?.isp || isp || null;
        const resolvedOrg = data.connection?.org || null;
        const resolvedAsn = data.connection?.asn ? `AS${data.connection.asn}` : null;
        logger.info({ ipAddress, country: data.country, city: data.city, isp: resolvedIsp }, 'IP geolocation resolved successfully via ipwho.is');
        return {
          country: data.country || countryCode || null,
          countryCode: data.country_code || countryCode || null,
          region: data.region || null,
          city: data.city || null,
          latitude: typeof data.latitude === 'number' ? data.latitude : null,
          longitude: typeof data.longitude === 'number' ? data.longitude : null,
          isp: resolvedIsp,
          org: resolvedOrg,
          asn: resolvedAsn,
          source: 'ipwho.is / CTI Geo Engine',
        };
      }
    }
  } catch (err: any) {
    logger.debug({ ipAddress, error: err.message }, 'HTTPS geolocation fetch fallback activated');
  }

  // Fallback to AbuseIPDB / VirusTotal normalized country code
  let countryName = countryCode;
  if (countryCode && countryCode.length === 2) {
    try {
      const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
      countryName = regionNames.of(countryCode.toUpperCase()) || countryCode;
    } catch {
      countryName = countryCode;
    }
  }

  return {
    country: countryName || null,
    countryCode: countryCode || null,
    region: null,
    city: null,
    latitude: null,
    longitude: null,
    isp: isp || null,
    org: null,
    asn: null,
    source: 'AbuseIPDB / VirusTotal Baseline',
  };
}

import { IOCType } from '../../types/index.js';
import { AbuseIPDBClient } from './abuseipdb.client.js';
import { IAbuseIPDBNormalizedResult } from './abuseipdb.types.js';

/**
 * Service function to retrieve normalized AbuseIPDB intelligence for an indicator
 */
export async function fetchAbuseIPDBIntelligence(
  type: IOCType,
  normalizedValue: string,
  client?: AbuseIPDBClient
): Promise<IAbuseIPDBNormalizedResult> {
  const abuseClient = client || new AbuseIPDBClient();
  return abuseClient.fetchIntelligence(type, normalizedValue);
}

import { IOCType } from '../../types/index.js';
import { NVDClient } from './nvd.client.js';
import { INVDNormalizedResult } from './nvd.types.js';

/**
 * Service function to retrieve normalized NIST NVD intelligence for an indicator
 */
export async function fetchNVDIntelligence(
  type: IOCType,
  normalizedValue: string,
  client?: NVDClient
): Promise<INVDNormalizedResult> {
  const nvdClient = client || new NVDClient();
  return nvdClient.fetchIntelligence(type, normalizedValue);
}

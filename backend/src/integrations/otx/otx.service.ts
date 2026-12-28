import { IOCType } from '../../types/index.js';
import { OTXClient } from './otx.client.js';
import { IOTXNormalizedResult } from './otx.types.js';

/**
 * Service function to retrieve normalized AlienVault OTX intelligence for an indicator
 */
export async function fetchOTXIntelligence(
  type: IOCType,
  normalizedValue: string,
  client?: OTXClient
): Promise<IOTXNormalizedResult> {
  const otxClient = client || new OTXClient();
  return otxClient.fetchIntelligence(type, normalizedValue);
}

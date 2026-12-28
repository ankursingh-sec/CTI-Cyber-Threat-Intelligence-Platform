import { IOCType } from '../../types/index.js';
import { VirusTotalClient } from './virustotal.client.js';
import { IVirusTotalNormalizedResult } from './virustotal.types.js';

/**
 * Service function to retrieve normalized VirusTotal intelligence for an indicator
 */
export async function fetchVirusTotalIntelligence(
  type: IOCType,
  normalizedValue: string,
  client?: VirusTotalClient
): Promise<IVirusTotalNormalizedResult> {
  const vtClient = client || new VirusTotalClient();
  return vtClient.fetchIntelligence(type, normalizedValue);
}

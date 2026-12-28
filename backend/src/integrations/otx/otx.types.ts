export type OTXSourceStatus =
  | 'SUCCESS'
  | 'NOT_FOUND'
  | 'NOT_APPLICABLE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'ERROR';

export interface IOTXPulseSummary {
  id: string;
  name: string;
  description: string | null;
  created: string | null;
  modified: string | null;
  author: string | null;
  tags: string[];
  references: string[];
}

export interface IOTXNormalizedResult {
  source: 'AlienVault OTX';
  status: OTXSourceStatus;
  indicator: string | null;
  pulseCount: number;
  pulses: IOTXPulseSummary[];
  tags: string[];
  malware: string[];
  threatActors: string[];
  mitreTechniques: string[];
  references: string[];
  firstSeen: string | null;
  lastSeen: string | null;
  reputation: number | null;
  analyzedAt: string;
  errorMessage?: string;
}

export interface IOtxApiGeneralResponse {
  indicator?: string;
  type?: string;
  type_title?: string;
  reputation?: number | null;
  false_positive?: boolean | null;
  sections?: string[];
  pulse_info?: {
    count?: number;
    pulses?: Array<{
      id?: string;
      name?: string;
      description?: string;
      author_name?: string;
      author?: { username?: string };
      created?: string;
      modified?: string;
      tags?: string[];
      references?: string[];
      adversary?: string;
      malware_families?: Array<string | { name?: string }>;
      attack_ids?: Array<string | { id?: string; name?: string }>;
    }>;
  };
}

export type NVDSourceStatus =
  | 'SUCCESS'
  | 'NOT_FOUND'
  | 'NOT_APPLICABLE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'ERROR';

export interface ICVSCalculatedData {
  version: string;
  baseScore: number;
  severity: string;
  vector: string;
}

export interface INVDNormalizedResult {
  source: 'NIST NVD';
  status: NVDSourceStatus;
  cveId: string | null;
  description: string | null;
  publishedAt: string | null;
  lastModifiedAt: string | null;
  cvss: ICVSCalculatedData | null;
  cwes: string[];
  affectedProducts: string[];
  references: string[];
  analyzedAt: string;
  errorMessage?: string;
}

export interface INvdApiSuccessResponse {
  resultsPerPage?: number;
  startIndex?: number;
  totalResults?: number;
  format?: string;
  version?: string;
  timestamp?: string;
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      sourceIdentifier?: string;
      published?: string;
      lastModified?: string;
      vulnStatus?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: {
        cvssMetricV31?: Array<{
          source?: string;
          type?: string;
          cvssData?: {
            version?: string;
            vectorString?: string;
            baseScore?: number;
            baseSeverity?: string;
          };
          baseSeverity?: string;
          exploitabilityScore?: number;
          impactScore?: number;
        }>;
        cvssMetricV30?: Array<{
          cvssData?: {
            version?: string;
            vectorString?: string;
            baseScore?: number;
            baseSeverity?: string;
          };
          baseSeverity?: string;
        }>;
        cvssMetricV2?: Array<{
          cvssData?: {
            version?: string;
            vectorString?: string;
            baseScore?: number;
          };
          baseSeverity?: string;
        }>;
      };
      weaknesses?: Array<{
        source?: string;
        type?: string;
        description?: Array<{ lang?: string; value?: string }>;
      }>;
      configurations?: Array<{
        nodes?: Array<{
          operator?: string;
          negate?: boolean;
          cpeMatch?: Array<{
            vulnerable?: boolean;
            criteria?: string;
            matchCriteriaId?: string;
          }>;
        }>;
      }>;
      references?: Array<{
        url?: string;
        source?: string;
        tags?: string[];
      }>;
    };
  }>;
}

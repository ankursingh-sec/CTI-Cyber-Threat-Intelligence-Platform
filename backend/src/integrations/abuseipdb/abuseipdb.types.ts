export type AbuseIPDBSourceStatus =
  | 'SUCCESS'
  | 'NOT_FOUND'
  | 'NOT_APPLICABLE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'ERROR';

export interface IAbuseIPDBNormalizedResult {
  source: 'AbuseIPDB';
  status: AbuseIPDBSourceStatus;
  analyzedAt: string;
  ipAddress: string | null;
  abuseConfidenceScore: number;
  totalReports: number;
  numDistinctUsers: number;
  lastReportedAt: string | null;
  countryCode: string | null;
  usageType: string | null;
  isp: string | null;
  domain: string | null;
  isWhitelisted: boolean;
  categories: number[];
  errorMessage?: string;
}

export interface IAbuseIPDPApiSuccessResponse {
  data?: {
    ipAddress?: string;
    isPublic?: boolean;
    ipVersion?: number;
    isWhitelisted?: boolean | null;
    abuseConfidenceScore?: number;
    countryCode?: string | null;
    usageType?: string | null;
    isp?: string | null;
    domain?: string | null;
    hostnames?: string[];
    isTor?: boolean;
    totalReports?: number;
    numDistinctUsers?: number;
    lastReportedAt?: string | null;
    reports?: Array<{
      reportedAt?: string;
      comment?: string;
      categories?: number[];
      reporterId?: number;
      reporterCountryCode?: string;
      reporterCountryName?: string;
    }>;
  };
}

export interface IAbuseIPDPApiErrorResponse {
  errors?: Array<{
    detail?: string;
    status?: number;
    title?: string;
  }>;
}

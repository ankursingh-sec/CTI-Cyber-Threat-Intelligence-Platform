export type VTSourceStatus =
  | 'SUCCESS'
  | 'NOT_FOUND'
  | 'NOT_APPLICABLE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'ERROR';

export interface IVirusTotalNormalizedResult {
  source: 'VirusTotal';
  status: VTSourceStatus;
  analyzedAt: string;
  detections: number;
  total: number;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation: number;
  country: string | null;
  lastAnalysisDate: string | null;
  maliciousNames: string[];
  categories: string[];
  errorMessage?: string;
}

export interface IVtApiErrorResponse {
  error?: {
    code?: string;
    message?: string;
  };
}

export interface IVtApiSuccessResponse {
  data?: {
    id?: string;
    type?: string;
    attributes?: {
      last_analysis_stats?: {
        malicious?: number;
        suspicious?: number;
        harmless?: number;
        undetected?: number;
        timeout?: number;
      };
      last_analysis_results?: Record<
        string,
        {
          category?: string;
          engine_name?: string;
          result?: string | null;
          method?: string;
        }
      >;
      reputation?: number;
      country?: string;
      last_analysis_date?: number;
      categories?: Record<string, string>;
      meaningful_name?: string;
      total_votes?: {
        harmless?: number;
        malicious?: number;
      };
    };
  };
}

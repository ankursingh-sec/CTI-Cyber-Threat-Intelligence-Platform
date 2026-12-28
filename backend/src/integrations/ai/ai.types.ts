export type AIConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';
export type AIRecommendationPriority = 'HIGH' | 'MEDIUM' | 'LOW';

export interface IAIEvidenceContext {
  indicator: {
    value: string;
    type: string;
    riskScore: number;
    riskLevel: string;
  };
  virusTotal?: {
    status: string;
    detections?: number;
    total?: number;
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    reputation?: number;
    maliciousNames?: string[];
    categories?: string[];
    errorMessage?: string;
  };
  abuseIPDB?: {
    status: string;
    score?: number;
    totalReports?: number;
    distinctUsers?: number;
    isp?: string;
    country?: string;
    errorMessage?: string;
  };
  otx?: {
    status: string;
    pulsesCount?: number;
    sightings?: number;
    malware?: string[];
    threatActors?: string[];
    mitreTechniques?: string[];
    tags?: string[];
    errorMessage?: string;
  };
  nvd?: {
    status: string;
    cveId?: string;
    cvssScore?: number;
    severity?: string;
    cwes?: string[];
    affectedProducts?: string[];
    description?: string;
    errorMessage?: string;
  };
  mitre?: {
    status: string;
    techniques?: Array<{ id: string; name: string; tactic?: string }>;
    software?: Array<{ id: string; name: string; type?: string }>;
    groups?: Array<{ id: string; name: string; aliases?: string[] }>;
    errorMessage?: string;
  };
}

export interface IAIRecommendation {
  priority: AIRecommendationPriority;
  action: string;
  reason: string;
}

export interface IAISourceContribution {
  source: string;
  status: string;
  summary: string;
}

export interface IAIExplanation {
  riskAnalysis: string;
  sourceContributions: IAISourceContribution[];
  mitreContext?: string;
  missingOrConflictingEvidence?: string;
}

export interface IAIAnalysisResult {
  summary: string;
  threatSummary?: string;
  keyFindings: string[];
  confidence: AIConfidenceLevel;
  limitations: string[];
  explanation: IAIExplanation;
  recommendations: IAIRecommendation[];
  generatedAt: string;
  model: string;
  provider: string;
}

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'CLEAN' | 'UNKNOWN';

export type IOCType = 'IP' | 'IPv4' | 'IPv6' | 'Domain' | 'DOMAIN' | 'URL' | 'MD5' | 'SHA1' | 'SHA256' | 'CVE';

export interface VirusTotalSource {
  status?: string;
  detections: number;
  total: number;
  maliciousNames?: string[];
  reputationScore?: number;
}

export interface AbuseIPDBSource {
  status?: string;
  score: number;
  totalReports: number;
  lastReported?: string;
}

export interface AlienVaultOTXSource {
  status?: string;
  sightings: number;
  pulsesCount: number;
}

export interface ShodanSource {
  status?: string;
  openPorts: number[];
  isp: string;
  country: string;
  os?: string;
}

export interface CISASource {
  status?: string;
  listed: boolean;
  vulnerabilityName?: string;
  cveId?: string;
}

export interface NVDSource {
  status: string;
  cveId?: string;
  description?: string;
  publishedAt?: string;
  lastModifiedAt?: string;
  cvss?: {
    version: string;
    baseScore: number;
    severity: string;
    vector: string;
  };
  cwes?: string[];
  affectedProducts?: string[];
  references?: string[];
}

export interface IPLocationSource {
  country?: string | null;
  countryCode?: string | null;
  region?: string | null;
  city?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  isp?: string | null;
  org?: string | null;
  asn?: string | null;
  source?: string;
}

export interface IntelligenceSources {
  virusTotal: VirusTotalSource;
  abuseIPDB: AbuseIPDBSource;
  otx: AlienVaultOTXSource;
  shodan: ShodanSource;
  cisa: CISASource;
  nvd?: NVDSource;
  mitre?: any;
  location?: IPLocationSource;
}


export interface AIRecommendation {
  priority: 'HIGH' | 'MEDIUM' | 'LOW';
  action: string;
  reason: string;
}

export interface AISourceContribution {
  source: string;
  status: string;
  summary: string;
}

export interface AIExplanation {
  riskAnalysis: string;
  sourceContributions: AISourceContribution[];
  mitreContext?: string;
  missingOrConflictingEvidence?: string;
}

export interface AIAnalysisResult {
  summary: string;
  threatSummary?: string;
  keyFindings: string[];
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  limitations: string[];
  explanation?: AIExplanation;
  recommendations: AIRecommendation[];
  generatedAt: string;
  model?: string;
  provider?: string;
}

export interface IOC {
  id: string;
  value: string;
  type: IOCType;
  riskScore: number; // 0-100
  riskLevel: RiskLevel;
  analyzedAt: string;
  lastSeen: string;
  country?: string;
  sources: IntelligenceSources;
  aiSummary: string;
  recommendedActions: string[];
  aiAnalysis?: AIAnalysisResult;
  mitreTechniques: string[]; // e.g. ['T1059', 'T1071']
  relatedMalware: string[];
  relatedActors: string[];
  malware?: string[];
  threatActors?: string[];
  relatedDomains?: string[];
  relatedIPs?: string[];
  jobId?: string;
  jobStatus?: string;
  jobStage?: string;
  jobProgress?: number;
  investigationId?: string;
}

export interface ThreatActorCampaign {
  id?: string;
  name: string;
  date: string;
  description: string;
  targetedSectors?: string[];
  targetedRegions?: string[];
  confidence?: string;
}

export interface RelatedIOCDetail {
  id: string;
  indicator: string;
  type: IOCType;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: string;
  source: string;
  relationshipType: string;
  firstSeen: string;
  lastSeen: string;
}

export interface RelatedMalwareDetail {
  id: string;
  name: string;
  family: string;
  type: string;
  severity: RiskLevel;
  confidence: string;
  source: string;
}

export interface RelatedTechniqueDetail {
  id: string;
  externalId: string;
  name: string;
  tactics: string[];
  description: string;
  confidence: string;
  source: string;
}

export interface ThreatActor {
  id: string;
  name: string;
  aliases: string[];
  severity: RiskLevel;
  origin: string;
  motivation: string;
  targetSectors: string[];
  targetRegions?: string[];
  description: string;
  associatedMalware: string[];
  malwareDetails?: RelatedMalwareDetail[];
  mitreTechniques: string[];
  techniqueDetails?: RelatedTechniqueDetail[];
  campaigns: ThreatActorCampaign[];
  relatedIOCs: string[];
  relatedIOCDetails?: RelatedIOCDetail[];
  firstObserved: string;
  lastObserved: string;
  confidence?: string;
}

export interface MalwareHashes {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface Malware {
  id: string;
  name: string;
  aliases?: string[];
  family: string;
  type: string;
  familyType?: string;
  severity: RiskLevel;
  firstSeen: string;
  lastSeen: string;
  description: string;
  hashes: MalwareHashes;
  platforms?: string[];
  capabilities?: string[];
  tags?: string[];
  confidence?: string;
  sourceReferences?: any;
  associatedActors?: string[];
  mitreTechniques?: string[];
  campaigns?: string[];
  associatedIOCs?: string[];
  counts?: {
    threatActors: number;
    iocs: number;
    mitreTechniques: number;
  };
  threatActors?: Array<{
    id: string;
    name: string;
    aliases?: string[];
    riskLevel?: RiskLevel;
    origin?: string;
    confidence?: string;
    source?: string;
    relationshipType?: string;
  }>;
  iocs?: Array<{
    id: string;
    value: string;
    type: IOCType;
    riskScore: number;
    riskLevel: RiskLevel;
    confidence?: string;
    source?: string;
    relationshipType?: string;
    firstSeen?: string;
    lastSeen?: string;
  }>;
  techniques?: Array<{
    id: string;
    externalId: string;
    name: string;
    tactics?: string[];
    confidence?: string;
    source?: string;
    evidence?: string;
  }>;
  newsArticles?: Array<{
    id: string;
    title: string;
    sourceName: string;
    canonicalUrl: string;
    publishedAt: string;
    category: string;
  }>;
}

export interface MalwareAISummaryResponse {
  threatSummary: string;
  keyCapabilities: string[];
  typicalBehavior: string;
  associatedThreatActors: string[];
  recommendedAnalystActions: string[];
  limitations: string[];
}

export interface CVE {
  id: string;
  cvssScore: number;
  severity: RiskLevel;
  publishedDate: string;
  description: string;
  affectedProducts: string[];
  references: string[];
  cisaKev: boolean;
  wildExploitation: boolean;
  relatedMalware: string[];
  relatedActors: string[];
  mitigations: string[];
}

export type MITRETactic =
  | 'Reconnaissance'
  | 'Resource Development'
  | 'Initial Access'
  | 'Execution'
  | 'Persistence'
  | 'Privilege Escalation'
  | 'Defense Evasion'
  | 'Credential Access'
  | 'Discovery'
  | 'Lateral Movement'
  | 'Collection'
  | 'Command and Control'
  | 'Exfiltration'
  | 'Impact';

export interface MITRETechnique {
  id: string; // e.g. T1059
  name: string;
  tactic: MITRETactic;
  description: string;
  platforms: string[];
  associatedMalware: string[];
  associatedActors: string[];
  associatedIOCs?: string[];
  mitigations?: string[];
  detection?: string;
  mitreUrl?: string;
}

export interface ThreatReport {
  id: string;
  title: string;
  iocValue: string;
  riskLevel: RiskLevel;
  createdAt: string;
  analyst: string;
  status: 'Published' | 'Under Review' | 'Archived' | 'Draft';
  summary: string;
  tlp: 'TLP:WHITE' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:RED';
}

export interface TimelineEvent {
  id: string;
  date: string;
  title: string;
  category: string;
  severity: RiskLevel;
  description: string;
  relatedEntity: string;
  entityId: string;
  source?: string;
  confidence?: string;
  evidence?: string;
  metadata?: Record<string, any>;
}

export interface SystemAlert {
  id: string;
  severity: RiskLevel;
  title: string;
  time: string;
  source: string;
  read: boolean;
}

export interface UserProfile {
  name: string;
  email: string;
  role: string;
  avatar?: string;
  mfaEnabled: boolean;
  apiKeys: {
    virusTotal: string;
    abuseIPDB: string;
    shodan: string;
  };
  notifications: {
    criticalAlerts: boolean;
    weeklyDigest: boolean;
    cveUpdates: boolean;
  };
}

export type NewsCategory =
  | 'GENERAL'
  | 'VULNERABILITY'
  | 'MALWARE'
  | 'RANSOMWARE'
  | 'THREAT_ACTOR'
  | 'DATA_BREACH'
  | 'PHISHING'
  | 'EXPLOITATION'
  | 'CLOUD_SECURITY'
  | 'NETWORK_SECURITY'
  | 'APPLICATION_SECURITY'
  | 'MOBILE_SECURITY'
  | 'AI_SECURITY'
  | 'INCIDENT_RESPONSE'
  | 'GOVERNMENT_ADVISORY';

export interface NewsArticle {
  id: string;
  title: string;
  summary: string;
  content?: string;
  canonicalUrl: string;
  sourceName: string;
  sourceUrl?: string;
  author?: string;
  publishedAt: string;
  fetchedAt: string;
  imageUrl?: string;
  category: NewsCategory;
  tags: string[];
  language?: string;
  externalId?: string;
  contentHash?: string;
  cveIds: string[];
  malwareNames: string[];
  threatActors: string[];
  mitreTechniques: string[];
  createdAt: string;
  updatedAt: string;
}

export interface NewsQueryOptions {
  page?: number;
  limit?: number;
  search?: string;
  source?: string;
  category?: string;
  cve?: string;
  threatActor?: string;
  malware?: string;
}

export interface NewsAISummaryResponse {
  briefing: string;
  keyTakeaways: string[];
  impactAssessment?: string;
  recommendedActions?: string[];
}


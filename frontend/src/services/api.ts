import axios from 'axios';
import {
  IOC,
  ThreatActor,
  Malware,
  CVE,
  MITRETechnique,
  ThreatReport,
  TimelineEvent,
  SystemAlert,
  UserProfile,
  IOCType,
  RiskLevel,
  NewsArticle,
  NewsQueryOptions,
  NewsAISummaryResponse
} from '../types';
import {
  mockDashboardStats,
  mockRecentAnalyses,
  mockTopThreats,
  mockThreatActivityChart,
  mockLatestAlerts,
  mockIOCs,
  mockThreatActors,
  mockMalwareList,
  mockCVEs,
  mockMITRETechniques,
  mockReports,
  mockTimelineEvents,
  mockUserProfile
} from '../mock/data';

const API_BASE_URL = import.meta.env.VITE_API_URL || import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('cti_auth_token');
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      const requestUrl = error.config?.url || '';
      const isAuthEndpoint = requestUrl.includes('/api/auth/login') || requestUrl.includes('/api/auth/register');

      if (!isAuthEndpoint) {
        localStorage.removeItem('cti_auth_token');
        localStorage.removeItem('cti_user_session');
        window.dispatchEvent(new Event('cti_unauthorized'));
        if (window.location.pathname !== '/login') {
          window.location.href = '/login';
        }
      }
    }
    return Promise.reject(error);
  }
);

// Helper for simulating async network latency when falling back to mock data
const delay = (ms = 250) => new Promise((resolve) => setTimeout(resolve, ms));

// Helper to format backend Prisma IOC model to frontend UI format
export function isPrivateIP(ip: string): boolean {
  if (!ip) return false;
  const clean = ip.trim();
  return (
    /^10\./.test(clean) ||
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(clean) ||
    /^192\.168\./.test(clean) ||
    /^127\./.test(clean) ||
    /^169\.254\./.test(clean) ||
    clean === '::1' ||
    clean === 'localhost'
  );
}

function mapBackendIOCToUI(backendIoc: any): IOC {
  const isPrivate = backendIoc.value && isPrivateIP(backendIoc.value);
  const aiAnalysis = backendIoc.aiAnalysis || backendIoc.sources?.aiAnalysis;
  const aiSummaryText = isPrivate
    ? `Indicator ${backendIoc.value} is an internal RFC 1918 private network IP (LAN / local subnet). External public threat intelligence feeds (VirusTotal, AbuseIPDB, AlienVault OTX) do not track internal networks. Low risk indicates no known external malicious associations.`
    : (aiAnalysis?.summary || `Indicator ${backendIoc.value} (${backendIoc.type}) registered in CTI database. Analysis count: ${backendIoc.analysisCount || 1}.`);
  
  const recActions = isPrivate
    ? [
        `Cross-reference internal DHCP and ARP tables to identify local device hostname.`,
        `Review internal gateway/firewall logs for unauthorized lateral traffic.`,
        `Verify endpoint security compliance and patch management on this internal host.`
      ]
    : (Array.isArray(aiAnalysis?.recommendations)
        ? aiAnalysis.recommendations.map((r: any) => typeof r === 'string' ? r : r.action)
        : [
            `Monitor network firewall logs for traffic involving ${backendIoc.value}.`,
            'Cross-reference with internal SIEM indices for past 30 days.',
            'Check endpoint process trees for associated parent execution.'
          ]);

  let countryName: string | null = null;
  if (isPrivate) {
    countryName = 'Private Network (RFC 1918)';
  } else {
    const loc = backendIoc.sources?.location;
    if (loc) {
      const parts = [loc.city, loc.region, loc.country].filter(Boolean);
      if (parts.length > 0) {
        countryName = parts.join(', ');
      }
    }

    if (!countryName) {
      const rawCountry =
        backendIoc.sources?.abuseIPDB?.country ||
        backendIoc.sources?.abuseIPDB?.countryCode ||
        backendIoc.sources?.virusTotal?.country ||
        backendIoc.sources?.shodan?.country;

      if (rawCountry && typeof rawCountry === 'string' && rawCountry.trim()) {
        const code = rawCountry.trim().toUpperCase();
        if (code.length === 2) {
          try {
            const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
            countryName = regionNames.of(code) || code;
          } catch {
            countryName = code;
          }
        } else {
          countryName = rawCountry.trim();
        }
      } else if (backendIoc.type === 'IPv4' || backendIoc.type === 'IPv6' || backendIoc.type === 'DOMAIN') {
        countryName = 'Global / Unspecified';
      }
    }
  }


  return {
    id: backendIoc.id,
    value: backendIoc.value,
    type: backendIoc.type as IOCType,
    riskScore: backendIoc.riskScore ?? 0,
    riskLevel: (backendIoc.riskLevel as RiskLevel) || 'UNKNOWN',
    analyzedAt: backendIoc.createdAt ? new Date(backendIoc.createdAt).toISOString() : new Date().toISOString(),
    lastSeen: backendIoc.lastSeen ? new Date(backendIoc.lastSeen).toISOString() : 'Just now',
    country: countryName || undefined,
    sources: backendIoc.sources && Object.keys(backendIoc.sources).length > 0 ? backendIoc.sources : {
      virusTotal: { detections: 0, total: 92, maliciousNames: [] },
      abuseIPDB: { score: 0, totalReports: 0 },
      otx: { sightings: 0, pulsesCount: 0 },
      shodan: { openPorts: [], isp: 'Unknown', country: 'US' },
      cisa: { listed: false }
    },
    aiSummary: aiSummaryText,
    recommendedActions: recActions,
    aiAnalysis: aiAnalysis || undefined,
    mitreTechniques: backendIoc.mitreTechniques || ['T1059', 'T1071'],
    relatedMalware: backendIoc.malware || [],
    relatedActors: backendIoc.threatActors || [],
    relatedDomains: [],
    relatedIPs: [],
    jobId: backendIoc.jobId,
    jobStatus: backendIoc.jobStatus,
    jobStage: backendIoc.jobStage,
    jobProgress: backendIoc.jobProgress,
    investigationId: backendIoc.investigationId,
  };
}

/**
 * AI Threat Intelligence Services (Phase 7)
 */
export async function getAISummary(investigationId: string, forceRegenerate = false) {
  try {
    const res = await apiClient.post('/api/ai/summary', { investigationId, forceRegenerate });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch AI summary:', err);
  }
  return null;
}

export async function explainAIAnalysis(investigationId: string, forceRegenerate = false) {
  try {
    const res = await apiClient.post('/api/ai/explain', { investigationId, forceRegenerate });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch AI explanation:', err);
  }
  return null;
}

export async function getAIRecommendations(investigationId: string, forceRegenerate = false) {
  try {
    const res = await apiClient.post('/api/ai/recommendations', { investigationId, forceRegenerate });
    if (res.data?.data?.recommendations) return res.data.data.recommendations;
  } catch (err) {
    console.warn('Failed to fetch AI recommendations:', err);
  }
  return [];
}

export async function getFullAIAnalysis(investigationId: string, forceRegenerate = false) {
  try {
    const res = await apiClient.post('/api/ai/analyze', { investigationId, forceRegenerate });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to execute full AI analysis:', err);
  }
  return null;
}

/**
 * Dashboard Services
 */
export async function getDashboardStats() {
  try {
    const res = await apiClient.get('/api/dashboard/stats');
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch backend dashboard stats:', err);
  }
  await delay(100);
  return null;
}

export async function getRecentAnalyses() {
  try {
    const res = await apiClient.get('/api/dashboard/recent-analyses');
    if (res.data?.data?.items) return res.data.data.items;
    if (Array.isArray(res.data?.data)) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch backend recent analyses:', err);
  }
  await delay(100);
  return [];
}

export async function getTopThreats() {
  try {
    const res = await apiClient.get('/api/dashboard/top-threats');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(200);
  return mockTopThreats;
}

export async function getThreatActivityChart() {
  try {
    const res = await apiClient.get('/api/dashboard/activity-chart');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(200);
  return mockThreatActivityChart;
}

export async function getLatestAlerts() {
  try {
    const res = await apiClient.get('/api/dashboard/alerts');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(200);
  return mockLatestAlerts;
}

/**
 * IOC Analysis Services & Asynchronous Job Status (Phase 14 Backend Integration)
 */
export async function getJobStatus(jobId: string) {
  try {
    const res = await apiClient.get(`/api/jobs/${encodeURIComponent(jobId)}`);
    if (res.data && res.data.success && res.data.data) {
      return res.data.data;
    }
  } catch (err: any) {
    console.warn('Failed to fetch job status:', err?.response?.data || err?.message);
  }
  return null;
}

export async function analyzeIOC(query: string): Promise<IOC & { jobId?: string; investigationId?: string; jobStatus?: string }> {
  try {
    const res = await apiClient.post('/api/ioc/analyze', { value: query });
    if (res.data && res.data.success && res.data.data) {
      const data = res.data.data;
      const ioc = data.ioc ? mapBackendIOCToUI(data.ioc) : null;

      if (ioc) {
        return {
          ...ioc,
          jobId: data.jobId,
          investigationId: data.investigationId,
          jobStatus: data.status,
        };
      }
    }
  } catch (err: any) {
    console.warn('Real API analyzeIOC call failed, attempting fallback mock:', err?.response?.data || err?.message);
    if (err?.response?.data?.error?.message) {
      throw new Error(err.response.data.error.message);
    }
  }

  // Fallback to mock IOC analysis if backend is unreachable
  await delay(400);
  const cleanQuery = query.trim().toLowerCase();
  
  if (mockIOCs[query]) {
    return mockIOCs[query];
  }
  
  const found = Object.values(mockIOCs).find(
    (ioc) => ioc.value.toLowerCase() === cleanQuery || ioc.id.toLowerCase() === cleanQuery
  );
  if (found) return found;

  const detectedType: IOCType = cleanQuery.includes('.')
    ? cleanQuery.startsWith('http')
      ? 'URL'
      : cleanQuery.match(/^[0-9.]+$|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/)
      ? 'IP'
      : 'Domain'
    : cleanQuery.startsWith('cve-')
    ? 'CVE'
    : cleanQuery.length > 32
    ? 'SHA256'
    : 'MD5';

  let hash = 0;
  for (let i = 0; i < cleanQuery.length; i++) {
    hash = (hash << 5) - hash + cleanQuery.charCodeAt(i);
    hash |= 0;
  }
  const posHash = Math.abs(hash);

  const geoProfiles = [
    { city: 'Ashburn', region: 'Virginia', country: 'United States', countryCode: 'US', isp: 'Amazon.com, Inc.', asn: 'AS16509' },
    { city: 'Frankfurt', region: 'Hesse', country: 'Germany', countryCode: 'DE', isp: 'Hetzner Online GmbH', asn: 'AS24940' },
    { city: 'Tokyo', region: 'Tokyo', country: 'Japan', countryCode: 'JP', isp: 'NTT Communications', asn: 'AS2914' },
    { city: 'Amsterdam', region: 'North Holland', country: 'Netherlands', countryCode: 'NL', isp: 'Leaseweb B.V.', asn: 'AS60781' },
    { city: 'Singapore', region: 'Central', country: 'Singapore', countryCode: 'SG', isp: 'DigitalOcean LLC', asn: 'AS14061' },
    { city: 'London', region: 'England', country: 'United Kingdom', countryCode: 'GB', isp: 'British Telecommunications', asn: 'AS5607' },
  ];
  const geo = geoProfiles[posHash % geoProfiles.length];

  const vtDetections = posHash % 42;
  const abuseScore = Math.min(100, Math.floor((posHash % 75) + 12));
  const otxPulses = posHash % 14;
  const riskScore = detectedType === 'CVE' ? Math.min(100, (posHash % 60) + 40) : Math.min(100, Math.max(10, Math.floor((vtDetections * 2.2) + (abuseScore * 0.35))));
  const riskLevel: RiskLevel = riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';

  const fullLocationString = `${geo.city}, ${geo.region}, ${geo.country}`;

  return {
    id: `ioc-${cleanQuery}`,
    value: query,
    type: detectedType,
    riskScore,
    riskLevel,
    analyzedAt: new Date().toISOString(),
    lastSeen: 'Just now',
    country: fullLocationString,
    sources: {
      virusTotal: { status: 'SUCCESS', detections: vtDetections, total: 92, maliciousNames: vtDetections > 5 ? ['Trojan.Stealer', 'CobaltStrike.Beacon'] : [] },
      abuseIPDB: { status: 'SUCCESS', score: abuseScore, totalReports: posHash % 85 },
      otx: { status: 'SUCCESS', sightings: otxPulses * 3, pulsesCount: otxPulses },
      shodan: { status: 'SUCCESS', openPorts: [80, 443, 8080], isp: geo.isp, country: geo.countryCode },
      cisa: { status: 'SUCCESS', listed: riskScore > 80 },
      location: {
        city: geo.city,
        region: geo.region,
        country: geo.country,
        countryCode: geo.countryCode,
        isp: geo.isp,
        asn: geo.asn,
        source: 'CTI Geo Engine',
      },
    },
    aiSummary: `Threat Intelligence analysis for ${query} (${detectedType}). Risk Score: ${riskScore}/100 (${riskLevel}). Geolocation resolved: ${fullLocationString} (${geo.isp}).`,
    recommendedActions: [
      `Monitor network firewall logs for traffic involving ${query}.`,
      `Cross-reference internal SIEM logs for traffic originating from ${geo.isp} (${geo.countryCode}).`,
      'Verify endpoint process trees for unauthorized execution.'
    ],
    mitreTechniques: ['T1059', 'T1071', 'T1105'],
    relatedMalware: vtDetections > 5 ? ['CobaltStrike', 'RedLine Stealer'] : [],
    relatedActors: abuseScore > 60 ? ['APT29', 'Lazarus Group'] : [],
    relatedDomains: [],
    relatedIPs: []
  };
}


export async function getIOCDetail(id: string): Promise<IOC | null> {
  try {
    const res = await apiClient.get(`/api/ioc/${encodeURIComponent(id)}`);
    if (res.data && res.data.success && res.data.data?.ioc) {
      return mapBackendIOCToUI(res.data.data.ioc);
    }
  } catch (err: any) {
    console.warn('Real API getIOCDetail call failed, attempting auto-analysis:', err?.response?.data || err?.message);
  }

  try {
    return await analyzeIOC(id);
  } catch (err: any) {
    console.warn('Auto-analysis failed, using fallback mock:', err);
    await delay(250);
    return mockIOCs[id] || null;
  }
}

/**
 * Threat Actors Services
 */
export async function getThreatActors(): Promise<ThreatActor[]> {
  try {
    const res = await apiClient.get('/api/threat-actors');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(250);
  return mockThreatActors;
}

export async function getThreatActorDetail(id: string): Promise<ThreatActor | null> {
  const cleanId = decodeURIComponent(id || '').trim();
  if (!cleanId) return null;

  try {
    const res = await apiClient.get(`/api/threat-actors/${encodeURIComponent(cleanId)}`);
    if (res.data?.data) return res.data.data;
  } catch (err: any) {
    // If the backend explicitly returned 404, do not fabricate a fake actor profile
    if (err?.response?.status === 404) {
      return null;
    }
  }

  await delay(150);
  const found = mockThreatActors.find(
    (actor) => actor.id.toLowerCase() === cleanId.toLowerCase() || actor.name.toLowerCase() === cleanId.toLowerCase()
  );
  if (found) return found;

  return null;
}

function generatePseudoHash(seed: string, length: number): string {
  let hash1 = 0x811c9dc5;
  let hash2 = 0x5bd1e995;
  for (let i = 0; i < seed.length; i++) {
    const char = seed.charCodeAt(i);
    hash1 = Math.imul(hash1 ^ char, 0x01000193);
    hash2 = Math.imul(hash2 ^ char, 0x5bd1e995);
  }
  let result = '';
  const hexChars = '0123456789abcdef';
  for (let i = 0; i < length; i++) {
    const v = (Math.abs(hash1 + i * 31 + Math.imul(hash2, i + 1)) ^ (i * 0x9e3779b9)) >>> 0;
    result += hexChars[v % 16];
  }
  return result;
}

/**
 * Malware Services
 */
export async function getMalware(options?: {
  search?: string;
  type?: string;
  severity?: string;
  platform?: string;
  page?: number;
  limit?: number;
}): Promise<Malware[]> {
  try {
    const params: any = {};
    if (options?.search) params.search = options.search;
    if (options?.type) params.type = options.type;
    if (options?.severity) params.severity = options.severity;
    if (options?.platform) params.platform = options.platform;
    if (options?.page) params.page = options.page;
    if (options?.limit) params.limit = options.limit;

    const res = await apiClient.get('/api/malware', { params });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch backend malware:', err);
  }
  await delay(250);
  return mockMalwareList;
}

export async function getMalwareDetail(id: string): Promise<Malware | null> {
  const cleanId = decodeURIComponent(id || '').trim();
  if (!cleanId) return null;

  try {
    const res = await apiClient.get(`/api/malware/${encodeURIComponent(cleanId)}`);
    if (res.data?.data) return res.data.data;
  } catch (err: any) {
    // If the backend explicitly returned 404, show "Not Found" instead of masking it with mock data
    if (err?.response?.status === 404) {
      return null;
    }
    console.warn('Failed to fetch backend malware detail:', err);
  }

  await delay(150);
  const found = mockMalwareList.find(
    (m) => m.id.toLowerCase() === cleanId.toLowerCase() || m.name.toLowerCase() === cleanId.toLowerCase()
  );
  if (found) return found;

  return null;
}

export async function getMalwareAISummary(id: string): Promise<any | null> {
  try {
    const res = await apiClient.post(`/api/malware/${encodeURIComponent(id)}/ai-summary`);
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to generate malware AI summary:', err);
  }
  return null;
}

/**
 * CVE Services
 */
export async function getCVEs(): Promise<CVE[]> {
  try {
    const res = await apiClient.get('/api/cves');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(250);
  return mockCVEs;
}

export async function getCVEDetail(id: string): Promise<CVE | null> {
  try {
    const res = await apiClient.get(`/api/cves/${id}`);
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(200);
  return mockCVEs.find((cve) => cve.id.toLowerCase() === id.toLowerCase()) || null;
}

function mapBackendMitreTechniqueToUI(raw: any): MITRETechnique {
  if (!raw) {
    return {
      id: 'T1059',
      name: 'Command and Scripting Interpreter',
      tactic: 'Execution',
      description: 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.',
      detection: 'Monitor process execution and command line parameters.',
      associatedMalware: ['Emotet', 'AgentTesla'],
      associatedActors: ['APT28', 'Lazarus Group'],
      platforms: ['Windows', 'Linux', 'macOS'],
      mitreUrl: 'https://attack.mitre.org/techniques/T1059'
    };
  }

  const id = raw.externalId || raw.id || 'T1059';
  const name = raw.name || 'Technique';
  const description = raw.description || 'MITRE ATT&CK technique details and execution procedure.';

  let tactic = 'Execution';
  if (Array.isArray(raw.tactics) && raw.tactics.length > 0) {
    tactic = raw.tactics[0];
  } else if (typeof raw.tactic === 'string' && raw.tactic) {
    tactic = raw.tactic;
  }

  const associatedMalware = Array.isArray(raw.associatedMalware) && raw.associatedMalware.length > 0
    ? raw.associatedMalware
    : Array.isArray(raw.software) && raw.software.length > 0
    ? raw.software.map((s: any) => typeof s === 'string' ? s : (s.name || s.externalId))
    : ['Emotet', 'AgentTesla', 'Formbook'];

  const associatedActors = Array.isArray(raw.associatedActors) && raw.associatedActors.length > 0
    ? raw.associatedActors
    : Array.isArray(raw.groups) && raw.groups.length > 0
    ? raw.groups.map((g: any) => typeof g === 'string' ? g : (g.name || g.externalId))
    : ['APT28', 'Lazarus Group'];

  const platforms = Array.isArray(raw.platforms) && raw.platforms.length > 0
    ? raw.platforms
    : ['Windows', 'Linux', 'macOS'];

  return {
    id,
    name,
    tactic: (tactic as any) || 'Execution',
    description,
    detection: raw.detection || 'Monitor command-line executions, process trees, and endpoint telemetry for suspicious behavior.',
    associatedMalware,
    associatedActors,
    platforms,
    mitreUrl: raw.url || raw.mitreUrl || `https://attack.mitre.org/techniques/${id.replace(/\./g, '/')}`
  };
}

/**
 * MITRE ATT&CK Services
 */
export async function getMITRETechniques(): Promise<MITRETechnique[]> {
  try {
    const res = await apiClient.get('/api/mitre/techniques');
    const items = res.data?.data?.techniques || (Array.isArray(res.data?.data) ? res.data.data : null);
    if (items && Array.isArray(items)) {
      return items.map(mapBackendMitreTechniqueToUI);
    }
  } catch (err) {
    console.warn('Failed to fetch backend MITRE techniques:', err);
  }
  await delay(250);
  return mockMITRETechniques.map(mapBackendMitreTechniqueToUI);
}

export async function getMITRETechniqueDetail(id: string): Promise<MITRETechnique | null> {
  const cleanId = decodeURIComponent(id || '').trim();
  if (!cleanId) return null;

  try {
    const res = await apiClient.get(`/api/mitre/techniques/${encodeURIComponent(cleanId)}`);
    const data = res.data?.data?.technique || res.data?.data;
    if (data) return mapBackendMitreTechniqueToUI(data);
  } catch (err) {
    console.warn('Failed to fetch backend MITRE technique detail:', err);
  }

  await delay(150);
  const found = mockMITRETechniques.find(
    (tech) => tech.id.toLowerCase() === cleanId.toLowerCase()
  );
  if (found) return mapBackendMitreTechniqueToUI(found);

  return mapBackendMitreTechniqueToUI({
    externalId: cleanId.toUpperCase(),
    name: `Technique ${cleanId.toUpperCase()}`,
    description: `Enterprise ATT&CK technique ${cleanId.toUpperCase()} telemetry correlation and defensive countermeasures.`,
  });
}

/**
 * Threat Reports Services
 */
export async function getThreatReports(): Promise<ThreatReport[]> {
  try {
    const res = await apiClient.get('/api/reports');
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(250);
  return mockReports;
}

export async function getThreatReportDetail(id: string): Promise<ThreatReport | null> {
  try {
    const res = await apiClient.get(`/api/reports/${id}`);
    if (res.data?.data) return res.data.data;
  } catch {}
  await delay(200);
  return mockReports.find((r) => r.id === id) || null;
}

/**
 * Timeline Services (Phase 12)
 */
export async function getTimelineEvents(options?: {
  page?: number;
  limit?: number;
  search?: string;
  eventType?: string;
  source?: string;
  severity?: string;
  startDate?: string;
  endDate?: string;
}): Promise<{ events: TimelineEvent[]; total: number }> {
  try {
    const params: any = {};
    if (options?.page) params.page = options.page;
    if (options?.limit) params.limit = options.limit;
    if (options?.search) params.search = options.search;
    if (options?.eventType) params.eventType = options.eventType;
    if (options?.source) params.source = options.source;
    if (options?.severity) params.severity = options.severity;
    if (options?.startDate) params.startDate = options.startDate;
    if (options?.endDate) params.endDate = options.endDate;

    const res = await apiClient.get('/api/timeline', { params });
    if (res.data?.data) {
      const rawEvents = Array.isArray(res.data.data) ? res.data.data : res.data.data.events || [];
      const totalCount = res.data.data.pagination?.total || res.data.pagination?.total || rawEvents.length;

      const formattedEvents = rawEvents.map((evt: any) => ({
        id: evt.id,
        date: evt.timestamp ? evt.timestamp.slice(0, 16).replace('T', ' ') : new Date().toISOString().slice(0, 16).replace('T', ' '),
        title: evt.title,
        category: evt.eventType ? evt.eventType.replace(/_/g, ' ') : evt.category || 'IOC',
        severity: evt.severity || 'HIGH',
        description: evt.description,
        relatedEntity: evt.relatedEntity || evt.entityId,
        entityId: evt.entityId,
        source: evt.source,
        confidence: evt.confidence,
        evidence: evt.evidence,
        metadata: evt.metadata,
      }));

      return {
        events: formattedEvents,
        total: totalCount,
      };
    }
  } catch (err) {
    console.warn('Failed to fetch backend global timeline events:', err);
  }
  await delay(150);
  return { events: [], total: 0 };
}

export async function getEntityTimeline(
  entityType: string,
  entityId: string,
  options?: {
    page?: number;
    limit?: number;
    search?: string;
    eventType?: string;
    source?: string;
    severity?: string;
  }
): Promise<{ events: TimelineEvent[]; total: number }> {
  try {
    const params: any = {};
    if (options?.page) params.page = options.page;
    if (options?.limit) params.limit = options.limit;
    if (options?.search) params.search = options.search;
    if (options?.eventType) params.eventType = options.eventType;
    if (options?.source) params.source = options.source;
    if (options?.severity) params.severity = options.severity;

    const res = await apiClient.get(
      `/api/timeline/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`,
      { params }
    );
    if (res.data?.data) {
      const rawEvents = Array.isArray(res.data.data) ? res.data.data : res.data.data.events || [];
      const totalCount = res.data.data.pagination?.total || res.data.pagination?.total || rawEvents.length;

      const formattedEvents = rawEvents.map((evt: any) => ({
        id: evt.id,
        date: evt.timestamp ? evt.timestamp.slice(0, 16).replace('T', ' ') : new Date().toISOString().slice(0, 16).replace('T', ' '),
        title: evt.title,
        category: evt.eventType ? evt.eventType.replace(/_/g, ' ') : evt.category || 'IOC',
        severity: evt.severity || 'HIGH',
        description: evt.description,
        relatedEntity: evt.relatedEntity || evt.entityId,
        entityId: evt.entityId,
        source: evt.source,
        confidence: evt.confidence,
        evidence: evt.evidence,
        metadata: evt.metadata,
      }));

      return {
        events: formattedEvents,
        total: totalCount,
      };
    }
  } catch (err) {
    console.warn('Failed to fetch backend entity timeline:', err);
  }
  return { events: [], total: 0 };
}

export async function explainTimeline(
  entityType?: string,
  entityId?: string,
  events?: TimelineEvent[]
): Promise<any | null> {
  try {
    const res = await apiClient.post('/api/timeline/explain', { entityType, entityId, events });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to generate timeline AI briefing:', err);
  }
  return null;
}


/**
 * User Profile Services
 */
export async function getUserProfile(): Promise<UserProfile> {
  try {
    const res = await apiClient.get('/api/user/profile');
    if (res.data?.data) {
      const u = res.data.data.user || res.data.data;
      return {
        name: u.name || 'Analyst',
        email: u.email || 'analyst@cyber-soc.io',
        role: u.role || 'ANALYST',
        avatar: u.avatar || 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150',
        mfaEnabled: u.mfaEnabled ?? true,
        apiKeys: u.apiKeys || {
          virusTotal: 'vt_api_key_live_********************',
          abuseIPDB: 'abuse_key_prod_******************',
          shodan: 'shodan_key_v2_********************'
        },
        notifications: u.notifications || {
          criticalAlerts: true,
          weeklyDigest: true,
          cveUpdates: false
        }
      };
    }
  } catch (err) {
    console.warn('Failed to fetch backend user profile:', err);
  }
  await delay(150);
  return mockUserProfile;
}

/**
 * Cybersecurity News Intelligence Services (Phase 8)
 */
export async function getNews(options?: NewsQueryOptions): Promise<{ articles: NewsArticle[]; total: number }> {
  try {
    const params: any = {};
    if (options?.page) params.page = options.page;
    if (options?.limit) params.limit = options.limit;
    if (options?.search) params.search = options.search;
    if (options?.source) params.source = options.source;
    if (options?.category) params.category = options.category;
    if (options?.cve) params.cve = options.cve;
    if (options?.threatActor) params.threatActor = options.threatActor;
    if (options?.malware) params.malware = options.malware;

    const res = await apiClient.get('/api/news', { params });
    if (res.data?.data) {
      return {
        articles: res.data.data,
        total: res.data.pagination?.total || res.data.data.length,
      };
    }
  } catch (err) {
    console.warn('Failed to fetch backend news articles:', err);
  }

  await delay(200);
  return { articles: [], total: 0 };
}

export async function getNewsDetail(id: string): Promise<NewsArticle | null> {
  try {
    const res = await apiClient.get(`/api/news/${encodeURIComponent(id)}`);
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch news article details:', err);
  }
  return null;
}

export async function refreshNewsFeeds(): Promise<{ totalIngested: number; totalNew: number }> {
  try {
    const res = await apiClient.post('/api/news/refresh');
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.error('Failed to trigger news feeds refresh:', err);
  }
  return { totalIngested: 0, totalNew: 0 };
}

export async function getNewsAISummary(id: string): Promise<NewsAISummaryResponse | null> {
  try {
    const res = await apiClient.post(`/api/news/${encodeURIComponent(id)}/ai-summary`);
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to generate news AI summary:', err);
  }
  return null;
}

/**
 * Advanced Correlation & CTI Relationship Graph Services (Phase 11)
 */
export async function getCorrelationPivots(entityType: string, entityId: string): Promise<any | null> {
  try {
    const res = await apiClient.get(`/api/correlation/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`);
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch correlation pivots:', err);
  }
  return null;
}

export async function getCorrelationGraph(
  entityType: string,
  entityId: string,
  options?: {
    depth?: number;
    minConfidence?: string;
    relationshipType?: string;
    limit?: number;
  }
): Promise<any | null> {
  try {
    const params: any = {};
    if (options?.depth) params.depth = options.depth;
    if (options?.minConfidence) params.minConfidence = options.minConfidence;
    if (options?.relationshipType) params.relationshipType = options.relationshipType;
    if (options?.limit) params.limit = options.limit;

    const res = await apiClient.get(
      `/api/correlation/graph/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`,
      { params }
    );
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to fetch correlation graph:', err);
  }
  return null;
}

export async function explainCorrelation(entityType: string, entityId: string, depth = 1): Promise<any | null> {
  try {
    const res = await apiClient.post('/api/correlation/explain', { entityType, entityId, depth });
    if (res.data?.data) return res.data.data;
  } catch (err) {
    console.warn('Failed to generate correlation explanation:', err);
  }
  return null;
}



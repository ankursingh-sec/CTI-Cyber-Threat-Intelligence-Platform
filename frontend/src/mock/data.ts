import { IOC, ThreatActor, Malware, CVE, MITRETechnique, ThreatReport, TimelineEvent, SystemAlert, UserProfile } from '../types';

export const mockDashboardStats = {
  totalIOCsAnalyzed: 1248,
  highRiskThreats: 84,
  malwareFamilies: 56,
  threatActors: 32,
  kpiTrends: {
    totalIOCs: '+14% vs last week',
    highRisk: '-3% vs last week',
    malware: '+2 new this week',
    actors: 'Active monitoring'
  }
};

export const mockRecentAnalyses: { id: string; indicator: string; type: 'IP' | 'Domain' | 'SHA256' | 'URL'; riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; analyzedAt: string }[] = [
  { id: 'ioc-1', indicator: '185.220.101.7', type: 'IP', riskLevel: 'HIGH', analyzedAt: '2m ago' },
  { id: 'ioc-2', indicator: 'malicious-domain.com', type: 'Domain', riskLevel: 'MEDIUM', analyzedAt: '15m ago' },
  { id: 'ioc-3', indicator: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610', type: 'SHA256', riskLevel: 'HIGH', analyzedAt: '38m ago' },
  { id: 'ioc-4', indicator: 'http://phishing-site.com', type: 'URL', riskLevel: 'HIGH', analyzedAt: '1h ago' },
  { id: 'ioc-5', indicator: '93.184.216.34', type: 'IP', riskLevel: 'LOW', analyzedAt: '2h ago' },
  { id: 'ioc-6', indicator: 'apt28-c2-node.net', type: 'Domain', riskLevel: 'CRITICAL', analyzedAt: '3h ago' },
];

export const mockTopThreats = [
  { name: 'Emotet', count: 248, severity: 'CRITICAL', percentage: 85 },
  { name: 'AgentTesla', count: 182, severity: 'HIGH', percentage: 65 },
  { name: 'Formbook', count: 132, severity: 'HIGH', percentage: 48 },
  { name: 'Remcos', count: 98, severity: 'MEDIUM', percentage: 36 },
  { name: 'Lokibot', count: 76, severity: 'MEDIUM', percentage: 28 },
];

export const mockThreatActivityChart = [
  { day: 'Mon', totalScans: 142, highRisk: 12, critical: 4 },
  { day: 'Tue', totalScans: 185, highRisk: 18, critical: 7 },
  { day: 'Wed', totalScans: 210, highRisk: 14, critical: 5 },
  { day: 'Thu', totalScans: 175, highRisk: 22, critical: 9 },
  { day: 'Fri', totalScans: 240, highRisk: 28, critical: 12 },
  { day: 'Sat', totalScans: 130, highRisk: 9, critical: 2 },
  { day: 'Sun', totalScans: 166, highRisk: 15, critical: 6 },
];

export const mockLatestAlerts: SystemAlert[] = [
  {
    id: 'alert-1',
    severity: 'CRITICAL',
    title: 'Malicious IP detected in VPN logs',
    time: '4 minutes ago',
    source: 'Firewall SIEM Log Connector',
    read: false,
  },
  {
    id: 'alert-2',
    severity: 'HIGH',
    title: 'New suspicious domain detected in DNS traffic',
    time: '28 minutes ago',
    source: 'DNS Sentinel Guard',
    read: false,
  },
  {
    id: 'alert-3',
    severity: 'MEDIUM',
    title: 'Potential data exfiltration attempt blocked',
    time: '1 hour ago',
    source: 'Endpoint Detection (EDR)',
    read: true,
  },
  {
    id: 'alert-4',
    severity: 'LOW',
    title: 'New CVE published affecting OpenSSL core',
    time: '3 hours ago',
    source: 'NIST NVD Feed',
    read: true,
  },
];

export const mockIOCs: Record<string, IOC> = {
  '185.220.101.7': {
    id: 'ioc-185.220.101.7',
    value: '185.220.101.7',
    type: 'IP',
    riskScore: 87,
    riskLevel: 'HIGH',
    analyzedAt: '2026-08-31T17:45:00Z',
    lastSeen: '2 hours ago',
    country: 'Germany (Tor Exit Node)',
    sources: {
      virusTotal: {
        detections: 34,
        total: 92,
        maliciousNames: ['Trojan.Generic', 'C2.Emotet', 'Botnet.Agent'],
        reputationScore: -48
      },
      abuseIPDB: {
        score: 95,
        totalReports: 412,
        lastReported: '12 minutes ago'
      },
      otx: {
        sightings: 12,
        pulsesCount: 8
      },
      shodan: {
        openPorts: [80, 443, 8080, 9001],
        isp: 'Private Layer INC',
        country: 'DE',
        os: 'Linux 4.x/5.x'
      },
      cisa: {
        listed: true,
        vulnerabilityName: 'Known Malicious Infrastructure List 2026'
      }
    },
    aiSummary: `This indicator has a high-risk reputation based on multiple intelligence sources. It has been associated with malicious command-and-control infrastructure and suspicious automated brute-force activity. Intelligence correlation indicates active involvement with Emotet botnet distribution nodes.`,
    recommendedActions: [
      'Investigate historical connections in firewall and proxy logs.',
      'Search internal network traffic for outbound connections to port 9001 and 8080.',
      'Check related domains associated with this IP subnet.',
      'Review endpoint telemetry for associated binary execution hashes.'
    ],
    mitreTechniques: ['T1059', 'T1071', 'T1053'],
    relatedMalware: ['Emotet', 'Remcos'],
    relatedActors: ['APT28', 'Lazarus Group'],
    relatedDomains: ['update-service-cdn.org', 'secure-login-gateway.net', 'malicious-domain.com'],
    relatedIPs: ['185.220.101.8', '185.220.101.9']
  },
  'malicious-domain.com': {
    id: 'ioc-malicious-domain.com',
    value: 'malicious-domain.com',
    type: 'Domain',
    riskScore: 68,
    riskLevel: 'MEDIUM',
    analyzedAt: '2026-08-31T17:30:00Z',
    lastSeen: '15 minutes ago',
    country: 'Panama (Registrar Privacy)',
    sources: {
      virusTotal: {
        detections: 18,
        total: 92,
        maliciousNames: ['Phishing.Bank', 'Suspicious.Domain']
      },
      abuseIPDB: {
        score: 62,
        totalReports: 89
      },
      otx: {
        sightings: 6,
        pulsesCount: 3
      },
      shodan: {
        openPorts: [80, 443],
        isp: 'Cloudflare Proxy',
        country: 'US'
      },
      cisa: {
        listed: false
      }
    },
    aiSummary: `Domain registered recently using anonymized WHOIS services. Resolves through fast-flux DNS configurations pointing to known bulletproof hosters.`,
    recommendedActions: [
      'Block domain resolution at corporate DNS resolvers.',
      'Monitor web gateway logs for any successful HTTP GET requests.',
      'Notify SOC team for credential harvesting audit if accessed by users.'
    ],
    mitreTechniques: ['T1566', 'T1071'],
    relatedMalware: ['AgentTesla'],
    relatedActors: ['FIN7'],
    relatedDomains: ['phishing-sub.malicious-domain.com'],
    relatedIPs: ['185.220.101.7']
  },
  'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610': {
    id: 'ioc-sha256-hash-1',
    value: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610',
    type: 'SHA256',
    riskScore: 94,
    riskLevel: 'CRITICAL',
    analyzedAt: '2026-08-31T17:00:00Z',
    lastSeen: '38 minutes ago',
    sources: {
      virusTotal: {
        detections: 68,
        total: 72,
        maliciousNames: ['Win32.Trojan.Emotet.YS', 'Ransom.LockBit']
      },
      abuseIPDB: { score: 0, totalReports: 0 },
      otx: { sightings: 45, pulsesCount: 19 },
      shodan: { openPorts: [], isp: 'N/A', country: 'N/A' },
      cisa: { listed: true, vulnerabilityName: 'Ransomware Payload Variant 2026' }
    },
    aiSummary: `Malicious executable file hash identified as an active LockBit 3.0 ransomware dropper payload. Employs anti-analysis hooks and process injection into svchost.exe.`,
    recommendedActions: [
      'Perform EDR full disk quarantine for any host executing this hash.',
      'Review process tree execution logs for spawned powershell scripts.',
      'Isolate affected host immediately from active directory domain controller.'
    ],
    mitreTechniques: ['T1059', 'T1486', 'T1055'],
    relatedMalware: ['LockBit 3.0', 'Emotet'],
    relatedActors: ['Sandworm'],
    relatedIPs: ['185.220.101.7']
  }
};

export const mockThreatActors: ThreatActor[] = [
  {
    id: 'apt28',
    name: 'APT28',
    aliases: ['Fancy Bear', 'Strontium', 'Pawn Storm', 'Sednit'],
    severity: 'HIGH',
    origin: 'Russia',
    motivation: 'Cyber Espionage / State-Sponsored',
    targetSectors: ['Government', 'Defense', 'Energy', 'NATO Financials'],
    description: 'APT28 is a sophisticated threat group operating since at least 2004. Known for spear-phishing campaigns, custom malware payloads, and targeted zero-day exploits against government targets globally.',
    associatedMalware: ['Emotet', 'Zebrocy', 'X-Agent'],
    mitreTechniques: ['T1059', 'T1071', 'T1566', 'T1053'],
    campaigns: [
      { name: 'Operation Polar Storm', date: 'Q2 2026', description: 'Targeted European energy grid suppliers via compromised VPN appliances.' },
      { name: 'Diplomatic Spear 2025', date: 'Q4 2025', description: 'Mass phishing campaign exploiting zero-day vulnerability in webmail servers.' }
    ],
    relatedIOCs: ['185.220.101.7', 'apt28-c2-node.net'],
    firstObserved: '2004-03-15',
    lastObserved: '2026-08-29'
  },
  {
    id: 'lazarus-group',
    name: 'Lazarus Group',
    aliases: ['Hidden Cobra', 'Zinc', 'APT38', 'Guardians of Peace'],
    severity: 'HIGH',
    origin: 'North Korea',
    motivation: 'Financial Theft / Espionage',
    targetSectors: ['Cryptocurrency Exchanges', 'Banking', 'Defense Technology'],
    description: 'State-backed cybercrime organisation responsible for high-profile financial heists, cryptocurrency bridge exploits, and destructive wiper attacks.',
    associatedMalware: ['AgentTesla', 'Manuscrypt', 'AppleJeus'],
    mitreTechniques: ['T1055', 'T1027', 'T1190'],
    campaigns: [
      { name: 'Crypto Bridge Hijack', date: 'Q1 2026', description: 'Exfiltrated $40M via malicious npm package dependency injection.' }
    ],
    relatedIOCs: ['b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'],
    firstObserved: '2009-07-04',
    lastObserved: '2026-08-30'
  },
  {
    id: 'apt29',
    name: 'APT29',
    aliases: ['Cozy Bear', 'Nobelium', 'Midnight Blizzard'],
    severity: 'MEDIUM',
    origin: 'Russia',
    motivation: 'Intelligence Gathering',
    targetSectors: ['State Dept', 'Think Tanks', 'IT Managed Service Providers'],
    description: 'Highly stealthy state-sponsored espionage group specializing in supply chain compromises, cloud token theft, and persistent kerberoasting.',
    associatedMalware: ['Formbook', 'Sunburst', 'Raindrop'],
    mitreTechniques: ['T1071', 'T1566', 'T1053'],
    campaigns: [
      { name: 'Cloud Token Harvest', date: 'Q2 2026', description: 'Stole OAuth session tokens from compromised cloud tenant admin accounts.' }
    ],
    relatedIOCs: ['malicious-domain.com'],
    firstObserved: '2008-11-20',
    lastObserved: '2026-08-28'
  },
  {
    id: 'sandworm',
    name: 'Sandworm Group',
    aliases: ['TeleBots', 'Voodoo Bear', 'Iridium'],
    severity: 'CRITICAL',
    origin: 'Russia',
    motivation: 'Sabotage / Destructive Operations',
    targetSectors: ['Critical Infrastructure', 'Power Grids', 'Telecommunications'],
    description: 'Infamous military cyber unit known for deploying destructive malware (NotPetya, Industroyer) and targeting critical public utilities.',
    associatedMalware: ['LockBit 3.0', 'Industroyer2', 'CaddyWiper'],
    mitreTechniques: ['T1486', 'T1059', 'T1190'],
    campaigns: [
      { name: 'Substation Control Hijack', date: 'Q3 2025', description: 'Attempted remote tripping of electrical circuit breakers using modified IEC protocols.' }
    ],
    relatedIOCs: ['b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'],
    firstObserved: '2014-01-10',
    lastObserved: '2026-08-31'
  },
  {
    id: 'fin7',
    name: 'FIN7',
    aliases: ['Carbanak', 'Sangma', 'Elbrus'],
    severity: 'MEDIUM',
    origin: 'Eastern Europe',
    motivation: 'Financial Fraud / Cybercrime',
    targetSectors: ['Retail', 'Hospitality', 'Financial Services'],
    description: 'Commercially driven cybercrime syndicate operating sophisticated POS malware, ransomware delivery pipelines, and phishing lures disguised as USB flash drives.',
    associatedMalware: ['Remcos', 'Carbanak', 'GRIFFON'],
    mitreTechniques: ['T1566', 'T1055'],
    campaigns: [
      { name: 'POS Memory Scraper', date: 'Q1 2026', description: 'Injected memory scraping DLLs into point-of-sale checkout systems.' }
    ],
    relatedIOCs: ['malicious-domain.com'],
    firstObserved: '2015-05-12',
    lastObserved: '2026-08-25'
  }
];

export const mockMalwareList: Malware[] = [
  {
    id: 'emotet',
    name: 'Emotet',
    family: 'Emotet Botnet',
    type: 'Trojan',
    severity: 'HIGH',
    firstSeen: '2014-06-01',
    lastSeen: '2026-08-31',
    description: 'Polymorphic banking Trojan turned malware loader used to deliver ransomware, info-stealers, and lateral movement modules across enterprise networks.',
    hashes: {
      md5: '4a8f9c1b2d3e4f5a6b7c8d9e0f1a2b3c',
      sha1: '7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a',
      sha256: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'
    },
    associatedActors: ['APT28', 'Sandworm'],
    mitreTechniques: ['T1059', 'T1071', 'T1053'],
    campaigns: ['Operation Epoch 1', 'Global Invoice Phish 2026'],
    associatedIOCs: ['185.220.101.7', 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610']
  },
  {
    id: 'agenttesla',
    name: 'AgentTesla',
    family: 'AgentTesla Spyware',
    type: 'Information Stealer',
    severity: 'HIGH',
    firstSeen: '2014-11-20',
    lastSeen: '2026-08-30',
    description: '.NET based spyware and keylogger capable of harvesting web browser credentials, email passwords, FTP sessions, and desktop screenshots.',
    hashes: {
      md5: '9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
      sha1: '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b',
      sha256: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2'
    },
    associatedActors: ['Lazarus Group'],
    mitreTechniques: ['T1055', 'T1027'],
    campaigns: ['Purchase Order Lure 2026'],
    associatedIOCs: ['malicious-domain.com']
  },
  {
    id: 'formbook',
    name: 'Formbook',
    family: 'Formbook / XLoader',
    type: 'Information Stealer',
    severity: 'HIGH',
    firstSeen: '2016-02-15',
    lastSeen: '2026-08-29',
    description: 'Form grabber and stealer advertised on underground forums, capable of injecting into explorer.exe to steal form data and keystrokes.',
    hashes: {
      md5: '3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f',
      sha1: '2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c',
      sha256: 'c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0'
    },
    associatedActors: ['APT29'],
    mitreTechniques: ['T1055', 'T1071'],
    campaigns: ['Shipping Notification Campaign'],
    associatedIOCs: ['malicious-domain.com']
  },
  {
    id: 'remcos',
    name: 'Remcos',
    family: 'Remcos RAT',
    type: 'RAT',
    severity: 'MEDIUM',
    firstSeen: '2016-07-10',
    lastSeen: '2026-08-28',
    description: 'Commercial Remote Access Tool widely abused by threat actors to execute arbitrary commands, keylogging, and audio recording.',
    hashes: {
      md5: '7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a',
      sha1: '5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a',
      sha256: 'f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1'
    },
    associatedActors: ['FIN7'],
    mitreTechniques: ['T1059', 'T1071'],
    campaigns: ['Tax Audit Phishing 2026'],
    associatedIOCs: ['185.220.101.7']
  },
  {
    id: 'lockbit',
    name: 'LockBit 3.0',
    family: 'LockBit Ransomware',
    type: 'Ransomware',
    severity: 'CRITICAL',
    firstSeen: '2019-09-01',
    lastSeen: '2026-08-31',
    description: 'Self-spreading ransomware strain utilizing double extortion tactics (data exfiltration + file encryption) with high-speed multi-threaded encryption routines.',
    hashes: {
      md5: '1f2e3d4c5b6a7f8e9d0c1b2a3f4e5d6c',
      sha1: '8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b',
      sha256: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'
    },
    associatedActors: ['Sandworm'],
    mitreTechniques: ['T1486', 'T1059', 'T1055'],
    campaigns: ['Global Supply Chain Extortion'],
    associatedIOCs: ['b3f5c6d8e9a71029384756102938475610293847561029384756102938475610']
  }
];

export const mockCVEs: CVE[] = [
  {
    id: 'CVE-2024-3094',
    cvssScore: 10.0,
    severity: 'CRITICAL',
    publishedDate: '2024-03-29',
    description: 'Malicious code injection in XZ Utils versions 5.6.0 and 5.6.1 leading to unauthorized SSH authentication bypass and remote code execution.',
    affectedProducts: ['XZ Utils 5.6.0', 'XZ Utils 5.6.1', 'Debian Linux (Testing)', 'Fedora Rawhide', 'Arch Linux'],
    references: [
      'https://nvd.nist.gov/vuln/detail/CVE-2024-3094',
      'https://www.cisa.gov/news-events/alerts/2024/03/29/reported-supply-chain-compromise-affecting-xz-utils'
    ],
    cisaKev: true,
    wildExploitation: true,
    relatedMalware: ['Emotet', 'LockBit 3.0'],
    relatedActors: ['APT28', 'Sandworm'],
    mitigations: [
      'Revert XZ Utils package version immediately to 5.4.x stable.',
      'Audit SSH daemon logs for unexpected system systemd library calls.',
      'Check system packages against distribution security advisories.'
    ]
  },
  {
    id: 'CVE-2023-34362',
    cvssScore: 9.8,
    severity: 'CRITICAL',
    publishedDate: '2023-05-31',
    description: 'SQL injection vulnerability in MOVEit Transfer web application allowing an unauthenticated remote attacker to gain access to database content.',
    affectedProducts: ['MOVEit Transfer 2023.0.0', 'MOVEit Transfer 2022.1.x', 'MOVEit Transfer 2022.0.x'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-34362'],
    cisaKev: true,
    wildExploitation: true,
    relatedMalware: ['Formbook'],
    relatedActors: ['FIN7'],
    mitigations: [
      'Disable HTTP and HTTPS traffic to MOVEit Transfer environment.',
      'Apply MOVEit Transfer emergency patch release.',
      'Perform forensic search for human2.aspx files in webroot.'
    ]
  },
  {
    id: 'CVE-2024-21626',
    cvssScore: 8.6,
    severity: 'HIGH',
    publishedDate: '2024-01-31',
    description: 'Container breakout flaw in runc allowing attackers to leak file descriptors and gain full root filesystem access on the host node.',
    affectedProducts: ['runc <= 1.1.11', 'Docker Engine <= 25.0.1', 'Kubernetes Node Agents'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-21626'],
    cisaKev: false,
    wildExploitation: false,
    relatedMalware: ['AgentTesla'],
    relatedActors: ['Lazarus Group'],
    mitigations: [
      'Upgrade runc to version 1.1.12 or newer.',
      'Enforce AppArmor and SELinux container security profiles.'
    ]
  },
  {
    id: 'CVE-2023-4863',
    cvssScore: 8.8,
    severity: 'HIGH',
    publishedDate: '2023-09-12',
    description: 'Heap buffer overflow in libwebp in WebP Image format handling leading to arbitrary code execution upon loading crafted WebP image.',
    affectedProducts: ['Google Chrome < 116.0.5845.187', 'Mozilla Firefox < 117.0.1', 'Microsoft Edge'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-4863'],
    cisaKev: true,
    wildExploitation: true,
    relatedMalware: ['Remcos'],
    relatedActors: ['APT29'],
    mitigations: [
      'Update web browsers and image rendering desktop software.',
      'Filter incoming web traffic for corrupted WebP headers.'
    ]
  }
];

export const mockMITRETechniques: MITRETechnique[] = [
  {
    id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tactic: 'Execution',
    description: 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. Commands can be executed interactively or via automated scripts (PowerShell, Bash, CMD, Python).',
    platforms: ['Windows', 'Linux', 'macOS'],
    associatedMalware: ['Emotet', 'Remcos', 'LockBit 3.0'],
    associatedActors: ['APT28', 'Sandworm'],
    associatedIOCs: ['185.220.101.7', 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'],
    mitigations: [
      'Disable PowerShell v2 script runtime execution.',
      'Enforce PowerShell Constrained Language Mode via AppLocker.',
      'Enable Script Block Logging (Event ID 4104).'
    ]
  },
  {
    id: 'T1071',
    name: 'Application Layer Protocol',
    tactic: 'Command and Control',
    description: 'Adversaries may communicate using application layer protocols (HTTP/HTTPS, DNS, SMTP) to blend in with normal network traffic and evade perimeter security controls.',
    platforms: ['Windows', 'Linux', 'macOS', 'Network'],
    associatedMalware: ['Emotet', 'Formbook', 'Remcos'],
    associatedActors: ['APT28', 'APT29'],
    associatedIOCs: ['185.220.101.7', 'malicious-domain.com'],
    mitigations: [
      'Inspect encrypted TLS traffic using SSL/TLS proxy inspection.',
      'Use DNS sinkholing for newly registered domains.'
    ]
  },
  {
    id: 'T1053',
    name: 'Scheduled Task/Job',
    tactic: 'Persistence',
    description: 'Adversaries may abuse task scheduling functionality to execute malicious code on a defined schedule or upon system startup for persistent access.',
    platforms: ['Windows', 'Linux', 'macOS'],
    associatedMalware: ['Emotet'],
    associatedActors: ['APT28', 'APT29'],
    associatedIOCs: ['185.220.101.7'],
    mitigations: [
      'Restrict Task Scheduler creation rights to privileged accounts only.',
      'Monitor Windows Event ID 4698 (Scheduled task created).'
    ]
  },
  {
    id: 'T1486',
    name: 'Data Encrypted for Impact',
    tactic: 'Impact',
    description: 'Adversaries may encrypt data on target systems to interrupt availability of system and network resources using symmetric or asymmetric encryption keys.',
    platforms: ['Windows', 'Linux', 'macOS'],
    associatedMalware: ['LockBit 3.0'],
    associatedActors: ['Sandworm'],
    associatedIOCs: ['b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'],
    mitigations: [
      'Maintain immutable offline and air-gapped backups.',
      'Implement endpoint protection with anti-ransomware canary traps.'
    ]
  },
  {
    id: 'T1566',
    name: 'Phishing',
    tactic: 'Initial Access',
    description: 'Adversaries send malicious messages (spearphishing emails, links, attachments) to gain access to victim systems or steal sensitive credentials.',
    platforms: ['Windows', 'Linux', 'macOS', 'SaaS'],
    associatedMalware: ['AgentTesla', 'Formbook'],
    associatedActors: ['APT28', 'FIN7'],
    associatedIOCs: ['malicious-domain.com'],
    mitigations: [
      'Deploy email security gateway with DKIM, SPF, and DMARC enforcement.',
      'Conduct regular employee phishing simulation exercises.'
    ]
  },
  {
    id: 'T1055',
    name: 'Process Injection',
    tactic: 'Defense Evasion',
    description: 'Adversaries inject code into active processes to evade process-based defensive monitors and elevate access capabilities.',
    platforms: ['Windows', 'Linux', 'macOS'],
    associatedMalware: ['AgentTesla', 'Formbook', 'LockBit 3.0'],
    associatedActors: ['Lazarus Group', 'FIN7'],
    associatedIOCs: ['b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'],
    mitigations: [
      'Utilize Endpoint Detection & Response (EDR) with memory inspection capabilities.',
      'Enable Windows Exploit Guard features.'
    ]
  }
];

export const mockReports: ThreatReport[] = [
  {
    id: 'REP-2026-0891',
    title: 'Tor Exit Node Infrastructure Threat Briefing (185.220.101.7)',
    iocValue: '185.220.101.7',
    riskLevel: 'HIGH',
    createdAt: '2026-08-31T14:20:00Z',
    analyst: 'Alex Mercer (Lead CTI)',
    status: 'Published',
    summary: 'Comprehensive threat investigation on active C2 beaconing nodes originating from Germany-based Tor exit routing infrastructure associated with Emotet botnet clusters.',
    tlp: 'TLP:AMBER'
  },
  {
    id: 'REP-2026-0884',
    title: 'XZ Utils Backdoor (CVE-2024-3094) Supply Chain Impact',
    iocValue: 'CVE-2024-3094',
    riskLevel: 'CRITICAL',
    createdAt: '2026-08-30T10:15:00Z',
    analyst: 'Elena Rostova (Senior Malware Analyst)',
    status: 'Published',
    summary: 'Impact analysis and SIEM hunting queries for detected SSH authentication bypass signatures linked to compromised upstream tarballs.',
    tlp: 'TLP:RED'
  },
  {
    id: 'REP-2026-0872',
    title: 'AgentTesla Campaign Targeting Defense Contractors',
    iocValue: 'malicious-domain.com',
    riskLevel: 'MEDIUM',
    createdAt: '2026-08-28T16:45:00Z',
    analyst: 'Marcus Vance (SOC Tier 3)',
    status: 'Under Review',
    summary: 'Spear-phishing wave carrying ISO container attachments harboring compiled .NET keyloggers targeting maritime defense suppliers.',
    tlp: 'TLP:GREEN'
  },
  {
    id: 'REP-2026-0865',
    title: 'LockBit 3.0 Payload Execution Analysis',
    iocValue: 'b3f5c6d8e9...',
    riskLevel: 'HIGH',
    createdAt: '2026-08-25T09:30:00Z',
    analyst: 'Alex Mercer (Lead CTI)',
    status: 'Archived',
    summary: 'Static and dynamic sandbox analysis of double-extortion ransomware binaries featuring anti-debug hooks.',
    tlp: 'TLP:WHITE'
  }
];

export const mockTimelineEvents: TimelineEvent[] = [
  {
    id: 'evt-1',
    date: '2026-08-31 17:45',
    title: 'Malicious IP detected in Tor exit traffic',
    category: 'IOC',
    severity: 'HIGH',
    description: 'IP address 185.220.101.7 flagged by AbuseIPDB with 95/100 risk score after 400+ abuse submissions.',
    relatedEntity: '185.220.101.7',
    entityId: 'ioc-1'
  },
  {
    id: 'evt-2',
    date: '2026-08-31 16:10',
    title: 'Domain association confirmed for APT29 lure',
    category: 'Threat Actor',
    severity: 'MEDIUM',
    description: 'Passive DNS records link malicious-domain.com to historical infrastructure used by Cozy Bear.',
    relatedEntity: 'APT29',
    entityId: 'apt29'
  },
  {
    id: 'evt-3',
    date: '2026-08-30 22:30',
    title: 'LockBit 3.0 malware hash observed in wild',
    category: 'Malware',
    severity: 'CRITICAL',
    description: 'EDR telemetry detected execution attempt of ransomware binary matching SHA256 b3f5c6d8e9...',
    relatedEntity: 'LockBit 3.0',
    entityId: 'lockbit'
  },
  {
    id: 'evt-4',
    date: '2026-08-29 14:00',
    title: 'CVE exploitation reported in active campaigns',
    category: 'CVE',
    severity: 'CRITICAL',
    description: 'CISA added CVE-2024-3094 to Known Exploited Vulnerabilities catalog with mandatory mitigation deadline.',
    relatedEntity: 'CVE-2024-3094',
    entityId: 'CVE-2024-3094'
  },
  {
    id: 'evt-5',
    date: '2026-08-28 09:15',
    title: 'APT28 infrastructure node correlation discovered',
    category: 'Threat Actor',
    severity: 'HIGH',
    description: 'Threat hunting team mapped 14 active C2 domains resolving to 185.220.x.x CIDR block.',
    relatedEntity: 'APT28',
    entityId: 'apt28'
  }
];

export const mockUserProfile: UserProfile = {
  name: 'Alex Mercer',
  email: 'alex.mercer@cyber-soc.io',
  role: 'Lead Threat Intelligence Analyst',
  avatar: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150',
  mfaEnabled: true,
  apiKeys: {
    virusTotal: 'vt_api_key_live_********************',
    abuseIPDB: 'abuse_key_prod_******************',
    shodan: 'shodan_key_v2_********************'
  },
  notifications: {
    criticalAlerts: true,
    weeklyDigest: true,
    cveUpdates: false
  }
};

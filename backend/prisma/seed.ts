import { PrismaClient, UserRole, RiskLevel, IOCType, NewsCategory, MalwareType } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

async function main() {
  console.log('🌱 Starting Prisma database seeding for Threat Actors & CTI Relationships...');

  const salt = await bcrypt.genSalt(10);
  const passwordHash = await bcrypt.hash('AnalystPassword123!', salt);
  const adminPasswordHash = await bcrypt.hash('AdminPassword123!', salt);

  // Seed default analyst user
  const analyst = await prisma.user.upsert({
    where: { email: 'analyst@cyber-soc.io' },
    update: {},
    create: {
      name: 'Alex Mercer',
      email: 'analyst@cyber-soc.io',
      passwordHash,
      role: UserRole.ANALYST,
      isActive: true,
    },
  });

  // Seed default admin user
  const admin = await prisma.user.upsert({
    where: { email: 'admin@cyber-soc.io' },
    update: {},
    create: {
      name: 'SOC Administrator',
      email: 'admin@cyber-soc.io',
      passwordHash: adminPasswordHash,
      role: UserRole.ADMIN,
      isActive: true,
    },
  });

  console.log(`✅ Seeded users: Analyst (${analyst.email}), Admin (${admin.email})`);

  // Seed Malware Families
  const emotet = await prisma.malwareFamily.upsert({
    where: { name: 'Emotet' },
    update: {
      aliases: ['Geodo', 'Heodo'],
      familyType: MalwareType.BOTNET,
      platforms: ['Windows'],
      capabilities: ['Polymorphic Loader', 'Credential Access', 'Spam Relay', 'Lateral Movement'],
      tags: ['Botnet', 'Banking Trojan', 'Loader'],
      confidence: 'HIGH',
    },
    create: {
      name: 'Emotet',
      aliases: ['Geodo', 'Heodo'],
      family: 'Emotet Botnet',
      type: 'Botnet',
      familyType: MalwareType.BOTNET,
      severity: RiskLevel.HIGH,
      description: 'Polymorphic banking Trojan turned malware loader used to deliver ransomware, info-stealers, and lateral movement modules.',
      platforms: ['Windows'],
      capabilities: ['Polymorphic Loader', 'Credential Access', 'Spam Relay', 'Lateral Movement'],
      tags: ['Botnet', 'Banking Trojan', 'Loader'],
      confidence: 'HIGH',
      hashes: {
        md5: '4a8f9c1b2d3e4f5a6b7c8d9e0f1a2b3c',
        sha1: '7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a',
        sha256: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610'
      },
      firstSeen: new Date('2014-06-01'),
      lastSeen: new Date('2026-08-31'),
    },
  });

  const agentTesla = await prisma.malwareFamily.upsert({
    where: { name: 'AgentTesla' },
    update: {
      aliases: ['Agent Tesla', 'TeslaSpy'],
      familyType: MalwareType.INFORMATION_STEALER,
      platforms: ['Windows', '.NET Framework'],
      capabilities: ['Keylogging', 'Browser Credential Stealer', 'Screenshot Capture', 'FTP/SMTP Exfiltration'],
      tags: ['Spyware', 'Info-Stealer', 'Keylogger'],
      confidence: 'HIGH',
    },
    create: {
      name: 'AgentTesla',
      aliases: ['Agent Tesla', 'TeslaSpy'],
      family: 'AgentTesla Spyware',
      type: 'Information Stealer',
      familyType: MalwareType.INFORMATION_STEALER,
      severity: RiskLevel.HIGH,
      description: '.NET based spyware and keylogger capable of harvesting web browser credentials, email passwords, and FTP sessions.',
      platforms: ['Windows', '.NET Framework'],
      capabilities: ['Keylogging', 'Browser Credential Stealer', 'Screenshot Capture', 'FTP/SMTP Exfiltration'],
      tags: ['Spyware', 'Info-Stealer', 'Keylogger'],
      confidence: 'HIGH',
      hashes: {
        md5: '9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
        sha1: '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b',
        sha256: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2'
      },
      firstSeen: new Date('2014-11-20'),
      lastSeen: new Date('2026-08-30'),
    },
  });

  const formbook = await prisma.malwareFamily.upsert({
    where: { name: 'Formbook' },
    update: {
      aliases: ['XLoader'],
      familyType: MalwareType.STEALER,
      platforms: ['Windows', 'macOS'],
      capabilities: ['Form Grabbing', 'Keystroke Logging', 'Explorer Process Injection', 'Clipboard Stealing'],
      tags: ['Stealer', 'Form Grabber'],
      confidence: 'HIGH',
    },
    create: {
      name: 'Formbook',
      aliases: ['XLoader'],
      family: 'Formbook / XLoader',
      type: 'Information Stealer',
      familyType: MalwareType.STEALER,
      severity: RiskLevel.HIGH,
      description: 'Form grabber and stealer advertised on underground forums, capable of injecting into explorer.exe to steal form data.',
      platforms: ['Windows', 'macOS'],
      capabilities: ['Form Grabbing', 'Keystroke Logging', 'Explorer Process Injection', 'Clipboard Stealing'],
      tags: ['Stealer', 'Form Grabber'],
      confidence: 'HIGH',
      firstSeen: new Date('2016-02-15'),
      lastSeen: new Date('2026-08-29'),
    },
  });

  const remcos = await prisma.malwareFamily.upsert({
    where: { name: 'Remcos' },
    update: {
      aliases: ['Remcos RAT', 'RemcosRAT'],
      familyType: MalwareType.RAT,
      platforms: ['Windows'],
      capabilities: ['Remote Desktop Control', 'Audio Recording', 'Process Execution', 'Keystroke Logging'],
      tags: ['RAT', 'Remote Access'],
      confidence: 'HIGH',
    },
    create: {
      name: 'Remcos',
      aliases: ['Remcos RAT', 'RemcosRAT'],
      family: 'Remcos RAT',
      type: 'RAT',
      familyType: MalwareType.RAT,
      severity: RiskLevel.MEDIUM,
      description: 'Commercial Remote Access Tool widely abused by threat actors to execute arbitrary commands and keylogging.',
      platforms: ['Windows'],
      capabilities: ['Remote Desktop Control', 'Audio Recording', 'Process Execution', 'Keystroke Logging'],
      tags: ['RAT', 'Remote Access'],
      confidence: 'HIGH',
      firstSeen: new Date('2016-07-10'),
      lastSeen: new Date('2026-08-28'),
    },
  });

  const lockbit = await prisma.malwareFamily.upsert({
    where: { name: 'LockBit 3.0' },
    update: {
      aliases: ['LockBit Black', 'ABCD Ransomware'],
      familyType: MalwareType.RANSOMWARE,
      platforms: ['Windows', 'Linux', 'ESXi'],
      capabilities: ['AES-256 Encryption', 'Double Extortion', 'Shadow Copy Deletion', 'Self-Propagation'],
      tags: ['Ransomware', 'RaaS', 'Extortion'],
      confidence: 'HIGH',
    },
    create: {
      name: 'LockBit 3.0',
      aliases: ['LockBit Black', 'ABCD Ransomware'],
      family: 'LockBit Ransomware',
      type: 'Ransomware',
      familyType: MalwareType.RANSOMWARE,
      severity: RiskLevel.CRITICAL,
      description: 'Self-spreading ransomware strain utilizing double extortion tactics with high-speed multi-threaded encryption routines.',
      platforms: ['Windows', 'Linux', 'ESXi'],
      capabilities: ['AES-256 Encryption', 'Double Extortion', 'Shadow Copy Deletion', 'Self-Propagation'],
      tags: ['Ransomware', 'RaaS', 'Extortion'],
      confidence: 'HIGH',
      firstSeen: new Date('2019-09-01'),
      lastSeen: new Date('2026-08-31'),
    },
  });

  // Seed baseline IOC (185.220.101.7)
  const ioc185 = await prisma.iOC.upsert({
    where: {
      normalizedValue_type: {
        normalizedValue: '185.220.101.7',
        type: IOCType.IPv4,
      },
    },
    update: {},
    create: {
      value: '185.220.101.7',
      type: IOCType.IPv4,
      normalizedValue: '185.220.101.7',
      riskScore: 85,
      riskLevel: RiskLevel.HIGH,
      sources: {
        virusTotal: { status: 'SUCCESS', detections: 14, total: 90, malicious: 14 },
        abuseIPDB: { status: 'SUCCESS', score: 100, totalReports: 42 },
        otx: { status: 'SUCCESS', sightings: 8, pulsesCount: 5 }
      },
      malware: ['Emotet', 'Remcos'],
      threatActors: ['DRAGONFORCE MALAYSIA', 'APT28'],
      mitreTechniques: ['T1059', 'T1071'],
      firstSeen: new Date('2024-01-15'),
      lastSeen: new Date('2026-08-29'),
      analysisCount: 3,
    },
  });

  // Seed Threat Actors
  const dragonforce = await prisma.threatActor.upsert({
    where: { name: 'DRAGONFORCE MALAYSIA' },
    update: {
      aliases: ['Group-DRAGONFORCE MALAYSIA', 'DragonForce MY'],
      riskLevel: RiskLevel.HIGH,
      origin: 'Malaysia',
      motivation: 'Cyber Espionage / Hacktivism',
      targetSectors: ['Defense', 'Technology', 'Government'],
      description: 'Pro-Palestinian hacktivist and cyber espionage collective known for targeting governmental and defense organizations across Southeast Asia and the Middle East.',
    },
    create: {
      name: 'DRAGONFORCE MALAYSIA',
      aliases: ['Group-DRAGONFORCE MALAYSIA', 'DragonForce MY'],
      riskLevel: RiskLevel.HIGH,
      origin: 'Malaysia',
      motivation: 'Cyber Espionage / Hacktivism',
      targetSectors: ['Defense', 'Technology', 'Government'],
      description: 'Pro-Palestinian hacktivist and cyber espionage collective known for targeting governmental and defense organizations across Southeast Asia and the Middle East.',
      firstObserved: new Date('2021-06-01'),
      lastObserved: new Date('2026-08-30'),
      confidence: 'HIGH',
    },
  });

  const apt28 = await prisma.threatActor.upsert({
    where: { name: 'APT28' },
    update: {},
    create: {
      name: 'APT28',
      aliases: ['Fancy Bear', 'Strontium', 'Pawn Storm', 'Sednit'],
      riskLevel: RiskLevel.HIGH,
      origin: 'Russia',
      motivation: 'Cyber Espionage / State-Sponsored',
      targetSectors: ['Government', 'Defense', 'Energy', 'NATO Financials'],
      description: 'APT28 is a sophisticated threat group operating since at least 2004. Known for spear-phishing campaigns and targeted exploits against government targets globally.',
      firstObserved: new Date('2004-03-15'),
      lastObserved: new Date('2026-08-29'),
      confidence: 'HIGH',
    },
  });

  const lazarus = await prisma.threatActor.upsert({
    where: { name: 'Lazarus Group' },
    update: {},
    create: {
      name: 'Lazarus Group',
      aliases: ['Hidden Cobra', 'Zinc', 'APT38', 'Guardians of Peace'],
      riskLevel: RiskLevel.HIGH,
      origin: 'North Korea',
      motivation: 'Financial Theft / Espionage',
      targetSectors: ['Cryptocurrency Exchanges', 'Banking', 'Defense Technology'],
      description: 'State-backed cybercrime organisation responsible for high-profile financial heists, cryptocurrency bridge exploits, and destructive wiper attacks.',
      firstObserved: new Date('2009-07-04'),
      lastObserved: new Date('2026-08-30'),
      confidence: 'HIGH',
    },
  });

  const apt29 = await prisma.threatActor.upsert({
    where: { name: 'APT29' },
    update: {},
    create: {
      name: 'APT29',
      aliases: ['Cozy Bear', 'Nobelium', 'Midnight Blizzard'],
      riskLevel: RiskLevel.MEDIUM,
      origin: 'Russia',
      motivation: 'Intelligence Gathering',
      targetSectors: ['State Dept', 'Think Tanks', 'IT Managed Service Providers'],
      description: 'Highly stealthy state-sponsored espionage group specializing in supply chain compromises, cloud token theft, and persistent kerberoasting.',
      firstObserved: new Date('2008-11-20'),
      lastObserved: new Date('2026-08-28'),
      confidence: 'HIGH',
    },
  });

  const sandworm = await prisma.threatActor.upsert({
    where: { name: 'Sandworm Group' },
    update: {},
    create: {
      name: 'Sandworm Group',
      aliases: ['TeleBots', 'Voodoo Bear', 'Iridium'],
      riskLevel: RiskLevel.CRITICAL,
      origin: 'Russia',
      motivation: 'Sabotage / Destructive Operations',
      targetSectors: ['Critical Infrastructure', 'Power Grids', 'Telecommunications'],
      description: 'Infamous military cyber unit known for deploying destructive malware (NotPetya, Industroyer) and targeting critical public utilities.',
      firstObserved: new Date('2014-01-10'),
      lastObserved: new Date('2026-08-31'),
      confidence: 'HIGH',
    },
  });

  const fin7 = await prisma.threatActor.upsert({
    where: { name: 'FIN7' },
    update: {},
    create: {
      name: 'FIN7',
      aliases: ['Carbanak', 'Sangma', 'Elbrus'],
      riskLevel: RiskLevel.MEDIUM,
      origin: 'Eastern Europe',
      motivation: 'Financial Fraud / Cybercrime',
      targetSectors: ['Retail', 'Hospitality', 'Financial Services'],
      description: 'Commercially driven cybercrime syndicate operating sophisticated POS malware, ransomware delivery pipelines, and phishing lures.',
      firstObserved: new Date('2015-05-12'),
      lastObserved: new Date('2026-08-25'),
      confidence: 'HIGH',
    },
  });

  // Connect Threat Actors to Malware Families
  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: dragonforce.id, malwareId: emotet.id } },
    update: {},
    create: {
      threatActorId: dragonforce.id,
      malwareId: emotet.id,
      confidence: 'MEDIUM',
      source: 'External CTI Report',
      relationshipType: 'uses',
    },
  });

  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: apt28.id, malwareId: emotet.id } },
    update: {},
    create: {
      threatActorId: apt28.id,
      malwareId: emotet.id,
      confidence: 'HIGH',
      source: 'MITRE ATT&CK',
      relationshipType: 'uses',
    },
  });

  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: lazarus.id, malwareId: agentTesla.id } },
    update: {},
    create: {
      threatActorId: lazarus.id,
      malwareId: agentTesla.id,
      confidence: 'HIGH',
      source: 'MITRE ATT&CK',
      relationshipType: 'uses',
    },
  });

  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: apt29.id, malwareId: formbook.id } },
    update: {},
    create: {
      threatActorId: apt29.id,
      malwareId: formbook.id,
      confidence: 'HIGH',
      source: 'MITRE ATT&CK',
      relationshipType: 'uses',
    },
  });

  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: sandworm.id, malwareId: lockbit.id } },
    update: {},
    create: {
      threatActorId: sandworm.id,
      malwareId: lockbit.id,
      confidence: 'HIGH',
      source: 'MITRE ATT&CK',
      relationshipType: 'uses',
    },
  });

  await prisma.threatActorMalware.upsert({
    where: { threatActorId_malwareId: { threatActorId: fin7.id, malwareId: remcos.id } },
    update: {},
    create: {
      threatActorId: fin7.id,
      malwareId: remcos.id,
      confidence: 'HIGH',
      source: 'MITRE ATT&CK',
      relationshipType: 'uses',
    },
  });

  // Connect Threat Actors to Techniques
  const techniquesToSeed = [
    { tech: 'T1059', name: 'Command and Scripting Interpreter', actorId: dragonforce.id },
    { tech: 'T1071', name: 'Application Layer Protocol', actorId: dragonforce.id },
    { tech: 'T1059', name: 'Command and Scripting Interpreter', actorId: apt28.id },
    { tech: 'T1071', name: 'Application Layer Protocol', actorId: apt28.id },
    { tech: 'T1566', name: 'Phishing', actorId: apt28.id },
    { tech: 'T1055', name: 'Process Injection', actorId: lazarus.id },
    { tech: 'T1027', name: 'Obfuscated Files or Information', actorId: lazarus.id },
    { tech: 'T1486', name: 'Data Encrypted for Impact', actorId: sandworm.id },
  ];

  for (const t of techniquesToSeed) {
    const dbTech = await prisma.mitreTechnique.findUnique({ where: { externalId: t.tech } });
    await prisma.threatActorTechnique.upsert({
      where: { threatActorId_externalId: { threatActorId: t.actorId, externalId: t.tech } },
      update: {},
      create: {
        threatActorId: t.actorId,
        techniqueId: dbTech?.id || null,
        externalId: t.tech,
        confidence: 'HIGH',
        source: 'MITRE ATT&CK',
        evidence: `${t.tech} - ${t.name} technique observed in campaign activity.`,
      },
    });
  }

  // Connect Threat Actors to IOCs
  await prisma.threatActorIOC.upsert({
    where: { threatActorId_iocId: { threatActorId: dragonforce.id, iocId: ioc185.id } },
    update: {},
    create: {
      threatActorId: dragonforce.id,
      iocId: ioc185.id,
      confidence: 'MEDIUM',
      source: 'AlienVault OTX',
      relationshipType: 'associated_infrastructure',
      firstSeen: new Date('2024-01-15'),
      lastSeen: new Date('2026-08-29'),
    },
  });

  await prisma.threatActorIOC.upsert({
    where: { threatActorId_iocId: { threatActorId: apt28.id, iocId: ioc185.id } },
    update: {},
    create: {
      threatActorId: apt28.id,
      iocId: ioc185.id,
      confidence: 'HIGH',
      source: 'OTX Pulse / CTI Correlation',
      relationshipType: 'c2_server',
      firstSeen: new Date('2024-02-01'),
      lastSeen: new Date('2026-08-29'),
    },
  });

  // Connect Malware Families to IOCs
  await prisma.malwareIOC.upsert({
    where: { malwareId_iocId: { malwareId: emotet.id, iocId: ioc185.id } },
    update: {},
    create: {
      malwareId: emotet.id,
      iocId: ioc185.id,
      confidence: 'HIGH',
      source: 'VirusTotal',
      relationshipType: 'C2',
      firstSeen: new Date('2024-01-15'),
      lastSeen: new Date('2026-08-29'),
    },
  });

  await prisma.malwareIOC.upsert({
    where: { malwareId_iocId: { malwareId: remcos.id, iocId: ioc185.id } },
    update: {},
    create: {
      malwareId: remcos.id,
      iocId: ioc185.id,
      confidence: 'HIGH',
      source: 'AlienVault OTX',
      relationshipType: 'PAYLOAD',
      firstSeen: new Date('2024-02-10'),
      lastSeen: new Date('2026-08-28'),
    },
  });

  // Connect Malware Families to MITRE Techniques
  const malwareTechniquesToSeed = [
    { tech: 'T1059', name: 'Command and Scripting Interpreter', malwareId: emotet.id },
    { tech: 'T1071', name: 'Application Layer Protocol', malwareId: emotet.id },
    { tech: 'T1055', name: 'Process Injection', malwareId: agentTesla.id },
    { tech: 'T1027', name: 'Obfuscated Files or Information', malwareId: agentTesla.id },
    { tech: 'T1055', name: 'Process Injection', malwareId: formbook.id },
    { tech: 'T1071', name: 'Application Layer Protocol', malwareId: remcos.id },
    { tech: 'T1486', name: 'Data Encrypted for Impact', malwareId: lockbit.id },
  ];

  for (const mt of malwareTechniquesToSeed) {
    const dbTech = await prisma.mitreTechnique.findUnique({ where: { externalId: mt.tech } });
    await prisma.malwareTechnique.upsert({
      where: { malwareId_externalId: { malwareId: mt.malwareId, externalId: mt.tech } },
      update: {},
      create: {
        malwareId: mt.malwareId,
        techniqueId: dbTech?.id || null,
        externalId: mt.tech,
        confidence: 'HIGH',
        source: 'MITRE ATT&CK',
        evidence: `${mt.tech} - ${mt.name} observed during malware payload execution analysis.`,
      },
    });
  }

  // Seed DEMO Campaigns for select actors (so count becomes dynamic and accurate when campaigns exist)
  await prisma.campaign.upsert({
    where: { name: 'Operation DFK-Storm' },
    update: {},
    create: {
      name: 'Operation DFK-Storm',
      description: 'Targeted spear-phishing and web vulnerability exploitation against Southeast Asian defense contractors.',
      threatActorId: dragonforce.id,
      startDate: new Date('2025-11-01'),
      endDate: new Date('2026-04-15'),
      targetedSectors: ['Defense', 'Technology'],
      targetedRegions: ['Southeast Asia'],
      confidence: 'MEDIUM',
      sources: { report: 'CTI-REP-2026-04' },
    },
  });

  await prisma.campaign.upsert({
    where: { name: 'Operation Polar Storm' },
    update: {},
    create: {
      name: 'Operation Polar Storm',
      description: 'Targeted European energy grid suppliers via compromised VPN appliances.',
      threatActorId: apt28.id,
      startDate: new Date('2026-04-01'),
      endDate: new Date('2026-07-30'),
      targetedSectors: ['Government', 'Energy'],
      targetedRegions: ['Europe'],
      confidence: 'HIGH',
      sources: { report: 'CTI-REP-2026-07' },
    },
  });

  // Seed DEMO Cybersecurity News Articles
  const newsSeedItems = [
    {
      title: 'CISA Releases Advisory on Active Exploitation of Critical Infrastructure VPN Appliances',
      canonicalUrl: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-250a',
      sourceName: 'CISA Cybersecurity Advisories',
      sourceUrl: 'https://www.cisa.gov/cybersecurity-advisories',
      summary: 'CISA, NSA, and international partners have issued a joint advisory warning of state-sponsored threat actors actively exploiting unpatched perimeter appliances using zero-day credentials.',
      content: 'State-sponsored threat groups including APT28 and Sandworm Group have been observed exploiting known zero-day vulnerabilities in enterprise perimeter VPN appliances. CISA strongly urges administrators to apply vendor security updates immediately and audit active user session tokens.',
      publishedAt: new Date('2026-09-02T10:00:00Z'),
      category: NewsCategory.GOVERNMENT_ADVISORY,
      tags: ['Government Advisory', 'Zero-Day', 'APT / Threat Actor'],
      cveIds: ['CVE-2024-3400', 'CVE-2024-21887'],
      threatActors: ['APT28', 'Sandworm Group'],
      malwareNames: ['Emotet'],
      mitreTechniques: ['T1059', 'T1071'],
      contentHash: 'hash_cisa_aa26_250a',
    },
    {
      title: 'LockBit 3.0 Ransomware Syndicate Targets Global Healthcare Networks via Phishing Lures',
      canonicalUrl: 'https://www.bleepingcomputer.com/news/security/lockbit-ransomware-surge-healthcare-2026/',
      sourceName: 'BleepingComputer News',
      sourceUrl: 'https://www.bleepingcomputer.com',
      summary: 'Security researchers have identified a renewed campaign by LockBit affiliates deploying custom PowerShell loaders to encrypt healthcare internal storage backends.',
      content: 'LockBit 3.0 operators are leveraging weaponized document attachments disguised as medical billing updates. Upon execution, the payload launches obfuscated PowerShell scripts to harvest local memory credentials before deploying high-speed double extortion ransomware.',
      publishedAt: new Date('2026-09-01T14:30:00Z'),
      category: NewsCategory.RANSOMWARE,
      tags: ['Ransomware', 'Phishing', 'Malware'],
      cveIds: ['CVE-2023-38831'],
      threatActors: ['Lazarus Group'],
      malwareNames: ['LockBit 3.0', 'AgentTesla'],
      mitreTechniques: ['T1055', 'T1486'],
      contentHash: 'hash_lockbit_surge_2026',
    },
    {
      title: 'Critical RCE Vulnerability Discovered in Popular Open-Source Web Framework',
      canonicalUrl: 'https://thehackernews.com/2026/08/critical-rce-vulnerability-framework.html',
      sourceName: 'The Hacker News',
      sourceUrl: 'https://thehackernews.com',
      summary: 'A maximum severity Remote Code Execution vulnerability (CVSS 9.8) allows unauthenticated remote attackers to execute arbitrary code via malformed JSON body headers.',
      content: 'Security researchers disclosed a flaw affecting versions prior to 4.2.1. Attackers can bypass deserialization filters to spawn reverse shells. Proof-of-concept exploits are already available online.',
      publishedAt: new Date('2026-08-30T09:15:00Z'),
      category: NewsCategory.VULNERABILITY,
      tags: ['Vulnerability', 'Zero-Day'],
      cveIds: ['CVE-2026-1189'],
      threatActors: [],
      malwareNames: [],
      mitreTechniques: ['T1059.001'],
      contentHash: 'hash_thn_rce_2026',
    },
  ];

  for (const item of newsSeedItems) {
    await prisma.newsArticle.upsert({
      where: { canonicalUrl: item.canonicalUrl },
      update: {},
      create: item,
    });
  }

  console.log('✅ Threat Actor & News Intelligence seed completed successfully!');
}

main()
  .catch((e) => {
    console.error('❌ Seeding error:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });

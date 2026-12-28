import { NewsCategory } from '@prisma/client';

export interface ExtractedEntities {
  category: NewsCategory;
  tags: string[];
  cveIds: string[];
  threatActors: string[];
  malwareNames: string[];
  mitreTechniques: string[];
  contentHash: string;
}

const KNOWN_THREAT_ACTORS = [
  'DRAGONFORCE MALAYSIA',
  'APT28',
  'Lazarus Group',
  'APT29',
  'Sandworm Group',
  'FIN7',
  'Fancy Bear',
  'Cozy Bear',
  'Midnight Blizzard',
  'Strontium',
  'Hidden Cobra',
  'Kimsuky',
  'APT41',
  'Volt Typhoon',
  'Salt Typhoon',
  'Scattered Spider',
  'LockBit',
];

const KNOWN_MALWARE_FAMILIES = [
  'Emotet',
  'AgentTesla',
  'Formbook',
  'Remcos',
  'LockBit 3.0',
  'LockBit',
  'Qakbot',
  'Qbot',
  'Cobalt Strike',
  'AsyncRAT',
  'RedLine',
  'XLoader',
  'Pikabot',
  'Bumblebee',
  'IcedID',
  'TrickBot',
  'RCRUS',
  'BlackCat',
  'ALPHV',
];

function generateContentHash(title: string, link: string): string {
  let hash = 0;
  const str = `${title.toLowerCase().trim()}|${link.toLowerCase().trim()}`;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = (hash << 5) - hash + char;
    hash |= 0; // Convert to 32bit integer
  }
  return `hash_${Math.abs(hash).toString(36)}`;
}

export function extractEntitiesAndCategory(
  title: string,
  summary: string,
  link: string,
  defaultCategory: string = 'GENERAL'
): ExtractedEntities {
  const combinedText = `${title} ${summary}`.toUpperCase();
  const lowerText = `${title} ${summary}`.toLowerCase();

  // Extract CVEs
  const cveMatches = combinedText.match(/\bCVE-\d{4}-\d{4,7}\b/g) || [];
  const cveIds = Array.from(new Set(cveMatches));

  // Extract MITRE Techniques
  const mitreMatches = combinedText.match(/\bT\d{4}(?:\.\d{3})?\b/g) || [];
  const mitreTechniques = Array.from(new Set(mitreMatches));

  // Extract Threat Actors
  const threatActors: string[] = [];
  for (const actor of KNOWN_THREAT_ACTORS) {
    if (combinedText.includes(actor.toUpperCase())) {
      threatActors.push(actor);
    }
  }

  // Extract Malware Families
  const malwareNames: string[] = [];
  for (const malware of KNOWN_MALWARE_FAMILIES) {
    if (combinedText.includes(malware.toUpperCase())) {
      malwareNames.push(malware);
    }
  }

  // Auto-generate Tags
  const tagsSet = new Set<string>();
  if (cveIds.length > 0) tagsSet.add('Vulnerability');
  if (threatActors.length > 0) tagsSet.add('APT / Threat Actor');
  if (malwareNames.length > 0) tagsSet.add('Malware');
  if (mitreTechniques.length > 0) tagsSet.add('MITRE ATT&CK');

  if (/\b(ransomware|extortion|lockbit|blackcat|alphv|clop)\b/i.test(lowerText)) tagsSet.add('Ransomware');
  if (/\b(zero-day|0-day|kev|known exploited)\b/i.test(lowerText)) tagsSet.add('Zero-Day');
  if (/\b(cisa|advisory|us-cert|nsa|fbi)\b/i.test(lowerText)) tagsSet.add('Government Advisory');
  if (/\b(phishing|credential|spear-phishing)\b/i.test(lowerText)) tagsSet.add('Phishing');
  if (/\b(cloud|aws|azure|gcp|kubernetes)\b/i.test(lowerText)) tagsSet.add('Cloud Security');

  // Category Classification Heuristics
  let category: NewsCategory = (defaultCategory as NewsCategory) || NewsCategory.GENERAL;

  if (/\b(cisa|us-cert|advisory|warning|alert|gov)\b/i.test(lowerText)) {
    category = NewsCategory.GOVERNMENT_ADVISORY;
  } else if (/\b(ransomware|extortion|lockbit|blackcat|clop)\b/i.test(lowerText)) {
    category = NewsCategory.RANSOMWARE;
  } else if (cveIds.length > 0 || /\b(vulnerab|cve|patch|flaw|buffer overflow|rce|zero-day)\b/i.test(lowerText)) {
    category = NewsCategory.VULNERABILITY;
  } else if (malwareNames.length > 0 || /\b(malware|trojan|stealer|rat|backdoor|loader|spyware)\b/i.test(lowerText)) {
    category = NewsCategory.MALWARE;
  } else if (threatActors.length > 0 || /\b(apt\d+|espionage|state-sponsored|lazarus|dragonforce)\b/i.test(lowerText)) {
    category = NewsCategory.THREAT_ACTOR;
  } else if (/\b(breach|leak|data leak|stolen database|records exposed)\b/i.test(lowerText)) {
    category = NewsCategory.DATA_BREACH;
  } else if (/\b(phishing|spear-phishing|lure|credential harvesting)\b/i.test(lowerText)) {
    category = NewsCategory.PHISHING;
  }

  const contentHash = generateContentHash(title, link);

  return {
    category,
    tags: Array.from(tagsSet),
    cveIds,
    threatActors: Array.from(new Set(threatActors)),
    malwareNames: Array.from(new Set(malwareNames)),
    mitreTechniques,
    contentHash,
  };
}

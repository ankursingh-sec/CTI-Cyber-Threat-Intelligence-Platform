import fs from 'fs';
import path from 'path';
import { prisma } from '../config/prisma.js';
import { logger } from '../utils/logger.js';

const MITRE_STIX_URL =
  'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json';

const TACTIC_NAME_MAP: Record<string, string> = {
  reconnaissance: 'Reconnaissance',
  'resource-development': 'Resource Development',
  'initial-access': 'Initial Access',
  execution: 'Execution',
  persistence: 'Persistence',
  'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion',
  'credential-access': 'Credential Access',
  discovery: 'Discovery',
  'lateral-movement': 'Lateral Movement',
  collection: 'Collection',
  'command-and-control': 'Command and Control',
  exfiltration: 'Exfiltration',
  impact: 'Impact',
};

export interface SyncStats {
  techniquesCount: number;
  subTechniquesCount: number;
  groupsCount: number;
  softwareCount: number;
  relationshipsCount: number;
  durationMs: number;
}

export async function fetchMitreStixData(customSourceUrlOrPath?: string): Promise<any> {
  const target = customSourceUrlOrPath || MITRE_STIX_URL;

  if (target.startsWith('http://') || target.startsWith('https://')) {
    logger.info(`Fetching MITRE STIX data from ${target}`);
    const response = await fetch(target, {
      headers: { Accept: 'application/json' },
    });
    if (!response.ok) {
      throw new Error(`HTTP error fetching STIX data: ${response.status} ${response.statusText}`);
    }
    return await response.json();
  }

  const absolutePath = path.isAbsolute(target) ? target : path.join(process.cwd(), target);
  logger.info(`Reading MITRE STIX data from local file ${absolutePath}`);
  const content = fs.readFileSync(absolutePath, 'utf-8');
  return JSON.parse(content);
}

export async function importMitreStixData(stixData: any): Promise<SyncStats> {
  const startTime = Date.now();
  logger.info('MITRE_SYNC_STARTED');

  if (!stixData || !Array.isArray(stixData.objects)) {
    logger.error('MITRE_SYNC_FAILED: Invalid STIX bundle format');
    throw new Error('Invalid STIX data format. Expected bundle with objects array.');
  }

  const objects = stixData.objects;

  // 1. STIX ID to externalId lookup map
  const stixToExternalIdMap = new Map<string, string>();

  // Parsed collections
  const techniquesToUpsert: Array<{
    externalId: string;
    name: string;
    description: string | null;
    type: string;
    isSubTechnique: boolean;
    parentTechniqueId: string | null;
    tactics: string[];
    url: string | null;
  }> = [];

  const groupsToUpsert: Array<{
    externalId: string;
    name: string;
    description: string | null;
    aliases: string[];
    url: string | null;
  }> = [];

  const softwareToUpsert: Array<{
    externalId: string;
    name: string;
    description: string | null;
    aliases: string[];
    type: string;
    url: string | null;
  }> = [];

  const rawRelationships: Array<{
    sourceRef: string;
    targetRef: string;
    relationshipType: string;
    description: string | null;
  }> = [];

  let subTechniquesCount = 0;

  // Pass 1: Parse techniques, groups, and software
  for (const obj of objects) {
    if (obj.revoked || obj.x_mitre_deprecated) {
      continue; // Skip revoked or deprecated objects
    }

    const mitreRef = obj.external_references?.find(
      (ref: any) => ref.source_name === 'mitre-attack'
    );
    const externalId = mitreRef?.external_id || obj.id;
    const url = mitreRef?.url || null;

    if (obj.type === 'attack-pattern') {
      const isSubTechnique = Boolean(obj.x_mitre_is_subtechnique);
      let parentTechniqueId: string | null = null;

      if (isSubTechnique && externalId.includes('.')) {
        parentTechniqueId = externalId.split('.')[0];
        subTechniquesCount++;
      }

      // Map kill_chain_phases to formatted tactic names
      const tacticsSet = new Set<string>();
      if (Array.isArray(obj.kill_chain_phases)) {
        for (const phase of obj.kill_chain_phases) {
          if (phase.kill_chain_name === 'mitre-attack') {
            const rawPhaseName = phase.phase_name?.toLowerCase();
            const formatted = TACTIC_NAME_MAP[rawPhaseName] || rawPhaseName;
            if (formatted) tacticsSet.add(formatted);
          }
        }
      }

      stixToExternalIdMap.set(obj.id, externalId);
      techniquesToUpsert.push({
        externalId,
        name: obj.name || 'Unnamed Technique',
        description: obj.description || null,
        type: 'attack-pattern',
        isSubTechnique,
        parentTechniqueId,
        tactics: Array.from(tacticsSet),
        url,
      });
    } else if (obj.type === 'intrusion-set') {
      const aliases = Array.isArray(obj.aliases) ? obj.aliases : [];
      stixToExternalIdMap.set(obj.id, externalId);

      groupsToUpsert.push({
        externalId,
        name: obj.name || 'Unnamed Group',
        description: obj.description || null,
        aliases,
        url,
      });
    } else if (obj.type === 'malware' || obj.type === 'tool') {
      const aliases = Array.isArray(obj.x_mitre_aliases)
        ? obj.x_mitre_aliases
        : Array.isArray(obj.aliases)
        ? obj.aliases
        : [];
      stixToExternalIdMap.set(obj.id, externalId);

      softwareToUpsert.push({
        externalId,
        name: obj.name || 'Unnamed Software',
        description: obj.description || null,
        aliases,
        type: obj.type,
        url,
      });
    } else if (obj.type === 'relationship') {
      if (obj.relationship_type === 'uses' || obj.relationship_type === 'subtechnique-of') {
        rawRelationships.push({
          sourceRef: obj.source_ref,
          targetRef: obj.target_ref,
          relationshipType: obj.relationship_type,
          description: obj.description || null,
        });
      }
    }
  }

  // Pass 2: Parallel chunked upserts into DB
  logger.info(
    `Upserting ${techniquesToUpsert.length} techniques (${subTechniquesCount} sub-techniques), ${groupsToUpsert.length} groups, ${softwareToUpsert.length} software items`
  );

  const processInChunks = async <T>(items: T[], chunkSize: number, fn: (item: T) => Promise<any>) => {
    for (let i = 0; i < items.length; i += chunkSize) {
      const chunk = items.slice(i, i + chunkSize);
      await Promise.all(chunk.map(fn));
    }
  };

  // Chunked upsert Techniques
  await processInChunks(techniquesToUpsert, 50, (tech) =>
    prisma.mitreTechnique.upsert({
      where: { externalId: tech.externalId },
      update: {
        name: tech.name,
        description: tech.description,
        type: tech.type,
        isSubTechnique: tech.isSubTechnique,
        parentTechniqueId: tech.parentTechniqueId,
        tactics: tech.tactics,
        url: tech.url,
      },
      create: {
        externalId: tech.externalId,
        name: tech.name,
        description: tech.description,
        type: tech.type,
        isSubTechnique: tech.isSubTechnique,
        parentTechniqueId: tech.parentTechniqueId,
        tactics: tech.tactics,
        url: tech.url,
      },
    })
  );

  // Chunked upsert Groups
  await processInChunks(groupsToUpsert, 50, (grp) =>
    prisma.mitreGroup.upsert({
      where: { externalId: grp.externalId },
      update: {
        name: grp.name,
        description: grp.description,
        aliases: grp.aliases,
        url: grp.url,
      },
      create: {
        externalId: grp.externalId,
        name: grp.name,
        description: grp.description,
        aliases: grp.aliases,
        url: grp.url,
      },
    })
  );

  // Chunked upsert Software
  await processInChunks(softwareToUpsert, 50, (sw) =>
    prisma.mitreSoftware.upsert({
      where: { externalId: sw.externalId },
      update: {
        name: sw.name,
        description: sw.description,
        aliases: sw.aliases,
        type: sw.type,
        url: sw.url,
      },
      create: {
        externalId: sw.externalId,
        name: sw.name,
        description: sw.description,
        aliases: sw.aliases,
        type: sw.type,
        url: sw.url,
      },
    })
  );

  // Pass 3: Process Relationships
  const validRelationships: Array<{
    sourceId: string;
    targetId: string;
    relationshipType: string;
    description: string | null;
  }> = [];

  for (const rel of rawRelationships) {
    const sourceExtId = stixToExternalIdMap.get(rel.sourceRef) || rel.sourceRef;
    const targetExtId = stixToExternalIdMap.get(rel.targetRef) || rel.targetRef;

    validRelationships.push({
      sourceId: sourceExtId,
      targetId: targetExtId,
      relationshipType: rel.relationshipType,
      description: rel.description,
    });
  }

  // Chunked upsert Relationships
  await processInChunks(validRelationships, 50, (rel) =>
    prisma.mitreRelationship.upsert({
      where: {
        sourceId_targetId_relationshipType: {
          sourceId: rel.sourceId,
          targetId: rel.targetId,
          relationshipType: rel.relationshipType,
        },
      },
      update: {
        description: rel.description,
      },
      create: {
        sourceId: rel.sourceId,
        targetId: rel.targetId,
        relationshipType: rel.relationshipType,
        description: rel.description,
      },
    })
  );

  const durationMs = Date.now() - startTime;
  const stats: SyncStats = {
    techniquesCount: techniquesToUpsert.length - subTechniquesCount,
    subTechniquesCount,
    groupsCount: groupsToUpsert.length,
    softwareCount: softwareToUpsert.length,
    relationshipsCount: validRelationships.length,
    durationMs,
  };

  logger.info(
    `MITRE_SYNC_COMPLETED: ${stats.techniquesCount} techniques, ${stats.subTechniquesCount} sub-techniques, ${stats.groupsCount} groups, ${stats.softwareCount} software, ${stats.relationshipsCount} relationships in ${stats.durationMs}ms`
  );

  return stats;
}

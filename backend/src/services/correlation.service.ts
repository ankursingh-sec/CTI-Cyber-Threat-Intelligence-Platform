import { prisma } from '../config/prisma.js';
import { logger } from '../utils/logger.js';
import { CorrelationConfidence } from '@prisma/client';

export type CTIEntityType =
  | 'IOC'
  | 'IP'
  | 'DOMAIN'
  | 'URL'
  | 'HASH'
  | 'CVE'
  | 'MALWARE'
  | 'THREAT_ACTOR'
  | 'MITRE'
  | 'NEWS'
  | 'CAMPAIGN';

export interface IUpsertRelationshipInput {
  sourceEntityType: CTIEntityType;
  sourceEntityId: string;
  targetEntityType: CTIEntityType;
  targetEntityId: string;
  relationshipType: string;
  confidence: CorrelationConfidence;
  evidence: string;
  source: string;
  firstSeen?: Date;
  lastSeen?: Date;
}

export interface IGraphNode {
  id: string;
  entityType: CTIEntityType;
  label: string;
  subLabel?: string;
  riskLevel?: string;
  riskScore?: number;
  details?: Record<string, any>;
}

export interface IGraphEdge {
  id: string;
  source: string; // sourceEntityId
  target: string; // targetEntityId
  sourceEntityType: CTIEntityType;
  targetEntityType: CTIEntityType;
  relationshipType: string;
  confidence: CorrelationConfidence;
  evidence: string;
  sourceProvider: string;
  firstSeen: string;
  lastSeen: string;
}

export interface IGraphQueryParams {
  entityType: CTIEntityType;
  entityId: string;
  depth?: number; // 1 to 3
  minConfidence?: CorrelationConfidence;
  relationshipType?: string;
  limit?: number;
}

const CONFIDENCE_HIERARCHY: Record<CorrelationConfidence, number> = {
  VERY_HIGH: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

/**
 * Determines whether newConfidence is stronger than existingConfidence
 */
export function isConfidenceStronger(
  newConf: CorrelationConfidence,
  existingConf: CorrelationConfidence
): boolean {
  return CONFIDENCE_HIERARCHY[newConf] > CONFIDENCE_HIERARCHY[existingConf];
}

/**
 * Upserts a deterministic correlation relationship cleanly into the database.
 * Prevents duplicates while escalating confidence if stronger evidence arrives.
 */
export async function upsertRelationship(input: IUpsertRelationshipInput) {
  const {
    sourceEntityType,
    sourceEntityId,
    targetEntityType,
    targetEntityId,
    relationshipType,
    confidence,
    evidence,
    source,
    firstSeen = new Date(),
    lastSeen = new Date(),
  } = input;

  if (!sourceEntityId || !targetEntityId) return null;
  if (sourceEntityId === targetEntityId && sourceEntityType === targetEntityType) return null;

  try {
    const existing = await prisma.correlationRelationship.findUnique({
      where: {
        sourceEntityType_sourceEntityId_targetEntityType_targetEntityId_relationshipType: {
          sourceEntityType,
          sourceEntityId,
          targetEntityType,
          targetEntityId,
          relationshipType,
        },
      },
    });

    if (existing) {
      const isStronger = isConfidenceStronger(confidence, existing.confidence);
      const updatedConfidence = isStronger ? confidence : existing.confidence;
      const updatedEvidence = existing.evidence.includes(evidence)
        ? existing.evidence
        : `${existing.evidence} | ${evidence}`;

      return await prisma.correlationRelationship.update({
        where: { id: existing.id },
        data: {
          lastSeen,
          confidence: updatedConfidence,
          evidence: updatedEvidence,
          updatedAt: new Date(),
        },
      });
    }

    return await prisma.correlationRelationship.create({
      data: {
        sourceEntityType,
        sourceEntityId,
        targetEntityType,
        targetEntityId,
        relationshipType,
        confidence,
        evidence,
        source,
        firstSeen,
        lastSeen,
      },
    });
  } catch (err: any) {
    logger.warn(
      `Failed to upsert relationship ${sourceEntityType}:${sourceEntityId} -> ${targetEntityType}:${targetEntityId}: ${err.message}`
    );
    return null;
  }
}

/**
 * Correlates an analyzed IOC across all existing CTI entities in the platform.
 */
export async function correlateIOCAllEntities(iocId: string) {
  const ioc = await prisma.iOC.findUnique({ where: { id: iocId } });
  if (!ioc) return;

  const sources = (ioc.sources as Record<string, any>) || {};

  // 1. Correlate IOC ↔ Malware Families
  for (const malwareName of ioc.malware) {
    if (!malwareName) continue;
    const dbMalware = await prisma.malwareFamily.findFirst({
      where: {
        OR: [
          { name: { equals: malwareName, mode: 'insensitive' } },
          { aliases: { has: malwareName } },
        ],
      },
    });

    const targetId = dbMalware ? dbMalware.id : malwareName.toLowerCase();
    const evidence = `Indicator ${ioc.value} detected as ${malwareName} payload across threat telemetry`;
    await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: ioc.id,
      targetEntityType: 'MALWARE',
      targetEntityId: targetId,
      relationshipType: 'ASSOCIATED_WITH',
      confidence: dbMalware ? 'HIGH' : 'MEDIUM',
      evidence,
      source: 'VirusTotal / OTX Telemetry',
    });
  }

  // 2. Correlate IOC ↔ Threat Actors
  for (const actorName of ioc.threatActors) {
    if (!actorName) continue;
    const dbActor = await prisma.threatActor.findFirst({
      where: {
        OR: [
          { name: { equals: actorName, mode: 'insensitive' } },
          { aliases: { has: actorName } },
        ],
      },
    });

    const targetId = dbActor ? dbActor.id : actorName.toLowerCase();
    const evidence = `AlienVault OTX explicitly associates ${ioc.value} with pulse telemetry for ${actorName}`;
    await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: ioc.id,
      targetEntityType: 'THREAT_ACTOR',
      targetEntityId: targetId,
      relationshipType: 'ATTRIBUTED_TO',
      confidence: dbActor ? 'HIGH' : 'MEDIUM',
      evidence,
      source: 'AlienVault OTX',
    });
  }

  // 3. Correlate IOC ↔ MITRE ATT&CK Techniques
  for (const techniqueId of ioc.mitreTechniques) {
    if (!techniqueId) continue;
    const evidence = `Behavioral analysis associates ${ioc.value} with MITRE technique ${techniqueId}`;
    await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: ioc.id,
      targetEntityType: 'MITRE',
      targetEntityId: techniqueId.toUpperCase(),
      relationshipType: 'INDICATES_TECHNIQUE',
      confidence: 'HIGH',
      evidence,
      source: 'MITRE ATT&CK Engine',
    });
  }

  // 4. Correlate IOC ↔ CVE Vulnerabilities
  if (ioc.type === 'CVE') {
    const cveId = ioc.value.toUpperCase();
    const nvdData = sources.nvd;
    const evidence = nvdData?.description
      ? `NIST NVD Advisory: ${nvdData.description.slice(0, 150)}...`
      : `CVE indicator ${cveId} cataloged in NVD intelligence`;

    await upsertRelationship({
      sourceEntityType: 'IOC',
      sourceEntityId: ioc.id,
      targetEntityType: 'CVE',
      targetEntityId: cveId,
      relationshipType: 'ASSOCIATED_WITH',
      confidence: 'VERY_HIGH',
      evidence,
      source: 'NIST NVD',
    });
  }

  // 5. Correlate IOC ↔ News Articles
  const mentioningNews = await prisma.newsArticle.findMany({
    where: {
      OR: [
        { summary: { contains: ioc.value, mode: 'insensitive' } },
        { title: { contains: ioc.value, mode: 'insensitive' } },
        { cveIds: { has: ioc.value } },
      ],
    },
    take: 10,
  });

  for (const article of mentioningNews) {
    await upsertRelationship({
      sourceEntityType: 'NEWS',
      sourceEntityId: article.id,
      targetEntityType: 'IOC',
      targetEntityId: ioc.id,
      relationshipType: 'MENTIONS',
      confidence: 'HIGH',
      evidence: `Article "${article.title}" by ${article.sourceName} explicitly mentions indicator ${ioc.value}`,
      source: article.sourceName,
    });
  }

  // 6. Correlate IOC ↔ Related IOCs (Infrastructure Correlation)
  // Find other IOCs sharing the same normalized domain or same threat actors / malware
  if (ioc.type === 'DOMAIN' || ioc.type === 'IPv4' || ioc.type === 'IPv6') {
    const relatedIOCs = await prisma.iOC.findMany({
      where: {
        id: { not: ioc.id },
        OR: [
          { normalizedValue: ioc.normalizedValue },
          { malware: { hasSome: ioc.malware.length ? ioc.malware : ['_NON_EXISTENT_'] } },
          { threatActors: { hasSome: ioc.threatActors.length ? ioc.threatActors : ['_NON_EXISTENT_'] } },
        ],
      },
      take: 10,
    });

    for (const rel of relatedIOCs) {
      const isSameInfrastructure = rel.normalizedValue === ioc.normalizedValue;
      const relType = isSameInfrastructure ? 'SAME_INFRASTRUCTURE' : 'RELATED_INDICATOR';
      const confidence: CorrelationConfidence = isSameInfrastructure ? 'VERY_HIGH' : 'HIGH';
      const evidence = isSameInfrastructure
        ? `Both indicators share identical target infrastructure: ${ioc.normalizedValue}`
        : `Both indicators share common threat actor or malware attribution telemetry`;

      await upsertRelationship({
        sourceEntityType: 'IOC',
        sourceEntityId: ioc.id,
        targetEntityType: 'IOC',
        targetEntityId: rel.id,
        relationshipType: relType,
        confidence,
        evidence,
        source: 'CTI Correlation Engine',
      });
    }
  }
}

/**
 * Hydrates relationships from existing models in the database into CorrelationRelationship.
 * Ensures backward compatibility and production readiness.
 */
export async function hydrateExistingRelationships() {
  try {
    // 1. ThreatActorIOC
    const taIOCs = await prisma.threatActorIOC.findMany({ include: { ioc: true, threatActor: true } });
    for (const item of taIOCs) {
      await upsertRelationship({
        sourceEntityType: 'THREAT_ACTOR',
        sourceEntityId: item.threatActor.id,
        targetEntityType: 'IOC',
        targetEntityId: item.ioc.id,
        relationshipType: 'ASSOCIATED_WITH',
        confidence: (item.confidence as CorrelationConfidence) || 'HIGH',
        evidence: `Threat actor ${item.threatActor.name} linked to indicator ${item.ioc.value}`,
        source: item.source || 'AlienVault OTX',
        firstSeen: item.firstSeen || undefined,
        lastSeen: item.lastSeen || undefined,
      });
    }

    // 2. MalwareIOC
    const mwIOCs = await prisma.malwareIOC.findMany({ include: { ioc: true, malware: true } });
    for (const item of mwIOCs) {
      await upsertRelationship({
        sourceEntityType: 'MALWARE',
        sourceEntityId: item.malware.id,
        targetEntityType: 'IOC',
        targetEntityId: item.ioc.id,
        relationshipType: item.relationshipType || 'PAYLOAD',
        confidence: (item.confidence as CorrelationConfidence) || 'HIGH',
        evidence: `Malware family ${item.malware.name} delivers or utilizes indicator ${item.ioc.value}`,
        source: item.source || 'VirusTotal',
        firstSeen: item.firstSeen || undefined,
        lastSeen: item.lastSeen || undefined,
      });
    }

    // 3. ThreatActorMalware
    const taMalware = await prisma.threatActorMalware.findMany({ include: { threatActor: true, malware: true } });
    for (const item of taMalware) {
      await upsertRelationship({
        sourceEntityType: 'THREAT_ACTOR',
        sourceEntityId: item.threatActor.id,
        targetEntityType: 'MALWARE',
        targetEntityId: item.malware.id,
        relationshipType: 'USED_BY',
        confidence: (item.confidence as CorrelationConfidence) || 'HIGH',
        evidence: `Threat actor ${item.threatActor.name} deploys malware family ${item.malware.name}`,
        source: item.source || 'MITRE ATT&CK',
      });
    }

    // 4. NewsArticle mentions
    const newsArticles = await prisma.newsArticle.findMany();
    for (const article of newsArticles) {
      for (const cve of article.cveIds) {
        await upsertRelationship({
          sourceEntityType: 'NEWS',
          sourceEntityId: article.id,
          targetEntityType: 'CVE',
          targetEntityId: cve.toUpperCase(),
          relationshipType: 'MENTIONS',
          confidence: 'HIGH',
          evidence: `News advisory "${article.title}" mentions vulnerability ${cve}`,
          source: article.sourceName,
          firstSeen: article.publishedAt,
        });
      }
      for (const actor of article.threatActors) {
        await upsertRelationship({
          sourceEntityType: 'NEWS',
          sourceEntityId: article.id,
          targetEntityType: 'THREAT_ACTOR',
          targetEntityId: actor,
          relationshipType: 'MENTIONS',
          confidence: 'HIGH',
          evidence: `News advisory "${article.title}" discusses threat actor ${actor}`,
          source: article.sourceName,
          firstSeen: article.publishedAt,
        });
      }
      for (const malware of article.malwareNames) {
        await upsertRelationship({
          sourceEntityType: 'NEWS',
          sourceEntityId: article.id,
          targetEntityType: 'MALWARE',
          targetEntityId: malware,
          relationshipType: 'MENTIONS',
          confidence: 'HIGH',
          evidence: `News advisory "${article.title}" reports on malware strain ${malware}`,
          source: article.sourceName,
          firstSeen: article.publishedAt,
        });
      }
    }
  } catch (err: any) {
    logger.warn(`Hydrate existing relationships warning: ${err.message}`);
  }
}

/**
 * Normalizes entity IDs to resolve DB models where applicable
 */
async function resolveEntityMetadata(entityType: CTIEntityType, entityId: string): Promise<IGraphNode> {
  const cleanId = entityId.trim();

  if (entityType === 'IOC') {
    const ioc = await prisma.iOC.findFirst({
      where: { OR: [{ id: cleanId }, { normalizedValue: cleanId.toLowerCase() }, { value: cleanId }] },
    });
    if (ioc) {
      return {
        id: ioc.id,
        entityType: 'IOC',
        label: ioc.value,
        subLabel: ioc.type,
        riskLevel: ioc.riskLevel,
        riskScore: ioc.riskScore,
        details: { type: ioc.type, lastSeen: ioc.lastSeen },
      };
    }
  } else if (entityType === 'MALWARE') {
    const mw = await prisma.malwareFamily.findFirst({
      where: { OR: [{ id: cleanId }, { name: { equals: cleanId, mode: 'insensitive' } }] },
    });
    if (mw) {
      return {
        id: mw.id,
        entityType: 'MALWARE',
        label: mw.name,
        subLabel: mw.type || 'Trojan',
        riskLevel: mw.severity,
        details: { family: mw.family, platforms: mw.platforms },
      };
    }
  } else if (entityType === 'THREAT_ACTOR') {
    const ta = await prisma.threatActor.findFirst({
      where: { OR: [{ id: cleanId }, { name: { equals: cleanId, mode: 'insensitive' } }] },
    });
    if (ta) {
      return {
        id: ta.id,
        entityType: 'THREAT_ACTOR',
        label: ta.name,
        subLabel: ta.origin || 'Threat Group',
        riskLevel: ta.riskLevel,
        details: { origin: ta.origin, motivation: ta.motivation },
      };
    }
  } else if (entityType === 'MITRE') {
    const tech = await prisma.mitreTechnique.findFirst({
      where: { OR: [{ externalId: cleanId.toUpperCase() }, { id: cleanId }] },
    });
    if (tech) {
      return {
        id: tech.externalId,
        entityType: 'MITRE',
        label: `${tech.externalId}: ${tech.name}`,
        subLabel: tech.tactics[0] || 'Execution',
        riskLevel: 'HIGH',
        details: { tactics: tech.tactics, isSubTechnique: tech.isSubTechnique },
      };
    }
  } else if (entityType === 'CVE') {
    return {
      id: cleanId.toUpperCase(),
      entityType: 'CVE',
      label: cleanId.toUpperCase(),
      subLabel: 'Vulnerability',
      riskLevel: 'HIGH',
    };
  } else if (entityType === 'NEWS') {
    const news = await prisma.newsArticle.findUnique({ where: { id: cleanId } });
    if (news) {
      return {
        id: news.id,
        entityType: 'NEWS',
        label: news.title.slice(0, 40) + '...',
        subLabel: news.sourceName,
        riskLevel: 'LOW',
        details: { source: news.sourceName, publishedAt: news.publishedAt },
      };
    }
  }

  // Fallback for generic node
  return {
    id: cleanId,
    entityType,
    label: cleanId,
    subLabel: entityType,
  };
}

/**
 * Builds a multi-hop graph topology up to `depth` hops with filtering.
 */
export async function getCorrelationGraph(params: IGraphQueryParams) {
  const { entityType, entityId, depth = 1, minConfidence = 'LOW', relationshipType, limit = 50 } = params;

  // Hydrate base relationships if empty to ensure initial graph is populated
  const totalCount = await prisma.correlationRelationship.count();
  if (totalCount === 0) {
    await hydrateExistingRelationships();
  }

  const rootNode = await resolveEntityMetadata(entityType, entityId);
  const visitedNodeIds = new Set<string>([rootNode.id]);
  const visitedEdgeKeys = new Set<string>();

  const nodesMap = new Map<string, IGraphNode>();
  nodesMap.set(rootNode.id, rootNode);

  const edgesList: IGraphEdge[] = [];

  let currentFrontier: Array<{ entityType: CTIEntityType; entityId: string }> = [
    { entityType, entityId: rootNode.id },
  ];

  const maxHops = Math.min(Math.max(Number(depth) || 1, 1), 3);
  const minScore = CONFIDENCE_HIERARCHY[minConfidence] || 1;

  for (let hop = 0; hop < maxHops; hop++) {
    if (currentFrontier.length === 0) break;
    const nextFrontier: Array<{ entityType: CTIEntityType; entityId: string }> = [];

    for (const current of currentFrontier) {
      // Find matching relationships where current entity is either source or target
      const rels = await prisma.correlationRelationship.findMany({
        where: {
          OR: [
            { sourceEntityType: current.entityType, sourceEntityId: current.entityId },
            { targetEntityType: current.entityType, targetEntityId: current.entityId },
          ],
          ...(relationshipType ? { relationshipType } : {}),
        },
        take: limit,
        orderBy: { updatedAt: 'desc' },
      });

      for (const rel of rels) {
        if (CONFIDENCE_HIERARCHY[rel.confidence] < minScore) continue;

        const isSource = rel.sourceEntityType === current.entityType && rel.sourceEntityId === current.entityId;
        const otherType = (isSource ? rel.targetEntityType : rel.sourceEntityType) as CTIEntityType;
        const otherId = isSource ? rel.targetEntityId : rel.sourceEntityId;

        // Resolve metadata for neighbor
        const neighborNode = await resolveEntityMetadata(otherType, otherId);
        if (!nodesMap.has(neighborNode.id)) {
          nodesMap.set(neighborNode.id, neighborNode);
        }

        const edgeKey = `${rel.sourceEntityType}:${rel.sourceEntityId}->${rel.targetEntityType}:${rel.targetEntityId}:${rel.relationshipType}`;
        if (!visitedEdgeKeys.has(edgeKey)) {
          visitedEdgeKeys.add(edgeKey);
          edgesList.push({
            id: rel.id,
            source: rel.sourceEntityId,
            target: rel.targetEntityId,
            sourceEntityType: rel.sourceEntityType as CTIEntityType,
            targetEntityType: rel.targetEntityType as CTIEntityType,
            relationshipType: rel.relationshipType,
            confidence: rel.confidence,
            evidence: rel.evidence,
            sourceProvider: rel.source,
            firstSeen: rel.firstSeen.toISOString(),
            lastSeen: rel.lastSeen.toISOString(),
          });
        }

        if (!visitedNodeIds.has(neighborNode.id)) {
          visitedNodeIds.add(neighborNode.id);
          nextFrontier.push({ entityType: neighborNode.entityType, entityId: neighborNode.id });
        }
      }
    }

    currentFrontier = nextFrontier;
  }

  return {
    rootNodeId: rootNode.id,
    nodes: Array.from(nodesMap.values()),
    edges: edgesList,
    stats: {
      totalNodes: nodesMap.size,
      totalEdges: edgesList.length,
      maxDepth: maxHops,
    },
  };
}

/**
 * Returns structured pivot intelligence for an entity
 */
export async function getCorrelationPivotSummary(entityType: CTIEntityType, entityId: string) {
  const rootNode = await resolveEntityMetadata(entityType, entityId);

  const relationships = await prisma.correlationRelationship.findMany({
    where: {
      OR: [
        { sourceEntityType: entityType, sourceEntityId: rootNode.id },
        { targetEntityType: entityType, targetEntityId: rootNode.id },
      ],
    },
    orderBy: { updatedAt: 'desc' },
  });

  const counts = {
    iocs: 0,
    malware: 0,
    threatActors: 0,
    mitreTechniques: 0,
    cves: 0,
    newsArticles: 0,
  };

  const detailedPivots: any[] = [];

  for (const rel of relationships) {
    const isSource = rel.sourceEntityType === entityType && rel.sourceEntityId === rootNode.id;
    const targetType = isSource ? rel.targetEntityType : rel.sourceEntityType;
    const targetId = isSource ? rel.targetEntityId : rel.sourceEntityId;

    if (targetType === 'IOC') counts.iocs++;
    else if (targetType === 'MALWARE') counts.malware++;
    else if (targetType === 'THREAT_ACTOR') counts.threatActors++;
    else if (targetType === 'MITRE') counts.mitreTechniques++;
    else if (targetType === 'CVE') counts.cves++;
    else if (targetType === 'NEWS') counts.newsArticles++;

    const targetNode = await resolveEntityMetadata(targetType as CTIEntityType, targetId);
    detailedPivots.push({
      relationshipId: rel.id,
      targetEntity: targetNode,
      relationshipType: rel.relationshipType,
      confidence: rel.confidence,
      evidence: rel.evidence,
      sourceProvider: rel.source,
      firstSeen: rel.firstSeen.toISOString(),
      lastSeen: rel.lastSeen.toISOString(),
    });
  }

  return {
    rootEntity: rootNode,
    counts,
    pivots: detailedPivots,
  };
}

import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/apiResponse.js';
import { RiskLevel } from '@prisma/client';

export interface IGetThreatActorsQuery {
  search?: string;
  severity?: string;
  limit?: number;
  page?: number;
}

/**
 * Format date safely to YYYY-MM-DD or default string
 */
function formatDate(d?: Date | null, fallback: string = 'UNKNOWN'): string {
  if (!d) return fallback;
  try {
    return d.toISOString().slice(0, 10);
  } catch {
    return fallback;
  }
}

export async function getThreatActorsFromDb(query: IGetThreatActorsQuery = {}) {
  const { search, severity } = query;

  const where: any = {};

  if (severity && severity !== 'ALL') {
    where.riskLevel = severity.toUpperCase() as RiskLevel;
  }

  if (search && search.trim()) {
    const term = search.trim();
    where.OR = [
      { name: { contains: term, mode: 'insensitive' } },
      { aliases: { has: term } },
      { origin: { contains: term, mode: 'insensitive' } },
      { motivation: { contains: term, mode: 'insensitive' } },
    ];
  }

  const actors = await prisma.threatActor.findMany({
    where,
    include: {
      campaigns: true,
      threatActorIOCs: {
        include: {
          ioc: true,
        },
      },
      threatActorMalware: {
        include: {
          malware: true,
        },
      },
      threatActorTechniques: {
        include: {
          technique: true,
        },
      },
    },
    orderBy: { updatedAt: 'desc' },
  });

  return actors.map((actor) => ({
    id: actor.id,
    name: actor.name,
    aliases: actor.aliases || [],
    severity: actor.riskLevel,
    origin: actor.origin || 'UNKNOWN',
    motivation: actor.motivation || 'UNKNOWN',
    targetSectors: actor.targetSectors || [],
    targetRegions: actor.targetRegions || [],
    description: actor.description || `${actor.name} threat group details.`,
    associatedMalware: actor.threatActorMalware.map((m) => m.malware.name),
    mitreTechniques: actor.threatActorTechniques.map((t) => t.externalId),
    campaigns: actor.campaigns.map((c) => ({
      id: c.id,
      name: c.name,
      date: formatDate(c.startDate, 'Active'),
      description: c.description || '',
      targetedSectors: c.targetedSectors || [],
      targetedRegions: c.targetedRegions || [],
      confidence: c.confidence || 'MEDIUM',
    })),
    relatedIOCs: actor.threatActorIOCs.map((i) => i.ioc.value),
    relatedIOCDetails: actor.threatActorIOCs.map((i) => ({
      id: i.ioc.id,
      indicator: i.ioc.value,
      type: i.ioc.type,
      riskScore: i.ioc.riskScore,
      riskLevel: i.ioc.riskLevel,
      confidence: i.confidence,
      source: i.source,
      relationshipType: i.relationshipType,
      firstSeen: formatDate(i.firstSeen || i.ioc.firstSeen),
      lastSeen: formatDate(i.lastSeen || i.ioc.lastSeen),
    })),
    firstObserved: formatDate(actor.firstObserved, '2024-01-01'),
    lastObserved: formatDate(actor.lastObserved, formatDate(new Date())),
    confidence: actor.confidence || 'HIGH',
  }));
}

export async function getThreatActorDetailFromDb(identifier: string) {
  const cleanId = decodeURIComponent(identifier || '').trim();
  if (!cleanId) return null;

  // Search by exact ID or name (case-insensitive) or alias
  const actor = await prisma.threatActor.findFirst({
    where: {
      OR: [
        { id: cleanId },
        { name: { equals: cleanId, mode: 'insensitive' } },
        { aliases: { has: cleanId } },
      ],
    },
    include: {
      campaigns: true,
      threatActorIOCs: {
        include: {
          ioc: true,
        },
      },
      threatActorMalware: {
        include: {
          malware: true,
        },
      },
      threatActorTechniques: {
        include: {
          technique: true,
        },
      },
    },
  });

  if (actor) {
    return {
      id: actor.id,
      name: actor.name,
      aliases: actor.aliases || [],
      severity: actor.riskLevel,
      origin: actor.origin || 'UNKNOWN',
      motivation: actor.motivation || 'UNKNOWN',
      targetSectors: actor.targetSectors || [],
      targetRegions: actor.targetRegions || [],
      description: actor.description || `${actor.name} threat group details.`,
      associatedMalware: actor.threatActorMalware.map((m) => m.malware.name),
      malwareDetails: actor.threatActorMalware.map((m) => ({
        id: m.malware.id,
        name: m.malware.name,
        family: m.malware.family || m.malware.name,
        type: m.malware.type || 'Trojan',
        severity: m.malware.severity,
        confidence: m.confidence,
        source: m.source,
      })),
      mitreTechniques: actor.threatActorTechniques.map((t) => t.externalId),
      techniqueDetails: actor.threatActorTechniques.map((t) => ({
        id: t.techniqueId || t.externalId,
        externalId: t.externalId,
        name: t.technique?.name || t.externalId,
        tactics: t.technique?.tactics || [],
        description: t.technique?.description || t.evidence || '',
        confidence: t.confidence,
        source: t.source,
      })),
      campaigns: actor.campaigns.map((c) => ({
        id: c.id,
        name: c.name,
        date: formatDate(c.startDate, 'Active'),
        description: c.description || '',
        targetedSectors: c.targetedSectors || [],
        targetedRegions: c.targetedRegions || [],
        confidence: c.confidence || 'MEDIUM',
      })),
      relatedIOCs: actor.threatActorIOCs.map((i) => i.ioc.value),
      relatedIOCDetails: actor.threatActorIOCs.map((i) => ({
        id: i.ioc.id,
        indicator: i.ioc.value,
        type: i.ioc.type,
        riskScore: i.ioc.riskScore,
        riskLevel: i.ioc.riskLevel,
        confidence: i.confidence,
        source: i.source,
        relationshipType: i.relationshipType,
        firstSeen: formatDate(i.firstSeen || i.ioc.firstSeen),
        lastSeen: formatDate(i.lastSeen || i.ioc.lastSeen),
      })),
      firstObserved: formatDate(actor.firstObserved, '2024-01-01'),
      lastObserved: formatDate(actor.lastObserved, formatDate(new Date())),
      confidence: actor.confidence || 'HIGH',
      sources: actor.sources || {},
    };
  }

  // Fallback lookup in MITRE groups if seeded from STIX
  const mitreGroup = await prisma.mitreGroup.findFirst({
    where: {
      OR: [
        { externalId: { equals: cleanId, mode: 'insensitive' } },
        { name: { equals: cleanId, mode: 'insensitive' } },
      ],
    },
  });

  if (mitreGroup) {
    return {
      id: mitreGroup.externalId.toLowerCase(),
      name: mitreGroup.name,
      aliases: mitreGroup.aliases || [],
      severity: 'HIGH' as const,
      origin: 'Global Telemetry',
      motivation: 'Cyber Espionage',
      targetSectors: ['Government', 'Infrastructure'],
      targetRegions: ['Global'],
      description: mitreGroup.description || `${mitreGroup.name} group profile.`,
      associatedMalware: [],
      malwareDetails: [],
      mitreTechniques: [],
      techniqueDetails: [],
      campaigns: [],
      relatedIOCs: [],
      relatedIOCDetails: [],
      firstObserved: 'UNKNOWN',
      lastObserved: formatDate(new Date()),
      confidence: 'MEDIUM',
      sources: { source: 'MITRE ATT&CK Group' },
    };
  }

  return null;
}

export async function getThreatActorIOCsFromDb(identifier: string) {
  const actor = await getThreatActorDetailFromDb(identifier);
  if (!actor) throw new AppError('Threat actor not found', 404, 'NOT_FOUND');
  return actor.relatedIOCDetails;
}

export async function getThreatActorMalwareFromDb(identifier: string) {
  const actor = await getThreatActorDetailFromDb(identifier);
  if (!actor) throw new AppError('Threat actor not found', 404, 'NOT_FOUND');
  return actor.malwareDetails;
}

export async function getThreatActorCampaignsFromDb(identifier: string) {
  const actor = await getThreatActorDetailFromDb(identifier);
  if (!actor) throw new AppError('Threat actor not found', 404, 'NOT_FOUND');
  return actor.campaigns;
}

export async function getThreatActorTechniquesFromDb(identifier: string) {
  const actor = await getThreatActorDetailFromDb(identifier);
  if (!actor) throw new AppError('Threat actor not found', 404, 'NOT_FOUND');
  return actor.techniqueDetails;
}

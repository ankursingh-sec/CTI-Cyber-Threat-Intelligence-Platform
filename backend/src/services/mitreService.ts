import { prisma } from '../config/prisma.js';
import { logger } from '../utils/logger.js';

export function normalizeTechniqueId(id: string): string {
  if (!id) return '';
  const trimmed = id.trim().toUpperCase();
  // Ensure "T" prefix if numbers like 1059 or 1059.001 are given
  if (/^\d{4}(\.\d{3})?$/.test(trimmed)) {
    return `T${trimmed}`;
  }
  return trimmed;
}

export async function getTechniqueByExternalId(externalId: string) {
  const id = normalizeTechniqueId(externalId);
  const technique = await prisma.mitreTechnique.findUnique({
    where: { externalId: id },
  });

  if (!technique) return null;

  // Sub-techniques if this is a parent technique
  let subTechniques: Array<{ externalId: string; name: string; url: string | null }> = [];
  if (!technique.isSubTechnique) {
    const subs = await prisma.mitreTechnique.findMany({
      where: { parentTechniqueId: id },
      select: { externalId: true, name: true, url: true },
    });
    subTechniques = subs;
  }

  // Parent technique details if this is a sub-technique
  let parentTechnique: { externalId: string; name: string; url: string | null } | null = null;
  if (technique.isSubTechnique && technique.parentTechniqueId) {
    const parent = await prisma.mitreTechnique.findUnique({
      where: { externalId: technique.parentTechniqueId },
      select: { externalId: true, name: true, url: true },
    });
    parentTechnique = parent;
  }

  // Associated relationships
  const relationships = await prisma.mitreRelationship.findMany({
    where: { targetId: id, relationshipType: 'uses' },
  });

  const sourceIds = Array.from(new Set(relationships.map((r) => r.sourceId)));

  const software = await prisma.mitreSoftware.findMany({
    where: { externalId: { in: sourceIds } },
    select: { externalId: true, name: true, type: true, aliases: true, url: true },
  });

  const groups = await prisma.mitreGroup.findMany({
    where: { externalId: { in: sourceIds } },
    select: { externalId: true, name: true, aliases: true, url: true },
  });

  return {
    ...technique,
    parentTechnique,
    subTechniques,
    associatedSoftware: software,
    associatedGroups: groups,
  };
}

export async function searchTechniques(params: {
  q?: string;
  tactic?: string;
  isSubTechnique?: boolean;
  limit?: number;
  page?: number;
}) {
  const { q, tactic, isSubTechnique, limit = 50, page = 1 } = params;
  const take = Math.min(Math.max(Number(limit) || 50, 1), 100);
  const skip = (Math.max(Number(page) || 1, 1) - 1) * take;

  const where: any = {};

  if (q && q.trim()) {
    const term = q.trim();
    const normalized = normalizeTechniqueId(term);
    where.OR = [
      { externalId: { contains: normalized, mode: 'insensitive' } },
      { name: { contains: term, mode: 'insensitive' } },
      { description: { contains: term, mode: 'insensitive' } },
    ];
  }

  if (tactic && tactic.trim()) {
    where.tactics = {
      has: tactic.trim(),
    };
  }

  if (typeof isSubTechnique === 'boolean') {
    where.isSubTechnique = isSubTechnique;
  }

  const [total, techniques] = await Promise.all([
    prisma.mitreTechnique.count({ where }),
    prisma.mitreTechnique.findMany({
      where,
      take,
      skip,
      orderBy: { externalId: 'asc' },
    }),
  ]);

  return {
    total,
    page: Math.max(Number(page) || 1, 1),
    limit: take,
    totalPages: Math.ceil(total / take),
    techniques,
  };
}

export async function getGroupByExternalId(externalId: string) {
  const grpId = externalId.trim().toUpperCase();
  const group = await prisma.mitreGroup.findFirst({
    where: {
      OR: [
        { externalId: { equals: grpId, mode: 'insensitive' } },
        { name: { equals: externalId.trim(), mode: 'insensitive' } },
        { aliases: { has: externalId.trim() } },
      ],
    },
  });

  if (!group) return null;

  const relationships = await prisma.mitreRelationship.findMany({
    where: { sourceId: group.externalId, relationshipType: 'uses' },
  });

  const techniqueIds = Array.from(new Set(relationships.map((r) => r.targetId)));

  const techniques = await prisma.mitreTechnique.findMany({
    where: { externalId: { in: techniqueIds } },
    select: { externalId: true, name: true, tactics: true, isSubTechnique: true, url: true },
  });

  return {
    ...group,
    associatedTechniques: techniques,
  };
}

export async function getSoftwareByExternalId(externalId: string) {
  const swId = externalId.trim().toUpperCase();
  const software = await prisma.mitreSoftware.findFirst({
    where: {
      OR: [
        { externalId: { equals: swId, mode: 'insensitive' } },
        { name: { equals: externalId.trim(), mode: 'insensitive' } },
        { aliases: { has: externalId.trim() } },
      ],
    },
  });

  if (!software) return null;

  const relationships = await prisma.mitreRelationship.findMany({
    where: { sourceId: software.externalId, relationshipType: 'uses' },
  });

  const techniqueIds = Array.from(new Set(relationships.map((r) => r.targetId)));

  const techniques = await prisma.mitreTechnique.findMany({
    where: { externalId: { in: techniqueIds } },
    select: { externalId: true, name: true, tactics: true, isSubTechnique: true, url: true },
  });

  return {
    ...software,
    associatedTechniques: techniques,
  };
}

export async function correlateIOCContext(context: {
  malware?: string[];
  threatActors?: string[];
  mitreTechniques?: string[];
}) {
  const { malware = [], threatActors = [], mitreTechniques = [] } = context;

  const matchedTechniqueIds = new Set<string>();
  const matchedSoftwareList: Array<{
    id: string;
    name: string;
    type: string;
    aliases: string[];
    url: string | null;
  }> = [];

  const matchedGroupsList: Array<{
    id: string;
    name: string;
    aliases: string[];
    url: string | null;
  }> = [];

  // 1. Match explicit technique IDs (e.g. T1059, T1059.001)
  for (const tid of mitreTechniques) {
    if (tid && typeof tid === 'string') {
      const norm = normalizeTechniqueId(tid);
      if (norm) matchedTechniqueIds.add(norm);
    }
  }

  // 2. Match Malware / Software names
  for (const swName of malware) {
    if (!swName || typeof swName !== 'string') continue;
    const cleanName = swName.trim();
    if (!cleanName) continue;

    const matched = await prisma.mitreSoftware.findFirst({
      where: {
        OR: [
          { name: { contains: cleanName, mode: 'insensitive' } },
          { aliases: { has: cleanName } },
          { externalId: { equals: cleanName.toUpperCase() } },
        ],
      },
    });

    if (matched) {
      if (!matchedSoftwareList.some((s) => s.id === matched.externalId)) {
        matchedSoftwareList.push({
          id: matched.externalId,
          name: matched.name,
          type: matched.type,
          aliases: matched.aliases,
          url: matched.url,
        });
      }

      // Fetch techniques used by this software
      const rels = await prisma.mitreRelationship.findMany({
        where: { sourceId: matched.externalId, relationshipType: 'uses' },
      });
      rels.forEach((r) => matchedTechniqueIds.add(r.targetId));
    }
  }

  // 3. Match Threat Actors / Groups
  for (const groupName of threatActors) {
    if (!groupName || typeof groupName !== 'string') continue;
    const cleanName = groupName.trim();
    if (!cleanName) continue;

    const matched = await prisma.mitreGroup.findFirst({
      where: {
        OR: [
          { name: { contains: cleanName, mode: 'insensitive' } },
          { aliases: { has: cleanName } },
          { externalId: { equals: cleanName.toUpperCase() } },
        ],
      },
    });

    if (matched) {
      if (!matchedGroupsList.some((g) => g.id === matched.externalId)) {
        matchedGroupsList.push({
          id: matched.externalId,
          name: matched.name,
          aliases: matched.aliases,
          url: matched.url,
        });
      }

      // Fetch techniques used by this group
      const rels = await prisma.mitreRelationship.findMany({
        where: { sourceId: matched.externalId, relationshipType: 'uses' },
      });
      rels.forEach((r) => matchedTechniqueIds.add(r.targetId));
    }
  }

  // Fetch technique details for all correlated technique IDs
  const targetIdsArr = Array.from(matchedTechniqueIds);
  let techniquesList: Array<{
    id: string;
    name: string;
    description: string | null;
    tactics: string[];
    isSubTechnique: boolean;
    parentTechniqueId: string | null;
    url: string | null;
  }> = [];

  if (targetIdsArr.length > 0) {
    const dbTechs = await prisma.mitreTechnique.findMany({
      where: { externalId: { in: targetIdsArr } },
    });

    techniquesList = dbTechs.map((t) => ({
      id: t.externalId,
      name: t.name,
      description: t.description,
      tactics: t.tactics,
      isSubTechnique: t.isSubTechnique,
      parentTechniqueId: t.parentTechniqueId,
      url: t.url,
    }));
  }

  if (techniquesList.length === 0 && matchedSoftwareList.length === 0 && matchedGroupsList.length === 0) {
    return {
      status: 'NOT_FOUND',
      techniques: [],
      software: [],
      groups: [],
      analyzedAt: new Date().toISOString(),
    };
  }

  return {
    status: 'SUCCESS',
    techniques: techniquesList,
    software: matchedSoftwareList,
    groups: matchedGroupsList,
    analyzedAt: new Date().toISOString(),
  };
}

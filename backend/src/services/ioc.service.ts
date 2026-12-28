import { prisma } from '../config/prisma.js';
import { enqueueIOCAnalysisJob } from '../jobs/queue.js';
import { detectAndNormalizeIOC } from '../utils/iocDetector.js';
import { AppError } from '../utils/apiResponse.js';
import { IOCType, RiskLevel } from '../types/index.js';
import { fetchVirusTotalIntelligence } from '../integrations/virustotal/virustotal.service.js';
import { fetchAbuseIPDBIntelligence } from '../integrations/abuseipdb/abuseipdb.service.js';
import { fetchOTXIntelligence } from '../integrations/otx/otx.service.js';
import { fetchNVDIntelligence } from '../integrations/nvd/nvd.service.js';
import { AbuseIPDBClient } from '../integrations/abuseipdb/abuseipdb.client.js';
import { OTXClient } from '../integrations/otx/otx.client.js';
import { NVDClient } from '../integrations/nvd/nvd.client.js';
import { VirusTotalClient } from '../integrations/virustotal/virustotal.client.js';
import { calculateCombinedRiskScore } from '../utils/riskScorer.js';
import { correlateIOCContext } from './mitreService.js';
import { correlateIOCAllEntities } from './correlation.service.js';
import type { IOC } from '@prisma/client';
import { IVirusTotalNormalizedResult } from '../integrations/virustotal/virustotal.types.js';
import { IAbuseIPDBNormalizedResult } from '../integrations/abuseipdb/abuseipdb.types.js';
import { IOTXNormalizedResult } from '../integrations/otx/otx.types.js';
import { INVDNormalizedResult } from '../integrations/nvd/nvd.types.js';
import { resolveIPLocation } from '../utils/ipGeo.js';

export interface IAnalyzeIOCDTO {
  value: string;
}

export interface IGetIOCsQuery {
  page?: number;
  limit?: number;
  search?: string;
  type?: IOCType;
  riskLevel?: RiskLevel;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
}

const FRESHNESS_WINDOW_MS = 24 * 60 * 60 * 1000; // 24 hours freshness window

/**
 * Checks whether existing sources contain a fresh VirusTotal analysis result
 */
function isVtResultFresh(existingSources: any): boolean {
  if (!existingSources || typeof existingSources !== 'object') return false;
  const vtData = existingSources.virusTotal;
  if (!vtData || !vtData.analyzedAt) return false;

  const analyzedTime = new Date(vtData.analyzedAt).getTime();
  if (isNaN(analyzedTime)) return false;

  return Date.now() - analyzedTime < FRESHNESS_WINDOW_MS;
}

/**
 * Checks whether existing sources contain a fresh AbuseIPDB analysis result
 */
function isAbuseIPDBResultFresh(existingSources: any): boolean {
  if (!existingSources || typeof existingSources !== 'object') return false;
  const abuseData = existingSources.abuseIPDB;
  if (!abuseData || !abuseData.analyzedAt) return false;

  const analyzedTime = new Date(abuseData.analyzedAt).getTime();
  if (isNaN(analyzedTime)) return false;

  return Date.now() - analyzedTime < FRESHNESS_WINDOW_MS;
}

/**
 * Checks whether existing sources contain a fresh AlienVault OTX analysis result
 */
function isOtxResultFresh(existingSources: any): boolean {
  if (!existingSources || typeof existingSources !== 'object') return false;
  const otxData = existingSources.otx;
  if (!otxData || !otxData.analyzedAt) return false;

  const analyzedTime = new Date(otxData.analyzedAt).getTime();
  if (isNaN(analyzedTime)) return false;

  return Date.now() - analyzedTime < FRESHNESS_WINDOW_MS;
}

/**
 * Checks whether existing sources contain a fresh NIST NVD analysis result
 */
function isNvdResultFresh(existingSources: any): boolean {
  if (!existingSources || typeof existingSources !== 'object') return false;
  const nvdData = existingSources.nvd;
  if (!nvdData || !nvdData.analyzedAt) return false;

  const analyzedTime = new Date(nvdData.analyzedAt).getTime();
  if (isNaN(analyzedTime)) return false;

  return Date.now() - analyzedTime < FRESHNESS_WINDOW_MS;
}

export async function initiateAsyncIOCAnalysis(dto: IAnalyzeIOCDTO, userId: string) {
  const detected = detectAndNormalizeIOC(dto.value);
  const iocType = detected.type as IOCType;

  // 1. Get or create initial global/user IOC record
  let ioc = await prisma.iOC.findUnique({
    where: {
      normalizedValue_type: {
        normalizedValue: detected.normalizedValue,
        type: iocType,
      },
    },
  });

  if (!ioc) {
    ioc = await prisma.iOC.create({
      data: {
        value: detected.value,
        type: iocType,
        normalizedValue: detected.normalizedValue,
        userId,
      },
    });
  }

  // 2. Get or create private Investigation record for current user
  let inv = await prisma.investigation.findFirst({
    where: {
      userId,
      iocId: ioc.id,
    },
  });

  if (!inv) {
    inv = await prisma.investigation.create({
      data: {
        userId,
        title: `Investigation: ${detected.value} (${iocType})`,
        description: `Automated threat assessment for ${detected.value}`,
        status: 'ACTIVE',
        iocId: ioc.id,
        isPrivate: true,
      },
    });
  } else {
    await prisma.investigation.update({
      where: { id: inv.id },
      data: { updatedAt: new Date() },
    });
  }

  // 3. Create persistent AnalysisJob record in database
  const job = await prisma.analysisJob.create({
    data: {
      userId,
      investigationId: inv.id,
      iocId: ioc.id,
      indicator: detected.value,
      type: iocType,
      status: 'QUEUED',
      stage: 'QUEUED',
      progress: 0,
    },
  });

  // 4. Enqueue job into BullMQ background queue
  await enqueueIOCAnalysisJob({
    jobId: job.id,
    userId,
    investigationId: inv.id,
    iocId: ioc.id,
    indicator: detected.value,
    type: iocType,
  });

  return {
    jobId: job.id,
    investigationId: inv.id,
    iocId: ioc.id,
    status: 'QUEUED',
    ioc,
  };
}

export async function analyzeAndStoreIOC(dto: IAnalyzeIOCDTO, userId?: string): Promise<IOC> {
  const detected = detectAndNormalizeIOC(dto.value);
  const iocType = detected.type as IOCType;

  // Search by @@unique([normalizedValue, type]) constraint
  const existingIOC = await prisma.iOC.findUnique({
    where: {
      normalizedValue_type: {
        normalizedValue: detected.normalizedValue,
        type: iocType as any,
      },
    },
  });

  const existingSources = (existingIOC?.sources as Record<string, any>) || {};

  const vtFresh = isVtResultFresh(existingSources);
  const abuseFresh = isAbuseIPDBResultFresh(existingSources);
  const otxFresh = isOtxResultFresh(existingSources);
  const nvdFresh = isNvdResultFresh(existingSources);

  let targetIOC: IOC;

  // If existing record is fresh for all applicable sources, return cached record
  if (existingIOC && vtFresh && abuseFresh && otxFresh && nvdFresh) {
    targetIOC = await prisma.iOC.update({
      where: { id: existingIOC.id },
      data: {
        analysisCount: { increment: 1 },
        lastSeen: new Date(),
        updatedAt: new Date(),
        ...(userId && !existingIOC.userId ? { userId } : {}),
      },
    });
  } else {
    // Determine source applicability
    const isCVE = iocType === 'CVE';
    const isIP = iocType === 'IPv4' || iocType === 'IPv6';

    const needVt = !isCVE && !vtFresh;
    const needAbuse = isIP && !abuseFresh;
    const needOtx = !isCVE && !otxFresh;
    const needNvd = isCVE && !nvdFresh;

    // Create parallel promises array for concurrent execution using Promise.allSettled
    const fetchPromises: Promise<any>[] = [];
    let vtIndex = -1;
    let abuseIndex = -1;
    let otxIndex = -1;
    let nvdIndex = -1;

    if (needVt) {
      vtIndex = fetchPromises.length;
      fetchPromises.push(fetchVirusTotalIntelligence(iocType, detected.normalizedValue));
    }

    if (needAbuse) {
      abuseIndex = fetchPromises.length;
      fetchPromises.push(fetchAbuseIPDBIntelligence(iocType, detected.normalizedValue));
    }

    if (needOtx) {
      otxIndex = fetchPromises.length;
      fetchPromises.push(fetchOTXIntelligence(iocType, detected.normalizedValue));
    }

    if (needNvd) {
      nvdIndex = fetchPromises.length;
      fetchPromises.push(fetchNVDIntelligence(iocType, detected.normalizedValue));
    }

    const settledResults = await Promise.allSettled(fetchPromises);

    // Resolve VirusTotal Result
    let vtResult: IVirusTotalNormalizedResult;
    if (isCVE) {
      const vtDummy = new VirusTotalClient();
      vtResult = vtDummy.buildEmptyResult('NOT_APPLICABLE', 'VirusTotal is not applicable for CVE indicators');
    } else if (needVt && vtIndex >= 0) {
      const res = settledResults[vtIndex];
      if (res && res.status === 'fulfilled') {
        vtResult = res.value;
      } else {
        vtResult = {
          source: 'VirusTotal',
          status: 'UNAVAILABLE',
          analyzedAt: new Date().toISOString(),
          detections: 0,
          total: 0,
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          reputation: 0,
          country: null,
          lastAnalysisDate: null,
          maliciousNames: [],
          categories: [],
          errorMessage: res && res.status === 'rejected' ? res.reason?.message : 'VirusTotal fetch failed',
        };
      }
      if (
        (vtResult.status === 'RATE_LIMITED' || vtResult.status === 'UNAVAILABLE' || vtResult.status === 'ERROR') &&
        existingSources.virusTotal &&
        existingSources.virusTotal.status === 'SUCCESS'
      ) {
        vtResult = existingSources.virusTotal;
      }
    } else {
      vtResult = existingSources.virusTotal;
    }

    // Resolve AbuseIPDB Result
    let abuseResult: IAbuseIPDBNormalizedResult;
    if (!isIP) {
      const abuseDummy = new AbuseIPDBClient();
      abuseResult = abuseDummy.buildEmptyResult('NOT_APPLICABLE', 'AbuseIPDB only supports IP indicators');
    } else if (needAbuse && abuseIndex >= 0) {
      const res = settledResults[abuseIndex];
      if (res && res.status === 'fulfilled') {
        abuseResult = res.value;
      } else {
        const abuseDummy = new AbuseIPDBClient();
        abuseResult = abuseDummy.buildEmptyResult(
          'UNAVAILABLE',
          res && res.status === 'rejected' ? res.reason?.message : 'AbuseIPDB fetch failed',
          detected.normalizedValue
        );
      }
      if (
        (abuseResult.status === 'RATE_LIMITED' || abuseResult.status === 'UNAVAILABLE' || abuseResult.status === 'ERROR') &&
        existingSources.abuseIPDB &&
        existingSources.abuseIPDB.status === 'SUCCESS'
      ) {
        abuseResult = existingSources.abuseIPDB;
      }
    } else {
      abuseResult = existingSources.abuseIPDB;
    }

    // Resolve AlienVault OTX Result
    let otxResult: IOTXNormalizedResult;
    if (isCVE) {
      const otxDummy = new OTXClient();
      otxResult = otxDummy.buildEmptyResult('NOT_APPLICABLE', 'AlienVault OTX is not applicable for CVE indicators');
    } else if (needOtx && otxIndex >= 0) {
      const res = settledResults[otxIndex];
      if (res && res.status === 'fulfilled') {
        otxResult = res.value;
      } else {
        const otxDummy = new OTXClient();
        otxResult = otxDummy.buildEmptyResult(
          'UNAVAILABLE',
          res && res.status === 'rejected' ? res.reason?.message : 'AlienVault OTX fetch failed',
          detected.normalizedValue
        );
      }
      if (
        (otxResult.status === 'RATE_LIMITED' ||
          otxResult.status === 'TIMEOUT' ||
          otxResult.status === 'UNAVAILABLE' ||
          otxResult.status === 'ERROR') &&
        existingSources.otx &&
        existingSources.otx.status === 'SUCCESS'
      ) {
        otxResult = existingSources.otx;
      }
    } else {
      otxResult = existingSources.otx;
    }

    // Resolve NIST NVD Result
    let nvdResult: INVDNormalizedResult;
    if (!isCVE) {
      const nvdDummy = new NVDClient();
      nvdResult = nvdDummy.buildEmptyResult('NOT_APPLICABLE', 'NIST NVD is only applicable for CVE indicators');
    } else if (needNvd && nvdIndex >= 0) {
      const res = settledResults[nvdIndex];
      if (res && res.status === 'fulfilled') {
        nvdResult = res.value;
      } else {
        const nvdDummy = new NVDClient();
        nvdResult = nvdDummy.buildEmptyResult(
          'UNAVAILABLE',
          res && res.status === 'rejected' ? res.reason?.message : 'NIST NVD fetch failed',
          detected.normalizedValue
        );
      }
      if (
        (nvdResult.status === 'RATE_LIMITED' || nvdResult.status === 'UNAVAILABLE' || nvdResult.status === 'ERROR') &&
        existingSources.nvd &&
        existingSources.nvd.status === 'SUCCESS'
      ) {
        nvdResult = existingSources.nvd;
      }
    } else {
      nvdResult = existingSources.nvd;
    }

    // Calculate combined multi-source risk score & level (VT + AbuseIPDB + OTX + NVD)
    const { riskScore, riskLevel } = calculateCombinedRiskScore(vtResult, abuseResult, otxResult, nvdResult);

    // Aggregate deduplicated threat intelligence arrays across sources
    const malwareSet = new Set<string>();
    const threatActorsSet = new Set<string>();
    const mitreTechniquesSet = new Set<string>();

    if (vtResult?.maliciousNames) {
      vtResult.maliciousNames.forEach(m => malwareSet.add(m));
    }
    if (otxResult?.malware) {
      otxResult.malware.forEach(m => malwareSet.add(m));
    }
    if (otxResult?.threatActors) {
      otxResult.threatActors.forEach(t => threatActorsSet.add(t));
    }
    if (otxResult?.mitreTechniques) {
      otxResult.mitreTechniques.forEach(m => mitreTechniquesSet.add(m));
    }

    // Correlate MITRE ATT&CK Context from aggregated threat intelligence
    let mitreResult: any;
    try {
      mitreResult = await correlateIOCContext({
        malware: Array.from(malwareSet),
        threatActors: Array.from(threatActorsSet),
        mitreTechniques: Array.from(mitreTechniquesSet),
      });
    } catch (err: any) {
      mitreResult = {
        status: 'UNAVAILABLE',
        techniques: [],
        software: [],
        groups: [],
        analyzedAt: new Date().toISOString(),
        errorMessage: err.message || 'MITRE correlation failed',
      };
    }

    if (mitreResult && Array.isArray(mitreResult.techniques)) {
      mitreResult.techniques.forEach((t: any) => {
        if (t.id) mitreTechniquesSet.add(t.id);
      });
    }

    let locationResult: any = existingSources?.location || null;
    if (isIP) {
      try {
        locationResult = await resolveIPLocation(detected.normalizedValue, vtResult, abuseResult);
      } catch (err: any) {
        locationResult = {
          country: abuseResult?.countryCode || vtResult?.country || null,
          countryCode: abuseResult?.countryCode || vtResult?.country || null,
          region: null,
          city: null,
          latitude: null,
          longitude: null,
          isp: abuseResult?.isp || null,
          org: null,
          asn: null,
          source: 'Baseline Telemetry',
        };
      }
    }

    const updatedSources = {
      ...existingSources,
      virusTotal: vtResult,
      abuseIPDB: abuseResult,
      otx: otxResult,
      nvd: nvdResult,
      mitre: mitreResult,
      location: locationResult,
    };


    if (existingIOC) {
      targetIOC = await prisma.iOC.update({
        where: { id: existingIOC.id },
        data: {
          analysisCount: { increment: 1 },
          lastSeen: new Date(),
          sources: updatedSources as any,
          riskScore,
          riskLevel: riskLevel as any,
          malware: Array.from(malwareSet),
          threatActors: Array.from(threatActorsSet),
          mitreTechniques: Array.from(mitreTechniquesSet),
        },
      });
    } else {
      targetIOC = await prisma.iOC.create({
        data: {
          value: detected.value,
          type: iocType as any,
          normalizedValue: detected.normalizedValue,
          riskScore,
          riskLevel: riskLevel as any,
          sources: updatedSources as any,
          malware: Array.from(malwareSet),
          threatActors: Array.from(threatActorsSet),
          mitreTechniques: Array.from(mitreTechniquesSet),
          firstSeen: new Date(),
          lastSeen: new Date(),
          analysisCount: 1,
          ...(userId ? { userId } : {}),
        },
      });
    }

    await correlateIOCAllEntities(targetIOC.id);
  }

  // Create or update a private Investigation record for the user if userId is provided
  if (userId) {
    const existingInv = await prisma.investigation.findFirst({
      where: {
        userId,
        iocId: targetIOC.id,
      },
    });

    if (existingInv) {
      await prisma.investigation.update({
        where: { id: existingInv.id },
        data: { updatedAt: new Date() },
      });
    } else {
      await prisma.investigation.create({
        data: {
          userId,
          title: `Investigation: ${detected.value} (${iocType})`,
          description: `Automated threat assessment for ${detected.value}`,
          status: 'ACTIVE',
          iocId: targetIOC.id,
          isPrivate: true,
        },
      });
    }
  }

  return targetIOC;
}

export async function getIOCByIdOrValue(identifier: string, userId?: string, role?: string): Promise<IOC> {
  const cleanId = identifier.trim();

  // Check if identifier corresponds to an Investigation record
  const inv = await prisma.investigation.findUnique({
    where: { id: cleanId },
    include: { ioc: true },
  });

  if (inv) {
    if (userId && role !== 'ADMIN' && inv.userId !== userId) {
      throw new AppError('IOC record not found', 404, 'IOC_NOT_FOUND');
    }
    if (inv.ioc) {
      const latestJob = await prisma.analysisJob.findFirst({
        where: {
          OR: [
            { investigationId: inv.id },
            { iocId: inv.ioc.id },
          ],
          ...(userId && role !== 'ADMIN' ? { userId } : {}),
        },
        orderBy: { createdAt: 'desc' },
      });
      return {
        ...inv.ioc,
        jobId: latestJob?.id,
        jobStatus: latestJob?.status,
        jobStage: latestJob?.stage,
        jobProgress: latestJob?.progress,
        investigationId: inv.id,
      } as any;
    }
  }

  let ioc = await prisma.iOC.findFirst({
    where: {
      OR: [
        { id: cleanId },
        { normalizedValue: cleanId.toLowerCase() },
        { value: cleanId },
        { normalizedValue: cleanId.replace(/^ioc-/, '').toLowerCase() },
      ],
    },
  });

  if (!ioc) {
    const rawVal = cleanId.replace(/^ioc-/, '').trim();
    if (rawVal) {
      try {
        ioc = await analyzeAndStoreIOC({ value: rawVal }, userId);
      } catch (err: any) {
        throw new AppError('IOC record not found', 404, 'IOC_NOT_FOUND');
      }
    } else {
      throw new AppError('IOC record not found', 404, 'IOC_NOT_FOUND');
    }
  }

  // IOC intelligence data is globally readable for threat analysis operations

  const updated = await prisma.iOC.update({
    where: { id: ioc.id },
    data: {
      lastSeen: new Date(),
      updatedAt: new Date(),
    },
  });

  const latestJob = await prisma.analysisJob.findFirst({
    where: {
      OR: [
        { iocId: ioc.id },
        { indicator: ioc.value },
        { indicator: ioc.normalizedValue },
      ],
      ...(userId && role !== 'ADMIN' ? { userId } : {}),
    },
    orderBy: { createdAt: 'desc' },
  });

  return {
    ...updated,
    jobId: latestJob?.id,
    jobStatus: latestJob?.status,
    jobStage: latestJob?.stage,
    jobProgress: latestJob?.progress,
    investigationId: latestJob?.investigationId,
  } as any;
}

export async function queryIOCs(params: IGetIOCsQuery, userId?: string, role?: string) {
  const page = Math.max(1, params.page || 1);
  const limit = Math.min(Math.max(1, params.limit || 20), 100);
  const skip = (page - 1) * limit;

  const where: any = {};

  if (userId && role !== 'ADMIN') {
    where.OR = [
      { userId: userId },
      { userId: null }, // Include baseline global IOCs
    ];
  }

  if (params.type) {
    where.type = params.type;
  }

  if (params.riskLevel) {
    where.riskLevel = params.riskLevel;
  }

  if (params.search) {
    const term = params.search.trim();
    const searchFilter = [
      { value: { contains: term, mode: 'insensitive' } },
      { normalizedValue: { contains: term, mode: 'insensitive' } },
    ];
    if (where.OR) {
      where.AND = [
        { OR: where.OR },
        { OR: searchFilter },
      ];
      delete where.OR;
    } else {
      where.OR = searchFilter;
    }
  }

  const sortBy = params.sortBy || 'createdAt';
  const sortOrder = params.sortOrder === 'asc' ? 'asc' : 'desc';

  const [iocs, total] = await Promise.all([
    prisma.iOC.findMany({
      where,
      skip,
      take: limit,
      orderBy: { [sortBy]: sortOrder },
    }),
    prisma.iOC.count({ where }),
  ]);

  const totalPages = Math.ceil(total / limit);

  return {
    items: iocs,
    pagination: {
      page,
      limit,
      total,
      totalPages,
    },
  };
}

import { Worker, Job } from 'bullmq';
import { prisma } from '../config/prisma.js';
import { bullmqWorkerOptions } from '../config/redis.js';
import { emitToUser } from '../config/socket.js';
import { logger } from '../utils/logger.js';
import { IOC_ANALYSIS_QUEUE_NAME, IIOCAnalysisJobPayload } from './queue.js';
import { detectAndNormalizeIOC } from '../utils/iocDetector.js';
import { fetchVirusTotalIntelligence } from '../integrations/virustotal/virustotal.service.js';
import { fetchAbuseIPDBIntelligence } from '../integrations/abuseipdb/abuseipdb.service.js';
import { fetchOTXIntelligence } from '../integrations/otx/otx.service.js';
import { fetchNVDIntelligence } from '../integrations/nvd/nvd.service.js';
import { VirusTotalClient } from '../integrations/virustotal/virustotal.client.js';
import { AbuseIPDBClient } from '../integrations/abuseipdb/abuseipdb.client.js';
import { OTXClient } from '../integrations/otx/otx.client.js';
import { NVDClient } from '../integrations/nvd/nvd.client.js';
import { calculateCombinedRiskScore } from '../utils/riskScorer.js';
import { correlateIOCContext } from '../services/mitreService.js';
import { correlateIOCAllEntities } from '../services/correlation.service.js';
import { getOrGenerateAIAnalysis } from '../services/ai.service.js';
import { IOCType } from '@prisma/client';
import { resolveIPLocation } from '../utils/ipGeo.js';


export async function updateJobState(
  jobId: string,
  userId: string,
  data: {
    status?: any;
    stage?: any;
    progress?: number;
    error?: string | null;
    providerStatus?: any;
    iocId?: string;
    completedAt?: Date;
  }
) {
  try {
    const updatedJob = await prisma.analysisJob.update({
      where: { id: jobId },
      data: {
        ...(data.status ? { status: data.status } : {}),
        ...(data.stage ? { stage: data.stage } : {}),
        ...(data.progress !== undefined ? { progress: data.progress } : {}),
        ...(data.error !== undefined ? { error: data.error } : {}),
        ...(data.providerStatus ? { providerStatus: data.providerStatus } : {}),
        ...(data.iocId ? { iocId: data.iocId } : {}),
        ...(data.completedAt ? { completedAt: data.completedAt } : {}),
      },
    });

    emitToUser(userId, 'analysis:progress', {
      jobId: updatedJob.id,
      investigationId: updatedJob.investigationId,
      iocId: updatedJob.iocId,
      indicator: updatedJob.indicator,
      status: updatedJob.status,
      stage: updatedJob.stage,
      progress: updatedJob.progress,
      error: updatedJob.error,
      updatedAt: updatedJob.updatedAt.toISOString(),
    });

    return updatedJob;
  } catch (err: any) {
    logger.warn({ jobId, error: err.message }, 'Failed to update AnalysisJob database state');
    return null;
  }
}

export async function processIOCAnalysisJob(payload: IIOCAnalysisJobPayload): Promise<void> {
  const { jobId, userId, investigationId, indicator, type } = payload;

  logger.info({ jobId, userId, indicator, type }, 'WORKER_JOB_STARTED: Processing IOC background analysis job');

  // Check if job exists in DB
  const dbJob = await prisma.analysisJob.findUnique({ where: { id: jobId } });
  if (dbJob && (dbJob.status === 'COMPLETED' || dbJob.status === 'CANCELLED')) {
    logger.info({ jobId }, 'Job already completed or cancelled, skipping processing');
    return;
  }

  // Stage 1: INITIALIZING (Progress 10%)
  await updateJobState(jobId, userId, {
    status: 'PROCESSING',
    stage: 'INITIALIZING',
    progress: 10,
  });

  const detected = detectAndNormalizeIOC(indicator);
  const iocType = (detected.type || type) as IOCType;
  const isCVE = iocType === 'CVE';
  const isIP = iocType === 'IPv4' || iocType === 'IPv6';

  // Find existing IOC record for freshness check
  const existingIOC = await prisma.iOC.findUnique({
    where: {
      normalizedValue_type: {
        normalizedValue: detected.normalizedValue,
        type: iocType,
      },
    },
  });

  const existingSources = (existingIOC?.sources as Record<string, any>) || {};

  // Stage 2: VIRUSTOTAL (Progress 25%)
  await updateJobState(jobId, userId, { stage: 'VIRUSTOTAL', progress: 25 });
  let vtResult: any;
  if (isCVE) {
    const vtDummy = new VirusTotalClient();
    vtResult = vtDummy.buildEmptyResult('NOT_APPLICABLE', 'VirusTotal is not applicable for CVE indicators');
  } else {
    try {
      vtResult = await fetchVirusTotalIntelligence(iocType, detected.normalizedValue);
    } catch (err: any) {
      vtResult = {
        source: 'VirusTotal',
        status: 'UNAVAILABLE',
        analyzedAt: new Date().toISOString(),
        errorMessage: err.message || 'VirusTotal fetch failed',
      };
    }
  }

  // Stage 3: ABUSEIPDB (Progress 40%)
  await updateJobState(jobId, userId, { stage: 'ABUSEIPDB', progress: 40 });
  let abuseResult: any;
  if (!isIP) {
    const abuseDummy = new AbuseIPDBClient();
    abuseResult = abuseDummy.buildEmptyResult('NOT_APPLICABLE', 'AbuseIPDB only supports IP indicators');
  } else {
    try {
      abuseResult = await fetchAbuseIPDBIntelligence(iocType, detected.normalizedValue);
    } catch (err: any) {
      const abuseDummy = new AbuseIPDBClient();
      abuseResult = abuseDummy.buildEmptyResult('UNAVAILABLE', err.message || 'AbuseIPDB fetch failed', detected.normalizedValue);
    }
  }

  // Stage 4: OTX (Progress 55%)
  await updateJobState(jobId, userId, { stage: 'OTX', progress: 55 });
  let otxResult: any;
  if (isCVE) {
    const otxDummy = new OTXClient();
    otxResult = otxDummy.buildEmptyResult('NOT_APPLICABLE', 'AlienVault OTX is not applicable for CVE indicators');
  } else {
    try {
      otxResult = await fetchOTXIntelligence(iocType, detected.normalizedValue);
    } catch (err: any) {
      const otxDummy = new OTXClient();
      otxResult = otxDummy.buildEmptyResult('UNAVAILABLE', err.message || 'AlienVault OTX fetch failed', detected.normalizedValue);
    }
  }

  // Stage 5: NVD (Progress 65%)
  await updateJobState(jobId, userId, { stage: 'NVD', progress: 65 });
  let nvdResult: any;
  if (!isCVE) {
    const nvdDummy = new NVDClient();
    nvdResult = nvdDummy.buildEmptyResult('NOT_APPLICABLE', 'NIST NVD is only applicable for CVE indicators');
  } else {
    try {
      nvdResult = await fetchNVDIntelligence(iocType, detected.normalizedValue);
    } catch (err: any) {
      const nvdDummy = new NVDClient();
      nvdResult = nvdDummy.buildEmptyResult('UNAVAILABLE', err.message || 'NIST NVD fetch failed', detected.normalizedValue);
    }
  }

  // Stage 6: RISK SCORING & MITRE CORRELATION (Progress 75%)
  await updateJobState(jobId, userId, { stage: 'RISK_SCORING', progress: 75 });
  const { riskScore, riskLevel } = calculateCombinedRiskScore(vtResult, abuseResult, otxResult, nvdResult);

  const malwareSet = new Set<string>();
  const threatActorsSet = new Set<string>();
  const mitreTechniquesSet = new Set<string>();

  if (vtResult?.maliciousNames) vtResult.maliciousNames.forEach((m: string) => malwareSet.add(m));
  if (otxResult?.malware) otxResult.malware.forEach((m: string) => malwareSet.add(m));
  if (otxResult?.threatActors) otxResult.threatActors.forEach((t: string) => threatActorsSet.add(t));
  if (otxResult?.mitreTechniques) otxResult.mitreTechniques.forEach((m: string) => mitreTechniquesSet.add(m));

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


  // Persist updated/created IOC in PostgreSQL
  let targetIOC: any;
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
        type: iocType,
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

  // Stage 7: CORRELATION & TIMELINE (Progress 85%)
  await updateJobState(jobId, userId, { stage: 'CORRELATION', progress: 85 });
  try {
    await correlateIOCAllEntities(targetIOC.id);
  } catch (err: any) {
    logger.warn({ iocId: targetIOC.id, error: err.message }, 'Advanced correlation encountered error during background processing');
  }

  // Update private Investigation record for user
  if (investigationId) {
    await prisma.investigation.update({
      where: { id: investigationId },
      data: {
        iocId: targetIOC.id,
        status: 'ACTIVE',
        updatedAt: new Date(),
      },
    });
  }

  // Stage 8: AI_ANALYSIS (Progress 95%)
  await updateJobState(jobId, userId, { stage: 'AI_ANALYSIS', progress: 95 });
  try {
    await getOrGenerateAIAnalysis(investigationId || targetIOC.id, false);
  } catch (err: any) {
    logger.warn({ iocId: targetIOC.id, error: err.message }, 'Gemini AI threat synthesis warning during background job');
  }

  // Stage 9: FINALIZING & COMPLETED (Progress 100%)
  const providerStatusMap = {
    virusTotal: vtResult?.status || 'UNKNOWN',
    abuseIPDB: abuseResult?.status || 'UNKNOWN',
    otx: otxResult?.status || 'UNKNOWN',
    nvd: nvdResult?.status || 'UNKNOWN',
    mitre: mitreResult?.status || 'UNKNOWN',
  };

  const finalJobStatus = (
    vtResult?.status === 'UNAVAILABLE' ||
    abuseResult?.status === 'UNAVAILABLE' ||
    otxResult?.status === 'UNAVAILABLE' ||
    nvdResult?.status === 'UNAVAILABLE'
  ) ? 'COMPLETED_WITH_WARNINGS' : 'COMPLETED';

  await updateJobState(jobId, userId, {
    status: finalJobStatus,
    stage: 'COMPLETED',
    progress: 100,
    iocId: targetIOC.id,
    providerStatus: providerStatusMap,
    completedAt: new Date(),
  });

  emitToUser(userId, 'analysis:completed', {
    jobId,
    investigationId,
    iocId: targetIOC.id,
    indicator: targetIOC.value || indicator,
    status: finalJobStatus,
    stage: 'COMPLETED',
    progress: 100,
  });

  logger.info({ jobId, userId, indicator, status: finalJobStatus }, 'WORKER_JOB_COMPLETED: IOC background analysis completed successfully');
}

// BullMQ Worker Process (CONCURRENCY: 3-5 jobs)
let iocWorker: Worker<IIOCAnalysisJobPayload> | null = null;

try {
  if (process.env.NODE_ENV !== 'test') {
    iocWorker = new Worker<IIOCAnalysisJobPayload>(
      IOC_ANALYSIS_QUEUE_NAME,
      async (job: Job<IIOCAnalysisJobPayload>) => {
        await processIOCAnalysisJob(job.data);
      },
      {
        connection: bullmqWorkerOptions as any,
        concurrency: 3,
      }
    );

    iocWorker.on('error', (err) => {
      logger.debug({ message: err.message }, 'BullMQ Worker connection error (handled)');
    });

    iocWorker.on('failed', async (job, err) => {
      if (job) {
        logger.error({ jobId: job.id, error: err.message, attempts: job.attemptsMade }, 'Worker job failed');
        await updateJobState(job.data.jobId, job.data.userId, {
          status: 'FAILED',
          stage: 'FAILED',
          error: err.message,
        });
        emitToUser(job.data.userId, 'analysis:failed', {
          jobId: job.data.jobId,
          investigationId: job.data.investigationId,
          iocId: job.data.iocId,
          indicator: job.data.indicator,
          status: 'FAILED',
          stage: 'FAILED',
          error: err.message,
        });
      }
    });
  }
} catch (err: any) {
  logger.warn({ message: err.message }, 'BullMQ Worker initialization warning: Redis service unavailable.');
}

export function getIOCWorker(): Worker<IIOCAnalysisJobPayload> | null {
  return iocWorker;
}

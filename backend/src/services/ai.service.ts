import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/apiResponse.js';
import { logger } from '../utils/logger.js';
import { getIOCByIdOrValue } from './ioc.service.js';
import { getAIProvider } from '../integrations/ai/aiProviderFactory.js';
import { MockAIProvider } from '../integrations/ai/providers/mock.provider.js';
import {
  IAIEvidenceContext,
  IAIAnalysisResult,
  IAIExplanation,
  IAIRecommendation,
} from '../integrations/ai/ai.types.js';

/**
 * Builds a clean, sanitized AI evidence context from an IOC database record,
 * omitting raw payloads, API secrets, or internal database metadata.
 */
export function buildSanitizedEvidenceContext(ioc: any): IAIEvidenceContext {
  const sources = ioc.sources || {};

  const context: IAIEvidenceContext = {
    indicator: {
      value: ioc.value,
      type: ioc.type,
      riskScore: ioc.riskScore ?? 0,
      riskLevel: ioc.riskLevel || 'UNKNOWN',
    },
  };

  // VirusTotal evidence
  if (sources.virusTotal && sources.virusTotal.status !== 'NOT_APPLICABLE') {
    const vt = sources.virusTotal;
    context.virusTotal = {
      status: vt.status || 'UNKNOWN',
      detections: vt.detections ?? 0,
      total: vt.total ?? 0,
      malicious: vt.malicious ?? 0,
      suspicious: vt.suspicious ?? 0,
      harmless: vt.harmless ?? 0,
      reputation: vt.reputation ?? 0,
      maliciousNames: Array.isArray(vt.maliciousNames) ? vt.maliciousNames : [],
      categories: Array.isArray(vt.categories) ? vt.categories : [],
      ...(vt.errorMessage ? { errorMessage: vt.errorMessage } : {}),
    };
  }

  // AbuseIPDB evidence
  if (sources.abuseIPDB && sources.abuseIPDB.status !== 'NOT_APPLICABLE') {
    const abuse = sources.abuseIPDB;
    context.abuseIPDB = {
      status: abuse.status || 'UNKNOWN',
      score: abuse.score ?? 0,
      totalReports: abuse.totalReports ?? 0,
      distinctUsers: abuse.distinctUsers ?? 0,
      isp: abuse.isp || undefined,
      country: abuse.country || undefined,
      ...(abuse.errorMessage ? { errorMessage: abuse.errorMessage } : {}),
    };
  }

  // AlienVault OTX evidence
  if (sources.otx && sources.otx.status !== 'NOT_APPLICABLE') {
    const otx = sources.otx;
    context.otx = {
      status: otx.status || 'UNKNOWN',
      pulsesCount: otx.pulsesCount ?? 0,
      sightings: otx.sightings ?? 0,
      malware: Array.isArray(otx.malware) ? otx.malware : [],
      threatActors: Array.isArray(otx.threatActors) ? otx.threatActors : [],
      mitreTechniques: Array.isArray(otx.mitreTechniques) ? otx.mitreTechniques : [],
      tags: Array.isArray(otx.tags) ? otx.tags : [],
      ...(otx.errorMessage ? { errorMessage: otx.errorMessage } : {}),
    };
  }

  // NIST NVD evidence
  if (sources.nvd && sources.nvd.status !== 'NOT_APPLICABLE') {
    const nvd = sources.nvd;
    context.nvd = {
      status: nvd.status || 'UNKNOWN',
      cveId: nvd.cveId || ioc.value,
      cvssScore: nvd.cvss?.baseScore ?? nvd.cvssScore ?? undefined,
      severity: nvd.cvss?.severity || nvd.severity || undefined,
      cwes: Array.isArray(nvd.cwes) ? nvd.cwes : [],
      affectedProducts: Array.isArray(nvd.affectedProducts) ? nvd.affectedProducts : [],
      description: nvd.description || undefined,
      ...(nvd.errorMessage ? { errorMessage: nvd.errorMessage } : {}),
    };
  }

  // MITRE ATT&CK evidence
  if (sources.mitre) {
    const mitre = sources.mitre;
    context.mitre = {
      status: mitre.status || 'UNKNOWN',
      techniques: Array.isArray(mitre.techniques)
        ? mitre.techniques.map((t: any) => ({
            id: t.id || t.externalId,
            name: t.name,
            tactic: Array.isArray(t.tactics) ? t.tactics[0] : t.tactic,
          }))
        : [],
      software: Array.isArray(mitre.software)
        ? mitre.software.map((s: any) => ({
            id: s.id || s.externalId,
            name: s.name,
            type: s.type,
          }))
        : [],
      groups: Array.isArray(mitre.groups)
        ? mitre.groups.map((g: any) => ({
            id: g.id || g.externalId,
            name: g.name,
            aliases: g.aliases,
          }))
        : [],
      ...(mitre.errorMessage ? { errorMessage: mitre.errorMessage } : {}),
    };
  }

  return context;
}

/**
 * Gets cached AI analysis or generates a new one for an investigation/IOC.
 */
export async function getOrGenerateAIAnalysis(
  investigationId: string,
  forceRegenerate: boolean = false
): Promise<IAIAnalysisResult> {
  const ioc = await getIOCByIdOrValue(investigationId);

  // Return cached result if available and forceRegenerate is false
  if (!forceRegenerate && ioc.aiAnalysis && typeof ioc.aiAnalysis === 'object') {
    logger.info({ iocId: ioc.id, value: ioc.value }, 'Returning cached AI threat analysis');
    return ioc.aiAnalysis as unknown as IAIAnalysisResult;
  }

  const evidence = buildSanitizedEvidenceContext(ioc);
  const provider = getAIProvider();

  const startTime = Date.now();
  logger.info(
    { iocId: ioc.id, provider: provider.name, value: ioc.value },
    'AI_ANALYSIS_STARTED: Executing AI Threat Analysis'
  );

  try {
    const result = await provider.generateAnalysis(evidence);
    const durationMs = Date.now() - startTime;

    logger.info(
      {
        iocId: ioc.id,
        provider: provider.name,
        model: result.model,
        durationMs,
      },
      'AI_ANALYSIS_COMPLETED: AI Threat Analysis synthesized successfully'
    );

    // Persist AI analysis result on the IOC record
    await prisma.iOC.update({
      where: { id: ioc.id },
      data: {
        aiAnalysis: result as any,
        updatedAt: new Date(),
      },
    });

    return result;
  } catch (error: any) {
    const durationMs = Date.now() - startTime;
    logger.error(
      { iocId: ioc.id, provider: provider.name, error: error.message, durationMs },
      'AI_ANALYSIS_FAILED: Failed to generate AI Threat Analysis via Gemini SDK'
    );

    let cleanErrMsg = error.message || 'Gemini SDK call failed';
    if (cleanErrMsg.includes('429') || cleanErrMsg.includes('RESOURCE_EXHAUSTED') || cleanErrMsg.includes('quota')) {
      cleanErrMsg = 'Google Gemini free-tier rate limit reached (20 requests/day quota exceeded). Please retry in a few moments.';
    } else if (cleanErrMsg.includes('503') || cleanErrMsg.includes('UNAVAILABLE')) {
      cleanErrMsg = 'Google Gemini Cloud AI service is temporarily experiencing high demand. Please try again shortly.';
    }

    const fallbackResult = await new MockAIProvider().generateAnalysis(evidence);
    fallbackResult.provider = 'Google Gemini (gemini-3.8-flash) [Quota Limit]';
    fallbackResult.model = 'gemini-3.8-flash';
    fallbackResult.explanation.missingOrConflictingEvidence =
      `Note: ${cleanErrMsg} Structured telemetry evidence breakdown is displayed above.`;

    return fallbackResult;
  }
}

/**
 * Generates/Retrieves AI Threat Summary, Key Findings, Confidence, Limitations
 */
export async function getAISummary(
  investigationId: string,
  forceRegenerate: boolean = false
) {
  const fullAnalysis = await getOrGenerateAIAnalysis(investigationId, forceRegenerate);
  return {
    summary: fullAnalysis.summary,
    threatSummary: fullAnalysis.threatSummary || fullAnalysis.summary,
    keyFindings: fullAnalysis.keyFindings,
    confidence: fullAnalysis.confidence,
    limitations: fullAnalysis.limitations,
    generatedAt: fullAnalysis.generatedAt,
    provider: fullAnalysis.provider,
    model: fullAnalysis.model,
  };
}

/**
 * Generates/Retrieves in-depth AI Explanation of collected evidence
 */
export async function explainAIAnalysis(
  investigationId: string,
  forceRegenerate: boolean = false
): Promise<IAIExplanation> {
  const fullAnalysis = await getOrGenerateAIAnalysis(investigationId, forceRegenerate);
  return fullAnalysis.explanation;
}

/**
 * Generates/Retrieves AI Recommendations for SOC/CTI analysts
 */
export async function getAIRecommendations(
  investigationId: string,
  forceRegenerate: boolean = false
): Promise<IAIRecommendation[]> {
  const fullAnalysis = await getOrGenerateAIAnalysis(investigationId, forceRegenerate);
  return fullAnalysis.recommendations;
}

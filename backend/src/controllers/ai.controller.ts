import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, AppError } from '../utils/apiResponse.js';
import {
  getAISummary,
  explainAIAnalysis,
  getAIRecommendations,
  getOrGenerateAIAnalysis,
} from '../services/ai.service.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';
import { getIOCByIdOrValue } from '../services/ioc.service.js';

function extractInvestigationId(req: AuthenticatedRequest): string {
  const id =
    req.body?.investigationId ||
    req.body?.iocId ||
    req.body?.value ||
    req.body?.id ||
    req.params?.id;

  if (!id || typeof id !== 'string' || !id.trim()) {
    throw new AppError(
      'investigationId parameter is required',
      400,
      'INVALID_INVESTIGATION_ID'
    );
  }
  return id.trim();
}

export const handleGetAISummary = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const investigationId = extractInvestigationId(req);
  await getIOCByIdOrValue(investigationId, req.user?.userId, req.user?.role);
  const forceRegenerate = Boolean(req.body?.forceRegenerate);
  const data = await getAISummary(investigationId, forceRegenerate);
  return sendSuccess(res, data, 'AI threat summary generated successfully', 200);
});

export const handleExplainAnalysis = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const investigationId = extractInvestigationId(req);
  await getIOCByIdOrValue(investigationId, req.user?.userId, req.user?.role);
  const forceRegenerate = Boolean(req.body?.forceRegenerate);
  const data = await explainAIAnalysis(investigationId, forceRegenerate);
  return sendSuccess(res, data, 'AI threat analysis explanation generated successfully', 200);
});

export const handleGetAIRecommendations = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const investigationId = extractInvestigationId(req);
  await getIOCByIdOrValue(investigationId, req.user?.userId, req.user?.role);
  const forceRegenerate = Boolean(req.body?.forceRegenerate);
  const data = await getAIRecommendations(investigationId, forceRegenerate);
  return sendSuccess(res, { recommendations: data }, 'AI analyst recommendations generated successfully', 200);
});

export const handleGetFullAIAnalysis = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const investigationId = extractInvestigationId(req);
  await getIOCByIdOrValue(investigationId, req.user?.userId, req.user?.role);
  const forceRegenerate = Boolean(req.body?.forceRegenerate);
  const data = await getOrGenerateAIAnalysis(investigationId, forceRegenerate);
  return sendSuccess(res, data, 'Full AI threat intelligence analysis completed', 200);
});

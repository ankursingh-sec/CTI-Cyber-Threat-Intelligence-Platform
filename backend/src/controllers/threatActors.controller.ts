import { Request, Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, sendError } from '../utils/apiResponse.js';
import {
  getThreatActorsFromDb,
  getThreatActorDetailFromDb,
  getThreatActorIOCsFromDb,
  getThreatActorMalwareFromDb,
  getThreatActorCampaignsFromDb,
  getThreatActorTechniquesFromDb,
} from '../services/threatActor.service.js';

export const getThreatActors = asyncHandler(async (req: Request, res: Response) => {
  const { search, severity, limit, page } = req.query;

  const actors = await getThreatActorsFromDb({
    search: typeof search === 'string' ? search : undefined,
    severity: typeof severity === 'string' ? severity : undefined,
    limit: limit ? Number(limit) : undefined,
    page: page ? Number(page) : undefined,
  });

  return sendSuccess(res, actors, 'Threat actors retrieved successfully', 200);
});

export const getThreatActorDetail = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  if (!idStr) {
    return sendError(res, 'Threat actor ID or name is required', 400, 'BAD_REQUEST');
  }

  const actor = await getThreatActorDetailFromDb(idStr);

  if (!actor) {
    return sendError(res, `Threat actor '${idStr}' not found`, 404, 'NOT_FOUND');
  }

  return sendSuccess(res, actor, 'Threat actor details retrieved successfully', 200);
});

export const getThreatActorIOCs = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  const iocs = await getThreatActorIOCsFromDb(idStr);
  return sendSuccess(res, iocs, 'Threat actor related IOCs retrieved successfully', 200);
});

export const getThreatActorMalware = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  const malware = await getThreatActorMalwareFromDb(idStr);
  return sendSuccess(res, malware, 'Threat actor malware families retrieved successfully', 200);
});

export const getThreatActorCampaigns = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  const campaigns = await getThreatActorCampaignsFromDb(idStr);
  return sendSuccess(res, campaigns, 'Threat actor campaigns retrieved successfully', 200);
});

export const getThreatActorTechniques = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  const techniques = await getThreatActorTechniquesFromDb(idStr);
  return sendSuccess(res, techniques, 'Threat actor MITRE techniques retrieved successfully', 200);
});

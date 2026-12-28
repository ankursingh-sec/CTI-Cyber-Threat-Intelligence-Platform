import { Request, Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, sendError } from '../utils/apiResponse.js';
import {
  getTechniqueByExternalId,
  searchTechniques,
  getGroupByExternalId,
  getSoftwareByExternalId,
} from '../services/mitreService.js';

export const listTechniques = asyncHandler(async (req: Request, res: Response) => {
  const { q, tactic, isSubTechnique, limit, page } = req.query;

  const results = await searchTechniques({
    q: typeof q === 'string' ? q : undefined,
    tactic: typeof tactic === 'string' ? tactic : undefined,
    isSubTechnique:
      isSubTechnique === 'true' ? true : isSubTechnique === 'false' ? false : undefined,
    limit: limit ? Number(limit) : undefined,
    page: page ? Number(page) : undefined,
  });

  return sendSuccess(res, results, 'MITRE ATT&CK techniques retrieved successfully', 200);
});

export const getTechniqueDetail = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  if (!idStr) {
    return sendError(res, 'Technique ID is required', 400, 'BAD_REQUEST');
  }

  const technique = await getTechniqueByExternalId(idStr);
  if (!technique) {
    return sendError(res, `MITRE ATT&CK technique '${idStr}' not found`, 404, 'NOT_FOUND');
  }

  return sendSuccess(res, technique, 'MITRE ATT&CK technique details retrieved successfully', 200);
});

export const searchMitre = asyncHandler(async (req: Request, res: Response) => {
  const { q } = req.query;
  const searchTerm = typeof q === 'string' ? q : '';

  if (!searchTerm.trim()) {
    return sendError(res, 'Search query string parameter q is required', 400, 'BAD_REQUEST');
  }

  const results = await searchTechniques({ q: searchTerm });
  return sendSuccess(res, results, 'MITRE ATT&CK search results retrieved successfully', 200);
});

export const getGroupDetail = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  if (!idStr) {
    return sendError(res, 'Group ID or name is required', 400, 'BAD_REQUEST');
  }

  const group = await getGroupByExternalId(idStr);
  if (!group) {
    return sendError(res, `MITRE ATT&CK group '${idStr}' not found`, 404, 'NOT_FOUND');
  }

  return sendSuccess(res, group, 'MITRE ATT&CK group details retrieved successfully', 200);
});

export const getSoftwareDetail = asyncHandler(async (req: Request, res: Response) => {
  const idStr = String(req.params.id || '').trim();
  if (!idStr) {
    return sendError(res, 'Software ID or name is required', 400, 'BAD_REQUEST');
  }

  const software = await getSoftwareByExternalId(idStr);
  if (!software) {
    return sendError(res, `MITRE ATT&CK software '${idStr}' not found`, 404, 'NOT_FOUND');
  }

  return sendSuccess(res, software, 'MITRE ATT&CK software details retrieved successfully', 200);
});

import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess } from '../utils/apiResponse.js';
import { initiateAsyncIOCAnalysis, analyzeAndStoreIOC, getIOCByIdOrValue, queryIOCs } from '../services/ioc.service.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';

export const analyzeIOC = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user?.userId;
  
  if (userId) {
    const jobResult = await initiateAsyncIOCAnalysis(req.body, userId);
    return sendSuccess(
      res,
      jobResult,
      'IOC accepted for background analysis',
      202
    );
  }

  const ioc = await analyzeAndStoreIOC(req.body, userId);
  return sendSuccess(
    res,
    { ioc, jobId: ioc.id, investigationId: ioc.id, iocId: ioc.id, status: 'COMPLETED' },
    'IOC accepted for analysis',
    200
  );
});

export const getIOCDetail = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const userId = req.user?.userId;
  const role = req.user?.role;
  const ioc = await getIOCByIdOrValue(id, userId, role);
  return sendSuccess(res, { ioc }, 'IOC record retrieved successfully', 200);
});

export const listIOCs = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const query = (req as any).validatedQuery || req.query;
  const userId = req.user?.userId;
  const role = req.user?.role;
  const result = await queryIOCs(query, userId, role);
  return sendSuccess(res, result, 'IOC records retrieved successfully', 200);
});

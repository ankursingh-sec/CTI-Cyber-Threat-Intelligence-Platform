import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, AppError } from '../utils/apiResponse.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';
import { prisma } from '../config/prisma.js';

export const getJobStatus = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const jobId = Array.isArray(req.params.jobId) ? req.params.jobId[0] : req.params.jobId;
  const userId = req.user?.userId;
  const role = req.user?.role;

  if (!jobId || !jobId.trim()) {
    throw new AppError('Job ID is required', 400, 'INVALID_JOB_ID');
  }

  const job = await prisma.analysisJob.findUnique({
    where: { id: jobId.trim() },
  });

  // IDOR Protection: If job doesn't exist OR belongs to another user (and requester is not ADMIN), return 404 Not Found
  if (!job || (userId && role !== 'ADMIN' && job.userId !== userId)) {
    throw new AppError('Job record not found', 404, 'JOB_NOT_FOUND');
  }

  return sendSuccess(
    res,
    {
      jobId: job.id,
      investigationId: job.investigationId,
      iocId: job.iocId,
      indicator: job.indicator,
      type: job.type,
      status: job.status,
      stage: job.stage,
      progress: job.progress,
      attempts: job.attempts,
      error: job.error,
      providerStatus: job.providerStatus,
      createdAt: job.createdAt,
      updatedAt: job.updatedAt,
      completedAt: job.completedAt,
    },
    'Job status retrieved successfully',
    200
  );
});

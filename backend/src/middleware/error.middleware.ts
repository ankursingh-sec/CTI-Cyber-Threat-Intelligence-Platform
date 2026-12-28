import { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';
import { AppError, sendError } from '../utils/apiResponse.js';
import { logger } from '../utils/logger.js';
import { env } from '../config/env.js';

export function errorHandler(
  err: any,
  req: Request,
  res: Response,
  next: NextFunction
): Response {
  logger.error(
    {
      err,
      url: req.originalUrl,
      method: req.method,
      ip: req.ip,
    },
    'Error encountered in request pipeline'
  );

  // AppError instance
  if (err instanceof AppError) {
    return sendError(res, err.message, err.statusCode, err.code, err.details);
  }

  // Zod validation errors
  if (err instanceof ZodError) {
    const formatted = err.issues.map((e: any) => `${e.path.join('.')}: ${e.message}`).join(', ');
    return sendError(res, formatted, 400, 'VALIDATION_ERROR', err.issues);
  }

  // Prisma Known Request Errors
  if (err.name === 'PrismaClientKnownRequestError' || (err.code && typeof err.code === 'string' && err.code.startsWith('P'))) {
    if (err.code === 'P2002') {
      const target = Array.isArray(err.meta?.target) ? err.meta.target.join(', ') : 'record';
      return sendError(res, `Duplicate entry constraint violation on ${target}`, 409, 'DUPLICATE_KEY_ERROR');
    }
    if (err.code === 'P2025') {
      return sendError(res, 'Target record not found in database', 404, 'NOT_FOUND');
    }
  }

  // JWT errors
  if (err.name === 'JsonWebTokenError') {
    return sendError(res, 'Invalid authentication token', 401, 'UNAUTHORIZED');
  }
  if (err.name === 'TokenExpiredError') {
    return sendError(res, 'Authentication token has expired', 401, 'UNAUTHORIZED');
  }

  // Generic internal server error
  const message =
    env.NODE_ENV === 'production'
      ? 'An internal server error occurred'
      : err.message || 'Internal server error';

  return sendError(res, message, 500, 'INTERNAL_SERVER_ERROR');
}

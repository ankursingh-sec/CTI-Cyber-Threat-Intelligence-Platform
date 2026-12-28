import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { env } from '../config/env.js';
import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/apiResponse.js';
import { IAuthTokenPayload, UserRole } from '../types/index.js';

export interface AuthenticatedRequest extends Request {
  user?: IAuthTokenPayload;
}

export async function authenticate(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return next(new AppError('Authentication required. Missing Bearer token.', 401, 'UNAUTHORIZED'));
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, env.JWT_SECRET) as IAuthTokenPayload;
    if (!decoded?.userId) {
      return next(new AppError('Invalid authentication token', 401, 'UNAUTHORIZED'));
    }

    // Verify account still exists, is active, and use live DB role
    const dbUser = await prisma.user.findUnique({
      where: { id: decoded.userId },
      select: { id: true, email: true, role: true, isActive: true },
    });

    if (!dbUser) {
      return next(new AppError('Invalid authentication token', 401, 'UNAUTHORIZED'));
    }

    if (!dbUser.isActive) {
      return next(new AppError('Account is deactivated. Contact administrator.', 403, 'ACCOUNT_DISABLED'));
    }

    req.user = {
      userId: dbUser.id,
      email: dbUser.email,
      role: dbUser.role as UserRole,
    };
    next();
  } catch (error: any) {
    if (error.name === 'TokenExpiredError') {
      return next(new AppError('Authentication token has expired', 401, 'UNAUTHORIZED'));
    }
    return next(new AppError('Invalid authentication token', 401, 'UNAUTHORIZED'));
  }
}

export function authorize(...allowedRoles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      throw new AppError('User authentication context not found', 401, 'UNAUTHORIZED');
    }

    if (!allowedRoles.includes(req.user.role)) {
      throw new AppError(
        `Permission denied. Required role: [${allowedRoles.join(', ')}]`,
        403,
        'FORBIDDEN'
      );
    }

    next();
  };
}

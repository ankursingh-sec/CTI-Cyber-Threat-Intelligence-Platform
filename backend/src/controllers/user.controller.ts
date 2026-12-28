import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, AppError } from '../utils/apiResponse.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';
import { getUserById } from '../services/auth.service.js';
import { prisma } from '../config/prisma.js';

export const getUserProfile = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  if (!req.user?.userId) {
    throw new AppError('User authentication context missing', 401, 'UNAUTHORIZED');
  }

  const user = await getUserById(req.user.userId);
  return sendSuccess(res, { user }, 'User profile retrieved successfully', 200);
});

export const listAllUsers = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const users = await prisma.user.findMany({
    select: {
      id: true,
      name: true,
      email: true,
      role: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
    },
    orderBy: { createdAt: 'desc' },
  });

  return sendSuccess(res, { users, total: users.length }, 'Users list retrieved successfully', 200);
});

export const updateUserStatus = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const targetId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const { isActive, role } = req.body;

  // Prevent admins from locking out or demoting themselves
  if (req.user?.userId === targetId) {
    if (isActive === false) {
      throw new AppError('Administrators cannot deactivate their own account', 400, 'SELF_DEACTIVATION_FORBIDDEN');
    }
    if (role && role !== 'ADMIN') {
      throw new AppError('Administrators cannot demote their own account', 400, 'SELF_DEMOTION_FORBIDDEN');
    }
  }

  const targetUser = await prisma.user.findUnique({ where: { id: targetId } });
  if (!targetUser) {
    throw new AppError('User not found', 404, 'NOT_FOUND');
  }

  const updatedUser = await prisma.user.update({
    where: { id: targetId },
    data: {
      ...(typeof isActive === 'boolean' ? { isActive } : {}),
      ...(role ? { role } : {}),
    },
    select: {
      id: true,
      name: true,
      email: true,
      role: true,
      isActive: true,
      updatedAt: true,
    },
  });

  return sendSuccess(res, { user: updatedUser }, 'User status updated successfully', 200);
});

import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, sendError } from '../utils/apiResponse.js';
import { registerUser, loginUser, getUserById } from '../services/auth.service.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';

export const register = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const result = await registerUser(req.body);
  return sendSuccess(res, result, 'User registered successfully', 201);
});

export const login = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const result = await loginUser(req.body);
  return sendSuccess(res, result, 'User logged in successfully', 200);
});

export const getMe = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  if (!req.user?.userId) {
    return sendError(res, 'User context not found', 401, 'UNAUTHORIZED');
  }
  const user = await getUserById(req.user.userId);
  return sendSuccess(res, { user }, 'User profile retrieved successfully', 200);
});

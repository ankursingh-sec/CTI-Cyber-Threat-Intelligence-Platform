import { Router } from 'express';
import { getUserProfile, listAllUsers, updateUserStatus } from '../controllers/user.controller.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';
import { validateRequest } from '../middleware/validation.middleware.js';
import { updateUserStatusSchema } from '../validators/user.validator.js';

const router = Router();

router.get('/profile', authenticate, getUserProfile);
router.get('/users', authenticate, authorize('ADMIN'), listAllUsers);
router.patch('/users/:id/status', authenticate, authorize('ADMIN'), validateRequest(updateUserStatusSchema), updateUserStatus);

export default router;

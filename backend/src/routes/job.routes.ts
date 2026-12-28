import { Router } from 'express';
import { getJobStatus } from '../controllers/job.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/:jobId', getJobStatus);

export default router;

import { Router } from 'express';
import { analyzeIOC, getIOCDetail, listIOCs } from '../controllers/ioc.controller.js';
import { getRecentInvestigations } from '../controllers/dashboard.controller.js';
import { validateRequest } from '../middleware/validation.middleware.js';
import { analyzeIOCSchema, getIOCsSchema } from '../validators/ioc.validator.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.post('/analyze', authorize('ADMIN', 'ANALYST'), validateRequest(analyzeIOCSchema), analyzeIOC);
router.get('/recent', getRecentInvestigations);
router.get('/', validateRequest(getIOCsSchema), listIOCs);
router.get('/:id', getIOCDetail);

export default router;

import { Router } from 'express';
import { getThreatReports, getThreatReportDetail } from '../controllers/reports.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/', getThreatReports);
router.get('/:id', getThreatReportDetail);

export default router;

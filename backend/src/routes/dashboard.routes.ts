import { Router } from 'express';
import {
  getRecentInvestigations,
  getDashboardStats,
  getTopThreats,
  getThreatActivityChart,
  getLatestAlerts,
} from '../controllers/dashboard.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/stats', getDashboardStats);
router.get('/recent-analyses', getRecentInvestigations);
router.get('/top-threats', getTopThreats);
router.get('/activity-chart', getThreatActivityChart);
router.get('/alerts', getLatestAlerts);

export default router;

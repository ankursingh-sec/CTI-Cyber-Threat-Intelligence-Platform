import { Router } from 'express';
import {
  handleGetAISummary,
  handleExplainAnalysis,
  handleGetAIRecommendations,
  handleGetFullAIAnalysis,
} from '../controllers/ai.controller.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate, authorize('ADMIN', 'ANALYST'));

router.post('/summary', handleGetAISummary);
router.post('/explain', handleExplainAnalysis);
router.post('/recommendations', handleGetAIRecommendations);
router.post('/analyze', handleGetFullAIAnalysis);

export default router;

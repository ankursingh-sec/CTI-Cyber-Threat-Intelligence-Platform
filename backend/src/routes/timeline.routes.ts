import { Router } from 'express';
import {
  getTimelineEvents,
  getEntityTimelineEvents,
  explainTimelineAI,
} from '../controllers/timeline.controller.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

// Global platform threat timeline
router.get('/', getTimelineEvents);

// AI Timeline Executive Briefing
router.post('/explain', authorize('ADMIN', 'ANALYST'), explainTimelineAI);

// Per-Entity / Per-Investigation threat timeline
router.get('/:entityType/:entityId', getEntityTimelineEvents);

export default router;

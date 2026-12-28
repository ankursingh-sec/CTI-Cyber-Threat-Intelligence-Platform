import { Router } from 'express';
import * as newsController from '../controllers/news.controller.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

// GET /api/news
router.get('/', newsController.getNews);

// POST /api/news/refresh
router.post('/refresh', authorize('ADMIN', 'ANALYST'), newsController.refreshNews);

// GET /api/news/:id
router.get('/:id', newsController.getNewsById);

// POST /api/news/:id/ai-summary
router.post('/:id/ai-summary', newsController.getNewsAISummary);

export default router;

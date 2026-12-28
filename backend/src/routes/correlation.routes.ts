import { Router } from 'express';
import {
  getCorrelationPivots,
  getCorrelationGraphTopology,
  explainCorrelation,
} from '../controllers/correlation.controller.js';
import { authenticate, authorize } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

// Graph topology endpoint (must precede generic :entityType/:entityId to avoid param capturing)
router.get('/graph/:entityType/:entityId', getCorrelationGraphTopology);

// Optional Gemini explanation endpoint
router.post('/explain', authorize('ADMIN', 'ANALYST'), explainCorrelation);

// Pivot summary endpoint (supports both /:entityType/:entityId and /:entityType/:entityId/pivots)
router.get('/:entityType/:entityId/pivots', getCorrelationPivots);
router.get('/:entityType/:entityId', getCorrelationPivots);


export default router;

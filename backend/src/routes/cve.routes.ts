import { Router } from 'express';
import { getCVEs, getCVEDetail } from '../controllers/cve.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/', getCVEs);
router.get('/:id', getCVEDetail);

export default router;

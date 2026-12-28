import { Router } from 'express';
import {
  listTechniques,
  getTechniqueDetail,
  searchMitre,
  getGroupDetail,
  getSoftwareDetail,
} from '../controllers/mitre.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/techniques', listTechniques);
router.get('/techniques/:id', getTechniqueDetail);
router.get('/search', searchMitre);
router.get('/groups/:id', getGroupDetail);
router.get('/software/:id', getSoftwareDetail);

export default router;

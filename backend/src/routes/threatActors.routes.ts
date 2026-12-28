import { Router } from 'express';
import {
  getThreatActors,
  getThreatActorDetail,
  getThreatActorIOCs,
  getThreatActorMalware,
  getThreatActorCampaigns,
  getThreatActorTechniques,
} from '../controllers/threatActors.controller.js';
import { authenticate } from '../middleware/auth.middleware.js';

const router = Router();

router.use(authenticate);

router.get('/', getThreatActors);
router.get('/:id', getThreatActorDetail);
router.get('/:id/iocs', getThreatActorIOCs);
router.get('/:id/malware', getThreatActorMalware);
router.get('/:id/campaigns', getThreatActorCampaigns);
router.get('/:id/techniques', getThreatActorTechniques);

export default router;

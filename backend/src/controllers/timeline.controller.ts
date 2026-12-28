import { Response } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { sendSuccess, AppError } from '../utils/apiResponse.js';
import {
  getGlobalTimeline,
  getTimelineForEntity,
  generateTimelineAISummary,
  ITimelineQueryOptions,
} from '../services/timeline.service.js';
import { AuthenticatedRequest } from '../middleware/auth.middleware.js';
import { getIOCByIdOrValue } from '../services/ioc.service.js';

/**
 * GET /api/timeline
 * Retrieves global platform threat timeline events (paginated & filtered)
 */
export const getTimelineEvents = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const options: ITimelineQueryOptions = {
    page: req.query.page ? parseInt(req.query.page as string, 10) : 1,
    limit: req.query.limit ? parseInt(req.query.limit as string, 10) : 20,
    search: req.query.search as string,
    eventType: req.query.eventType as string,
    source: req.query.source as string,
    severity: req.query.severity as string,
    startDate: req.query.startDate as string,
    endDate: req.query.endDate as string,
  };

  const result = await getGlobalTimeline(options);
  const page = options.page || 1;
  const limit = options.limit || 20;
  return sendSuccess(
    res,
    {
      events: result.events,
      pagination: {
        page,
        limit,
        total: result.total,
        totalPages: Math.ceil(result.total / limit) || 1,
      },
    },
    'Timeline events retrieved successfully'
  );
});

/**
 * GET /api/timeline/:entityType/:entityId
 * Retrieves targeted threat timeline events for a specific investigation / entity
 */
export const getEntityTimelineEvents = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const rawType = Array.isArray(req.params.entityType) ? req.params.entityType[0] : req.params.entityType;
  const rawId = Array.isArray(req.params.entityId) ? req.params.entityId[0] : req.params.entityId;
  const userId = req.user?.userId;
  const role = req.user?.role;

  if (!rawType || !rawId) {
    throw new AppError('entityType and entityId parameters are required', 400, 'INVALID_PARAMS');
  }

  // IDOR / BOLA Check: If entityType is IOC or Investigation, verify caller ownership
  if (rawType.toUpperCase() === 'IOC' || rawType.toUpperCase() === 'INVESTIGATION') {
    await getIOCByIdOrValue(rawId, userId, role);
  }

  const options: ITimelineQueryOptions = {
    page: req.query.page ? parseInt(req.query.page as string, 10) : 1,
    limit: req.query.limit ? parseInt(req.query.limit as string, 10) : 20,
    search: req.query.search as string,
    eventType: req.query.eventType as string,
    source: req.query.source as string,
    severity: req.query.severity as string,
  };

  const result = await getTimelineForEntity(rawType, rawId, options);
  const page = options.page || 1;
  const limit = options.limit || 20;

  return sendSuccess(
    res,
    {
      events: result.events,
      pagination: {
        page,
        limit,
        total: result.total,
        totalPages: Math.ceil(result.total / limit) || 1,
      },
    },
    'Entity timeline events retrieved successfully'
  );
});

/**
 * POST /api/timeline/explain
 * Generates an AI threat briefing for a sequence of timeline events
 */
export const explainTimelineAI = asyncHandler(async (req: AuthenticatedRequest, res: Response) => {
  const { entityType, entityId, events: passedEvents } = req.body;
  const userId = req.user?.userId;
  const role = req.user?.role;

  let eventsToExplain = passedEvents;
  if (!eventsToExplain || !Array.isArray(eventsToExplain) || eventsToExplain.length === 0) {
    if (entityType && entityId) {
      if (entityType.toUpperCase() === 'IOC' || entityType.toUpperCase() === 'INVESTIGATION') {
        await getIOCByIdOrValue(entityId, userId, role);
      }
      const resData = await getTimelineForEntity(entityType, entityId, { limit: 20 });
      eventsToExplain = resData.events;
    } else {
      const resData = await getGlobalTimeline({ limit: 20 });
      eventsToExplain = resData.events;
    }
  }

  const aiSummary = await generateTimelineAISummary(eventsToExplain);
  return sendSuccess(res, aiSummary, 'Timeline AI briefing generated successfully');
});

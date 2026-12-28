import { Router, Request, Response } from 'express';
import { getDBStatus, prisma } from '../config/prisma.js';
import { isRedisAvailable } from '../config/redis.js';
import { getIOCAnalysisQueue } from '../jobs/queue.js';

const router = Router();

// Liveness probe
router.get(['/health', '/health/live'], (req: Request, res: Response) => {
  const dbStatus = getDBStatus();
  return res.status(200).json({
    status: 'ok',
    success: true,
    message: 'CTI Backend is running',
    timestamp: new Date().toISOString(),
    services: {
      database: dbStatus.isConnected ? 'ok' : 'degraded',
    },
    data: {
      database: dbStatus,
    },
  });
});

// Readiness probe (verifies database & infrastructure readiness)
router.get('/health/ready', async (req: Request, res: Response) => {
  let dbOk = false;
  try {
    await prisma.$queryRaw`SELECT 1`;
    dbOk = true;
  } catch {
    dbOk = false;
  }

  const redisOk = isRedisAvailable();
  const queue = getIOCAnalysisQueue();
  const queueOk = queue !== null || process.env.NODE_ENV === 'test';

  const isReady = dbOk; // Database is source of truth

  const statusCode = isReady ? 200 : 503;
  return res.status(statusCode).json({
    status: isReady ? 'ok' : 'unavailable',
    timestamp: new Date().toISOString(),
    services: {
      database: dbOk ? 'ok' : 'failed',
      redis: redisOk ? 'ok' : 'offline_fallback',
      queue: queueOk ? 'ok' : 'offline_fallback',
    },
  });
});

export default router;


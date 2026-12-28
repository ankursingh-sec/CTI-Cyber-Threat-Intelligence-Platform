import { connectDB, prisma } from './config/prisma.js';
import { logger } from './utils/logger.js';
import { getIOCWorker } from './jobs/worker.js';
import { redisConnection } from './config/redis.js';

async function startWorkerProcess() {
  logger.info('Starting CTI Platform background worker process...');
  await connectDB();

  const worker = getIOCWorker();
  if (worker) {
    logger.info('BullMQ worker process initialized and actively listening for jobs on queue: ioc-analysis');
  } else {
    logger.warn('BullMQ worker process started in fallback mode (Redis unavailable)');
  }

  let isShuttingDown = false;
  const shutdown = async (signal: string) => {
    if (isShuttingDown) return;
    isShuttingDown = true;
    logger.info(`Received ${signal}. Shutting down background worker gracefully...`);

    try {
      if (worker) {
        await worker.close();
        logger.info('BullMQ worker stopped accepting active jobs.');
      }
    } catch (err: any) {
      logger.warn({ error: err.message }, 'Error closing BullMQ worker');
    }

    try {
      if (redisConnection && redisConnection.status === 'ready') {
        await redisConnection.quit();
        logger.info('Worker Redis connection closed.');
      }
    } catch (err: any) {
      logger.warn({ error: err.message }, 'Error closing worker Redis client');
    }

    try {
      await prisma.$disconnect();
      logger.info('Worker Prisma PostgreSQL connection closed.');
    } catch (err: any) {
      logger.warn({ error: err.message }, 'Error disconnecting worker Prisma client');
    }

    logger.info('Worker graceful shutdown completed.');
    process.exit(0);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startWorkerProcess();


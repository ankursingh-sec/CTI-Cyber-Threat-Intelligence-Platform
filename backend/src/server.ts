import { createApp } from './app.js';
import { env } from './config/env.js';
import { connectDB, prisma } from './config/prisma.js';
import { logger } from './utils/logger.js';
import { initSocketServer } from './config/socket.js';
import { redisConnection } from './config/redis.js';

import { getIOCWorker } from './jobs/worker.js';

async function startServer() {
  const app = createApp();

  // Attempt database connection
  await connectDB();

  // Optionally run embedded BullMQ worker (disabled when running dedicated worker process)
  const enableEmbeddedWorker =
    process.env.ENABLE_EMBEDDED_WORKER !== 'false' &&
    (env.NODE_ENV !== 'production' || process.env.ENABLE_EMBEDDED_WORKER === 'true');
  const worker = enableEmbeddedWorker ? getIOCWorker() : null;
  if (worker) {
    logger.info('BullMQ background worker process initialized on server');
  } else {
    logger.info('Embedded BullMQ worker disabled; expecting standalone worker process');
  }

  const server = app.listen(env.PORT, () => {
    logger.info(`Server started and listening on http://localhost:${env.PORT} [${env.NODE_ENV}]`);
  });

  // Initialize Socket.IO Server with JWT authentication and private user rooms
  const io = initSocketServer(server);


  // Graceful shutdown handling
  let isShuttingDown = false;
  const shutdown = async (signal: string) => {
    if (isShuttingDown) return;
    isShuttingDown = true;
    logger.info(`Received ${signal}. Starting graceful shutdown of Express server...`);

    server.close(async () => {
      logger.info('HTTP server closed.');

      try {
        if (worker) {
          await worker.close();
          logger.info('Embedded BullMQ worker closed.');
        }
      } catch (err: any) {
        logger.warn({ error: err.message }, 'Error closing BullMQ worker');
      }

      try {
        if (io) {
          io.close();
          logger.info('Socket.IO connections closed.');
        }
      } catch (err: any) {
        logger.warn({ error: err.message }, 'Error closing Socket.IO server');
      }

      try {
        if (redisConnection && redisConnection.status === 'ready') {
          await redisConnection.quit();
          logger.info('Redis connection closed.');
        }
      } catch (err: any) {
        logger.warn({ error: err.message }, 'Error closing Redis client');
      }

      try {
        await prisma.$disconnect();
        logger.info('Prisma PostgreSQL connection closed.');
      } catch (err: any) {
        logger.warn({ error: err.message }, 'Error disconnecting Prisma');
      }

      logger.info('Graceful shutdown completed successfully.');
      process.exit(0);
    });

    setTimeout(() => {
      logger.error('Shutdown timeout reached (10s). Forcing process exit.');
      process.exit(1);
    }, 10000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer();


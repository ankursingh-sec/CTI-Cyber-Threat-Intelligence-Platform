import { Queue } from 'bullmq';
import { bullmqWorkerOptions } from '../config/redis.js';
import { IOCType } from '@prisma/client';
import { logger } from '../utils/logger.js';

export const IOC_ANALYSIS_QUEUE_NAME = 'ioc-analysis';

export interface IIOCAnalysisJobPayload {
  jobId: string;
  userId: string;
  investigationId: string;
  iocId: string;
  indicator: string;
  type: IOCType;
}

let iocAnalysisQueue: Queue<IIOCAnalysisJobPayload> | null = null;

try {
  if (process.env.NODE_ENV !== 'test') {
    iocAnalysisQueue = new Queue(IOC_ANALYSIS_QUEUE_NAME, {
      connection: bullmqWorkerOptions as any,
      defaultJobOptions: {
        attempts: 3,
        backoff: {
          type: 'exponential',
          delay: 2000,
        },
        removeOnComplete: {
          age: 3600, // 1 hour
          count: 1000,
        },
        removeOnFail: {
          age: 86400, // 24 hours
        },
      },
    }) as any;

    iocAnalysisQueue?.on('error', (err: any) => {
      logger.debug({ message: err.message }, 'BullMQ Queue connection error (handled)');
    });
  }
} catch (err: any) {
  logger.warn({ message: err.message }, 'BullMQ Queue initialization warning: Redis may be offline.');
}

export function getIOCAnalysisQueue(): Queue<IIOCAnalysisJobPayload> | null {
  return iocAnalysisQueue;
}

export async function enqueueIOCAnalysisJob(payload: IIOCAnalysisJobPayload): Promise<void> {
  // CRITICAL RULE 12: Ensure API keys & secrets are NEVER in job payload!
  const sanitizedPayload: IIOCAnalysisJobPayload = {
    jobId: payload.jobId,
    userId: payload.userId,
    investigationId: payload.investigationId,
    iocId: payload.iocId,
    indicator: payload.indicator,
    type: payload.type,
  };

  if (iocAnalysisQueue && process.env.NODE_ENV !== 'test') {
    try {
      await iocAnalysisQueue.add('analyze-ioc', sanitizedPayload, {
        jobId: payload.jobId,
      });
      logger.info({ jobId: payload.jobId, userId: payload.userId, indicator: payload.indicator }, 'IOC analysis job enqueued to BullMQ queue');
      return;
    } catch (err: any) {
      logger.warn({ jobId: payload.jobId, error: err.message }, 'Failed to enqueue to BullMQ queue, executing inline fallback runner');
    }
  }

  // Fallback for environment without active Redis server (e.g. unit tests or local setup without Redis)
  setImmediate(async () => {
    try {
      const { processIOCAnalysisJob } = await import('./worker.js');
      await processIOCAnalysisJob(sanitizedPayload);
    } catch (err: any) {
      logger.error({ jobId: payload.jobId, error: err.message }, 'Inline fallback worker execution failed');
    }
  });
}

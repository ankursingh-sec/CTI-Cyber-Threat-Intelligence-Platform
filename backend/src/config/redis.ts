import { Redis, RedisOptions } from 'ioredis';
import { logger } from '../utils/logger.js';
import dotenv from 'dotenv';

dotenv.config();

const REDIS_HOST = process.env.REDIS_HOST || '127.0.0.1';
const REDIS_PORT = Number(process.env.REDIS_PORT) || 6379;
const REDIS_PASSWORD = process.env.REDIS_PASSWORD || undefined;
const REDIS_URL = process.env.REDIS_URL;

export const redisOptions: RedisOptions = REDIS_URL
  ? {
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      retryStrategy(times) {
        if (times > 2) return null;
        return 200;
      },
    }
  : {
      host: REDIS_HOST,
      port: REDIS_PORT,
      password: REDIS_PASSWORD,
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      retryStrategy(times) {
        if (times > 2) return null;
        return 200;
      },
    };

/**
 * BullMQ Workers require maxRetriesPerRequest: null for blocking commands.
 */
export const bullmqWorkerOptions: RedisOptions = REDIS_URL
  ? {
      host: new URL(REDIS_URL).hostname,
      port: Number(new URL(REDIS_URL).port) || 6379,
      password: new URL(REDIS_URL).password || undefined,
      username: new URL(REDIS_URL).username || undefined,
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      lazyConnect: true,
      retryStrategy(times) {
        if (times > 2) return null;
        return 200;
      },
    }
  : {
      host: REDIS_HOST,
      port: REDIS_PORT,
      password: REDIS_PASSWORD,
      maxRetriesPerRequest: null,
      enableReadyCheck: false,
      lazyConnect: true,
      retryStrategy(times) {
        if (times > 2) return null;
        return 200;
      },
    };

export const redisConnection = REDIS_URL
  ? new Redis(REDIS_URL, redisOptions)
  : new Redis(redisOptions);

let isRedisConnected = false;

redisConnection.on('connect', () => {
  isRedisConnected = true;
  logger.info(`Redis client connected successfully to ${REDIS_URL || `${REDIS_HOST}:${REDIS_PORT}`}`);
});

redisConnection.on('error', (err) => {
  isRedisConnected = false;
  logger.warn({ message: err.message }, 'Redis connection warning: Redis service unavailable or connection refused.');
});

export function isRedisAvailable(): boolean {
  return isRedisConnected && redisConnection.status === 'ready';
}

/**
 * Cache helper for user-scoped private state.
 * PRIVATE keys must contain user identity to prevent data leakage across users.
 */
export function getPrivateUserCacheKey(userId: string, feature: string): string {
  return `private:user:${userId}:${feature}`;
}

/**
 * Cache helper for shared global threat intelligence (CVE, VT hashes, OTX pulses).
 */
export function getGlobalCacheKey(category: string, identifier: string): string {
  return `global:${category}:${identifier.toLowerCase()}`;
}

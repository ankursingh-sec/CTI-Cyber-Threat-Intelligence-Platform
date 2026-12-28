import { PrismaClient } from '@prisma/client';
import { logger } from '../utils/logger.js';

export const prisma = new PrismaClient({
  log: process.env.NODE_ENV === 'development' ? ['query', 'info', 'warn', 'error'] : ['error'],
});

let isConnected = false;

export async function connectDB(): Promise<boolean> {
  try {
    await prisma.$connect();
    isConnected = true;
    logger.info('PostgreSQL connection established successfully via Prisma ORM');
    return true;
  } catch (error) {
    isConnected = false;
    logger.error({ error }, 'Failed to connect to PostgreSQL database via Prisma');
    return false;
  }
}

export function getDBStatus(): { isConnected: boolean; readyState: string } {
  return {
    isConnected,
    readyState: isConnected ? 'connected' : 'disconnected',
  };
}

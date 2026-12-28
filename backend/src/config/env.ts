import dotenv from 'dotenv';
import { z } from 'zod';
import { logger } from '../utils/logger.js';

dotenv.config();

const DEFAULT_DEV_JWT_SECRET = 'cti_platform_default_secret_key_2026';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().default(5000),
  DATABASE_URL: z.string().default('postgresql://postgres:postgres@localhost:5432/cti_platform?schema=public'),
  JWT_SECRET: z.string().min(8, 'JWT_SECRET must be at least 8 characters long').default(DEFAULT_DEV_JWT_SECRET),
  JWT_EXPIRES_IN: z.string().default('7d'),
  FRONTEND_URL: z.string().default('http://localhost:5173'),
  REDIS_URL: z.string().optional(),
  ENABLE_EMBEDDED_WORKER: z.string().optional(),
  VIRUSTOTAL_API_KEY: z.string().optional(),
  ABUSEIPDB_API_KEY: z.string().optional(),
  OTX_API_KEY: z.string().optional(),
  OTX_TIMEOUT_MS: z.coerce.number().default(10000),
  NVD_API_KEY: z.string().optional(),
  SHODAN_API_KEY: z.string().optional(),
  AI_SERVICE_URL: z.string().optional(),
  AI_PROVIDER: z.string().default('mock'),
  AI_API_KEY: z.string().optional(),
  AI_MODEL: z.string().default('gpt-4o-mini'),
  AI_TEMPERATURE: z.coerce.number().default(0.2),
  AI_MAX_TOKENS: z.coerce.number().default(1500),
  GEMINI_API_KEY: z.string().optional(),
  GEMINI_MODEL: z.string().default('gemini-3.8-flash'),
});

const parseEnv = () => {
  const result = envSchema.safeParse(process.env);
  if (!result.success) {
    logger.error({ err: result.error.format() }, 'Invalid environment configuration');
    throw new Error('Environment variable validation failed');
  }
  if (
    result.data.NODE_ENV === 'production' &&
    (result.data.JWT_SECRET === DEFAULT_DEV_JWT_SECRET || result.data.JWT_SECRET.length < 32)
  ) {
    logger.error('Production startup blocked: JWT_SECRET must be explicitly set to a strong secret (>= 32 chars)');
    throw new Error('Weak or default JWT_SECRET is not allowed in production');
  }
  return result.data;
};

export const env = parseEnv();

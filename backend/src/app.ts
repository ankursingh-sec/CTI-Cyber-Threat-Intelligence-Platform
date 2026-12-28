import express, { Express, Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import crypto from 'crypto';
import { pinoHttp } from 'pino-http';
import { env } from './config/env.js';
import { logger } from './utils/logger.js';
import { errorHandler } from './middleware/error.middleware.js';
import { apiRateLimiter, authRateLimiter, iocRateLimiter } from './middleware/rateLimit.middleware.js';
import healthRoutes from './routes/health.routes.js';
import authRoutes from './routes/auth.routes.js';
import iocRoutes from './routes/ioc.routes.js';
import mitreRoutes from './routes/mitre.routes.js';
import dashboardRoutes from './routes/dashboard.routes.js';
import aiRoutes from './routes/ai.routes.js';
import threatActorsRoutes from './routes/threatActors.routes.js';
import malwareRoutes from './routes/malware.routes.js';
import reportsRoutes from './routes/reports.routes.js';
import timelineRoutes from './routes/timeline.routes.js';
import userRoutes from './routes/user.routes.js';
import cveRoutes from './routes/cve.routes.js';
import newsRoutes from './routes/news.routes.js';
import correlationRoutes from './routes/correlation.routes.js';
import jobRoutes from './routes/job.routes.js';
import { sendError } from './utils/apiResponse.js';

export const createApp = (): Express => {
  const app: Express = express();

  // Respect reverse proxy headers (e.g. Nginx / cloud LB) for accurate rate limiting & IP logging
  if (env.NODE_ENV === 'production') {
    app.set('trust proxy', 1);
  }

  // Lightweight Request ID / Correlation ID Middleware
  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = (req.headers['x-request-id'] as string) || crypto.randomUUID();
    (req as any).id = requestId;
    res.setHeader('X-Request-ID', requestId);
    next();
  });

  // Security HTTP headers
  app.use(
    helmet({
      contentSecurityPolicy: env.NODE_ENV === 'production',
      crossOriginEmbedderPolicy: false,
    })
  );

  // Cross-Origin Resource Sharing (Hardened)
  const allowedOrigins = [env.FRONTEND_URL];
  app.use(
    cors({
      origin: (origin, callback) => {
        // Allow requests with no origin (mobile apps, curl) or localhost during dev/test
        if (!origin || (env.NODE_ENV !== 'production' && (origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1')))) {
          return callback(null, true);
        }
        if (allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        return callback(new Error('Cross-Origin Request Blocked by CORS Security Policy'));
      },
      credentials: true,
    })
  );

  // Body parser (Production limit 1mb to prevent memory abuse)
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));

  // Request logging with correlation ID
  app.use(
    pinoHttp({
      logger,
      autoLogging: env.NODE_ENV !== 'test',
      customProps: (req: Request) => ({
        requestId: (req as any).id,
      }),
    })
  );

  // Specific rate limiters for sensitive endpoints
  app.use('/api/auth/login', authRateLimiter);
  app.use('/api/auth/register', authRateLimiter);
  app.use('/api/ioc/analyze', iocRateLimiter);

  // General rate limiter
  app.use('/api', apiRateLimiter);

  // Mount API routes
  app.use('/api', healthRoutes);
  app.use('/api/auth', authRoutes);
  app.use('/api/ioc', iocRoutes);
  app.use('/api/mitre', mitreRoutes);
  app.use('/api/dashboard', dashboardRoutes);
  app.use('/api/ai', aiRoutes);
  app.use('/api/threat-actors', threatActorsRoutes);
  app.use('/api/malware', malwareRoutes);
  app.use('/api/reports', reportsRoutes);
  app.use('/api/timeline', timelineRoutes);
  app.use('/api/user', userRoutes);
  app.use('/api/cves', cveRoutes);
  app.use('/api/news', newsRoutes);
  app.use('/api/correlation', correlationRoutes);
  app.use('/api/jobs', jobRoutes);

  // Handle 404 - Not Found
  app.use((req: Request, res: Response) => {
    sendError(res, `Route ${req.method} ${req.originalUrl} not found`, 404, 'NOT_FOUND');
  });

  // Global Error Handler
  app.use(errorHandler);

  return app;
};


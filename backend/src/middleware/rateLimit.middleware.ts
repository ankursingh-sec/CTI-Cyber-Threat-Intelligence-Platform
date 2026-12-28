import rateLimit from 'express-rate-limit';
import { sendError } from '../utils/apiResponse.js';

export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    sendError(res, 'Too many authentication attempts. Please try again later.', 429, 'RATE_LIMIT_EXCEEDED');
  },
});

export const iocRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    sendError(res, 'Too many IOC analysis requests. Please slow down.', 429, 'RATE_LIMIT_EXCEEDED');
  },
});

export const apiRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    sendError(res, 'Rate limit exceeded. Please try again later.', 429, 'RATE_LIMIT_EXCEEDED');
  },
});

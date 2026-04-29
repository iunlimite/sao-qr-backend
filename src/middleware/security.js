import rateLimit from 'express-rate-limit';
import { config } from '../config.js';
import { ApiError } from '../utils/helpers.js';
import { logger } from '../utils/logger.js';

export const ipRateLimit = rateLimit({
  windowMs: config.rateLimit.windowMs,
  max: config.rateLimit.maxPerIp,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests', code: 'RATE_LIMITED' },
});

export const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: { error: 'Too many login attempts. Try again later.', code: 'AUTH_RATE_LIMITED' },
});

export const userRateLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: config.rateLimit.maxPerUser,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.user?.id || req.ip,
  message: { error: 'User rate limit exceeded', code: 'USER_RATE_LIMITED' },
});

export function errorHandler(err, req, res, next) {
  if (err instanceof ApiError) {
    return res.status(err.status).json({
      error: err.message, code: err.code,
      ...(err.details && { details: err.details }),
    });
  }
  if (err.array && typeof err.array === 'function') {
    return res.status(400).json({
      error: 'Validation failed', code: 'VALIDATION_ERROR', details: err.array(),
    });
  }
  if (err.code && err.code.length === 5) {
    if (err.code === '23505') return res.status(409).json({ error: 'Duplicate entry', code: 'DUPLICATE' });
    if (err.code === '23503') return res.status(400).json({ error: 'Referenced resource not found', code: 'FK_VIOLATION' });
    if (err.code === '23514') return res.status(400).json({ error: 'Check constraint violated', code: 'CHECK_VIOLATION' });
  }
  logger.error({ err, url: req.url, method: req.method }, 'Unhandled error');
  res.status(500).json({
    error: 'Internal server error', code: 'INTERNAL_ERROR',
    ...(config.env !== 'production' && { stack: err.stack }),
  });
}

export function notFoundHandler(req, res) {
  res.status(404).json({ error: 'Route not found', code: 'NOT_FOUND', path: req.path });
}

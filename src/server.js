import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import compression from 'compression';
import { config, isProd } from './config.js';
import { logger } from './utils/logger.js';
import { healthCheck, closePool } from './db.js';
import { ipRateLimit, errorHandler, notFoundHandler } from './middleware/security.js';
import { startRetentionJob } from './jobs/retention.job.js';

import authRouter from './routes/auth.routes.js';
import qrRouter from './routes/qr.routes.js';
import { templatesRouter, apiKeysRouter, webhooksRouter, auditRouter, adminRouter } from './routes/admin.routes.js';

const app = express();

// Security headers
app.use(helmet({
  contentSecurityPolicy: isProd ? undefined : false,
  crossOriginEmbedderPolicy: false,
}));

// CORS
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || config.corsOrigins.includes(origin) || config.corsOrigins.includes('*')) return cb(null, true);
    cb(new Error(`CORS: ${origin} not allowed`));
  },
  credentials: true,
}));

app.use(compression());
app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: false }));
app.set('trust proxy', 1);

// Request log
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    const log = { method: req.method, url: req.url, status: res.statusCode, duration };
    if (res.statusCode >= 500) logger.error(log, 'Request');
    else if (res.statusCode >= 400) logger.warn(log, 'Request');
    else logger.info(log, 'Request');
  });
  next();
});

// Health
app.get('/health', async (req, res) => {
  const dbOk = await healthCheck();
  res.status(dbOk ? 200 : 503).json({
    status: dbOk ? 'ok' : 'degraded',
    db: dbOk, uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

// Routes
app.use('/auth', ipRateLimit, authRouter);
app.use('/qr', qrRouter);
app.use('/templates', templatesRouter);
app.use('/admin/api-keys', apiKeysRouter);
app.use('/admin/webhooks', webhooksRouter);
app.use('/admin/audit', auditRouter);
app.use('/admin', adminRouter);

app.use(notFoundHandler);
app.use(errorHandler);

const server = app.listen(config.port, config.host, () => {
  logger.info(`🚀 SAO QR Backend listening on http://${config.host}:${config.port}`);
  logger.info(`   Environment: ${config.env}`);
  logger.info(`   Database: ${config.db.host}:${config.db.port}/${config.db.database}`);
  logger.info(`   PDPA retention: ${config.pdpa.retentionDays}d`);
  logger.info(`   CORS origins: ${config.corsOrigins.join(', ') || '(none)'}`);
  if (isProd) startRetentionJob();
  else logger.warn('Retention job NOT started (development mode)');
});

async function shutdown(signal) {
  logger.info(`${signal} received — shutting down`);
  server.close(async () => {
    await closePool();
    process.exit(0);
  });
  setTimeout(() => { logger.error('Forced shutdown'); process.exit(1); }, 10000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => logger.error({ reason }, 'Unhandled rejection'));

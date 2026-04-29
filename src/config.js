import 'dotenv/config';

const required = ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASSWORD', 'JWT_SECRET', 'ENCRYPTION_KEY'];
const missing = required.filter(k => !process.env[k] || process.env[k].includes('GENERATE_') || process.env[k].includes('YOUR_'));

if (missing.length) {
  console.error('\n❌ Missing or unconfigured env vars:', missing.join(', '));
  console.error('   1. Copy .env.example to .env');
  console.error('   2. Fill in DB_HOST, DB_PASSWORD from Supabase');
  console.error('   3. Run: npm run setup  (to generate JWT_SECRET + ENCRYPTION_KEY)\n');
  process.exit(1);
}

if (process.env.JWT_SECRET.length < 32) {
  console.error('❌ JWT_SECRET must be at least 32 characters');
  process.exit(1);
}
if (process.env.ENCRYPTION_KEY.length < 16) {
  console.error('❌ ENCRYPTION_KEY must be at least 16 characters');
  process.exit(1);
}

export const config = {
  env: process.env.NODE_ENV || 'development',
  port: parseInt(process.env.PORT || '3000'),
  host: process.env.HOST || '0.0.0.0',
  appUrl: process.env.APP_URL || `http://localhost:${process.env.PORT || 3000}`,
  corsOrigins: (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean),

  db: {
    host: process.env.DB_HOST,
    port: parseInt(process.env.DB_PORT || '5432'),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    max: parseInt(process.env.DB_POOL_MAX || '10'),
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
    ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : false,
  },

  jwt: {
    secret: process.env.JWT_SECRET,
    expiresIn: process.env.JWT_EXPIRES_IN || '8h',
    refreshExpiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
  },

  encryption: { key: process.env.ENCRYPTION_KEY },

  pdpa: {
    retentionDays: parseInt(process.env.DATA_RETENTION_DAYS || '90'),
    auditRetentionDays: parseInt(process.env.AUDIT_RETENTION_DAYS || '365'),
    version: process.env.PDPA_VERSION || '2562',
  },

  rateLimit: {
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000'),
    maxPerIp: parseInt(process.env.RATE_LIMIT_MAX_PER_IP || '100'),
    maxPerUser: parseInt(process.env.RATE_LIMIT_MAX_PER_USER || '1000'),
  },

  log: { level: process.env.LOG_LEVEL || 'info' },
};

export const isProd = config.env === 'production';

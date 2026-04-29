import { pool } from '../db.js';
import { logger } from './logger.js';

const TABLES = ['pdpa_consents', 'refresh_tokens', 'webhooks', 'api_keys', 'templates', 'audit_log', 'qr_history', 'users'];

async function reset() {
  if (process.env.NODE_ENV === 'production') {
    logger.error('❌ Refuse to reset in production');
    process.exit(1);
  }

  const client = await pool.connect();
  try {
    logger.warn('⚠️  Dropping all tables...');
    for (const t of TABLES) {
      await client.query(`DROP TABLE IF EXISTS ${t} CASCADE`);
      logger.info(`Dropped ${t}`);
    }
    await client.query('DROP FUNCTION IF EXISTS audit_log_no_update CASCADE');
    await client.query('DROP FUNCTION IF EXISTS audit_log_restricted_delete CASCADE');
    await client.query('DROP FUNCTION IF EXISTS verify_audit_chain CASCADE');
    await client.query('DROP FUNCTION IF EXISTS pdpa_erase_user CASCADE');
    await client.query('DROP FUNCTION IF EXISTS update_updated_at CASCADE');
    logger.info('✅ Reset complete. Run: npm run db:migrate');
  } finally {
    client.release();
    await pool.end();
  }
}

reset();

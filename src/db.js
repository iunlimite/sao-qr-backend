import pg from 'pg';
import { config } from './config.js';
import { logger } from './utils/logger.js';

const { Pool } = pg;

export const pool = new Pool(config.db);

pool.on('error', (err) => logger.error({ err }, 'Pool error'));

pool.on('connect', (client) => {
  client.query(`SET app.encryption_key = '${config.encryption.key.replace(/'/g, "''")}'`)
    .catch(err => logger.error({ err }, 'Failed to set session encryption key'));
});

export async function query(text, params = []) {
  const start = Date.now();
  try {
    const res = await pool.query(text, params);
    const duration = Date.now() - start;
    if (duration > 1000) logger.warn({ duration, q: text.slice(0, 80) }, 'Slow query');
    return res;
  } catch (err) {
    logger.error({ err: err.message, code: err.code, q: text.slice(0, 200) }, 'Query failed');
    throw err;
  }
}

export async function transaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function healthCheck() {
  try {
    const r = await query('SELECT 1 as ok');
    return r.rows[0].ok === 1;
  } catch {
    return false;
  }
}

export async function closePool() {
  await pool.end();
  logger.info('Pool closed');
}

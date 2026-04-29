import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { pool } from '../db.js';
import { logger } from './logger.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sqlFiles = ['../../db/schema.sql', '../../db/triggers.sql', '../../db/seed.sql'];

async function migrate() {
  const client = await pool.connect();
  try {
    for (const f of sqlFiles) {
      const fullPath = path.resolve(__dirname, f);
      const sql = fs.readFileSync(fullPath, 'utf8');
      logger.info(`Running ${path.basename(f)}...`);
      await client.query(sql);
      logger.info(`✓ ${path.basename(f)} done`);
    }
    logger.info('✅ Migration complete!');
    logger.info('   Default admin: username=admin password=ChangeMe!123');
    logger.info('   ⚠️  Change this password immediately!');
  } catch (err) {
    logger.error({ err: err.message, hint: err.hint }, '❌ Migration failed');
    if (err.message.includes('gen_random_uuid')) {
      logger.error('   Hint: Enable pgcrypto extension in Supabase Dashboard:');
      logger.error('         Database → Extensions → pgcrypto → ON');
    }
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

migrate();

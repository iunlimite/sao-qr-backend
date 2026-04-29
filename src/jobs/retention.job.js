import cron from 'node-cron';
import { transaction } from '../db.js';
import { config } from '../config.js';
import { logger } from '../utils/logger.js';

export function startRetentionJob() {
  cron.schedule('0 2 * * *', async () => {
    logger.info('Retention cleanup starting');
    try {
      await runRetentionCleanup();
      logger.info('Retention cleanup completed');
    } catch (err) {
      logger.error({ err }, 'Retention cleanup FAILED');
    }
  });
  logger.info(`Retention job scheduled (QR: ${config.pdpa.retentionDays}d, Audit: ${config.pdpa.auditRetentionDays}d)`);
}

export async function runRetentionCleanup() {
  return transaction(async (client) => {
    const qrHard = await client.query(
      `DELETE FROM qr_history WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL '7 days' RETURNING id`
    );
    const qrSoft = await client.query(
      `UPDATE qr_history SET deleted_at = NOW()
       WHERE deleted_at IS NULL AND created_at < NOW() - ($1 || ' days')::interval RETURNING id`,
      [config.pdpa.retentionDays]
    );
    await client.query(`SET LOCAL app.retention_cleanup = 'true'`);
    const auditPurged = await client.query(
      `DELETE FROM audit_log WHERE created_at < NOW() - ($1 || ' days')::interval RETURNING id`,
      [config.pdpa.auditRetentionDays]
    );
    const tokens = await client.query(
      `DELETE FROM refresh_tokens
       WHERE expires_at < NOW() OR (revoked = true AND created_at < NOW() - INTERVAL '30 days') RETURNING id`
    );

    const stats = {
      qr_hard_deleted: qrHard.rowCount,
      qr_soft_deleted: qrSoft.rowCount,
      audit_purged: auditPurged.rowCount,
      tokens_purged: tokens.rowCount,
    };
    logger.info(stats, 'Retention stats');

    await client.query(
      `INSERT INTO audit_log (action, detail, prev_hash, hash, username, role)
       SELECT 'RETENTION_CLEANUP',
              format('qr_hard=%s qr_soft=%s audit=%s tokens=%s', $1::int, $2::int, $3::int, $4::int),
              COALESCE((SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1), 'GENESIS'),
              encode(sha256(('RETENTION_' || NOW()::text)::bytea), 'hex'),
              'system', 'system'`,
      [qrHard.rowCount, qrSoft.rowCount, auditPurged.rowCount, tokens.rowCount]
    );
    return stats;
  });
}

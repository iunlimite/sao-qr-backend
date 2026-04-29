import { Router } from 'express';
import { body, validationResult } from 'express-validator';
import { query } from '../db.js';
import { generateApiKey, sha256, validators, ApiError } from '../utils/helpers.js';
import { authenticate, requirePermission } from '../middleware/auth.js';
import { logAudit, listAudit, verifyChain } from '../services/audit.service.js';

// ═══════════════ TEMPLATES ═══════════════
export const templatesRouter = Router();

templatesRouter.get('/', authenticate, async (req, res, next) => {
  try {
    const result = await query(
      `SELECT id, name, settings, created_at, updated_at
       FROM templates WHERE user_id = $1 ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.json({ items: result.rows });
  } catch (e) { next(e); }
});

templatesRouter.post('/',
  authenticate,
  body('name').isString().isLength({ min: 1, max: 100 }),
  body('settings').isObject(),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;
      const result = await query(
        `INSERT INTO templates (user_id, name, settings) VALUES ($1, $2, $3)
         RETURNING id, name, settings, created_at`,
        [req.user.id, req.body.name, req.body.settings]
      );
      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'CREATE_TEMPLATE', detail: req.body.name, req,
      });
      res.status(201).json(result.rows[0]);
    } catch (e) { next(e); }
  }
);

templatesRouter.delete('/:id', authenticate, async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    const result = await query(
      'DELETE FROM templates WHERE id = $1 AND user_id = $2 RETURNING id',
      [req.params.id, req.user.id]
    );
    if (!result.rows.length) throw new ApiError(404, 'NOT_FOUND', 'Template not found');
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'DELETE_TEMPLATE', detail: `id=${req.params.id}`, req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// ═══════════════ API KEYS ═══════════════
export const apiKeysRouter = Router();
apiKeysRouter.use(authenticate, requirePermission('admin.api'));

apiKeysRouter.get('/', async (req, res, next) => {
  try {
    const result = await query(
      `SELECT id, name, key_prefix, active, last_used_at, use_count, created_at, revoked_at
       FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.json({ items: result.rows });
  } catch (e) { next(e); }
});

apiKeysRouter.post('/',
  body('name').optional().isString().isLength({ max: 100 }),
  async (req, res, next) => {
    try {
      const { raw, hash, prefix } = generateApiKey();
      const result = await query(
        `INSERT INTO api_keys (user_id, name, key_hash, key_prefix)
         VALUES ($1, $2, $3, $4) RETURNING id, name, key_prefix, created_at`,
        [req.user.id, req.body.name || null, hash, prefix]
      );
      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'CREATE_API_KEY', detail: prefix, req,
      });
      res.status(201).json({ ...result.rows[0], raw_key: raw });
    } catch (e) { next(e); }
  }
);

apiKeysRouter.post('/:id/rotate', async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    const { raw, hash, prefix } = generateApiKey();
    const result = await query(
      `UPDATE api_keys SET key_hash = $1, key_prefix = $2, created_at = NOW(), use_count = 0
       WHERE id = $3 AND user_id = $4 AND active = true RETURNING id`,
      [hash, prefix, req.params.id, req.user.id]
    );
    if (!result.rows.length) throw new ApiError(404, 'NOT_FOUND', 'Key not found');
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'ROTATE_API_KEY', detail: `id=${req.params.id}`, req,
    });
    res.json({ id: result.rows[0].id, raw_key: raw, key_prefix: prefix });
  } catch (e) { next(e); }
});

apiKeysRouter.post('/:id/revoke', async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    await query(
      `UPDATE api_keys SET active = false, revoked_at = NOW() WHERE id = $1 AND user_id = $2`,
      [req.params.id, req.user.id]
    );
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'REVOKE_API_KEY', detail: `id=${req.params.id}`, req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// ═══════════════ WEBHOOKS ═══════════════
export const webhooksRouter = Router();
webhooksRouter.use(authenticate, requirePermission('admin.webhooks'));

webhooksRouter.get('/', async (req, res, next) => {
  try {
    const result = await query(
      `SELECT id, url, events, active, last_triggered_at, failure_count, created_at
       FROM webhooks WHERE user_id = $1 ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.json({ items: result.rows });
  } catch (e) { next(e); }
});

webhooksRouter.post('/',
  body('url').isURL({ protocols: ['https', 'http'] }),
  body('events').optional().isArray(),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;
      const secret = sha256(String(Math.random()) + Date.now()).slice(0, 32);
      const result = await query(
        `INSERT INTO webhooks (user_id, url, secret, events) VALUES ($1, $2, $3, $4)
         RETURNING id, url, events, active, created_at`,
        [req.user.id, req.body.url, secret, JSON.stringify(req.body.events || ['qr.created'])]
      );
      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'CREATE_WEBHOOK', detail: req.body.url, req,
      });
      res.status(201).json({ ...result.rows[0], secret });
    } catch (e) { next(e); }
  }
);

webhooksRouter.delete('/:id', async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    await query('DELETE FROM webhooks WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'DELETE_WEBHOOK', detail: `id=${req.params.id}`, req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// ═══════════════ AUDIT ═══════════════
export const auditRouter = Router();
auditRouter.use(authenticate, requirePermission('admin.audit'));

auditRouter.get('/', async (req, res, next) => {
  try {
    const items = await listAudit({
      limit: parseInt(req.query.limit) || 50,
      offset: parseInt(req.query.offset) || 0,
      userId: req.query.user_id || null,
      action: req.query.action || null,
    });
    res.json({ items });
  } catch (e) { next(e); }
});

auditRouter.get('/verify-chain', async (req, res, next) => {
  try { res.json(await verifyChain()); } catch (e) { next(e); }
});

auditRouter.get('/stats', async (req, res, next) => {
  try {
    const result = await query(`
      SELECT
        COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours') AS last_24h,
        COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days') AS last_7d,
        COUNT(*) AS total
      FROM audit_log
    `);
    res.json(result.rows[0]);
  } catch (e) { next(e); }
});

// ═══════════════ ADMIN (users) ═══════════════
export const adminRouter = Router();
adminRouter.use(authenticate, requirePermission('admin.users'));

adminRouter.get('/users', async (req, res, next) => {
  try {
    const result = await query(`
      SELECT id, username, email, full_name, role, active, last_login_at,
             pdpa_accepted_at, created_at
      FROM users WHERE deleted_at IS NULL ORDER BY created_at DESC
    `);
    res.json({ items: result.rows });
  } catch (e) { next(e); }
});

adminRouter.delete('/users/:id', async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    if (req.params.id === req.user.id) {
      throw new ApiError(400, 'CANNOT_SELF_DELETE', 'Cannot erase self via admin endpoint');
    }
    await query('SELECT pdpa_erase_user($1)', [req.params.id]);
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'PDPA_ERASE_BY_ADMIN', detail: `target=${req.params.id}`, req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

adminRouter.get('/stats', async (req, res, next) => {
  try {
    // Main stats
    const r = await query(`
      SELECT
        (SELECT COUNT(*) FROM users WHERE deleted_at IS NULL) AS users,
        (SELECT COUNT(*) FROM qr_history WHERE deleted_at IS NULL) AS qr_total,
        (SELECT COUNT(*) FROM qr_history WHERE deleted_at IS NULL
                                          AND created_at::date = CURRENT_DATE) AS qr_today,
        (SELECT COUNT(*) FROM qr_history WHERE deleted_at IS NULL
                                          AND created_at >= NOW() - INTERVAL '24 hours') AS qr_24h,
        (SELECT COUNT(*) FROM qr_history WHERE deleted_at IS NULL
                                          AND created_at >= NOW() - INTERVAL '7 days') AS qr_7d,
        (SELECT COUNT(*) FROM qr_history WHERE deleted_at IS NULL AND is_encrypted = true) AS qr_encrypted,
        (SELECT COUNT(*) FROM api_keys WHERE active = true) AS api_keys_active,
        (SELECT COUNT(*) FROM webhooks WHERE active = true) AS webhooks_active,
        (SELECT COUNT(*) FROM templates) AS templates_count,
        (SELECT COUNT(*) FROM audit_log) AS audit_total
    `);

    // Breakdown by type (counted from full DB, not limited to history page)
    const byType = await query(`
      SELECT qr_type, COUNT(*) as count
      FROM qr_history WHERE deleted_at IS NULL
      GROUP BY qr_type ORDER BY count DESC
    `);

    // Top 7 days activity (for sparkline if needed)
    const dailyActivity = await query(`
      SELECT
        DATE(created_at) AS day,
        COUNT(*) AS count
      FROM qr_history
      WHERE deleted_at IS NULL AND created_at >= NOW() - INTERVAL '7 days'
      GROUP BY day
      ORDER BY day
    `);

    res.json({
      ...r.rows[0],
      by_type: byType.rows.reduce((acc, row) => { acc[row.qr_type] = parseInt(row.count); return acc; }, {}),
      daily_activity: dailyActivity.rows.map(r => ({ day: r.day, count: parseInt(r.count) })),
    });
  } catch (e) { next(e); }
});

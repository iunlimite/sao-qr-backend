import { Router } from 'express';
import { body, query as queryParam, validationResult } from 'express-validator';
import { query } from '../db.js';
import { sha256, validators, sanitize, ApiError } from '../utils/helpers.js';
import { authenticate, requirePermission } from '../middleware/auth.js';
import { userRateLimit } from '../middleware/security.js';
import { logAudit } from '../services/audit.service.js';
import { insertEncryptedQR, selectDecryptedQR, findByContentHash } from '../services/crypto.service.js';

const router = Router();

router.post('/',
  authenticate, requirePermission('qr.generate'), userRateLimit,
  body('qr_type').custom(v => validators.qrType(v) || Promise.reject('Invalid qr_type')),
  body('content').isString().notEmpty().isLength({ max: 5000 }),
  body('label').optional().isString().isLength({ max: 255 }),
  body('is_encrypted').isBoolean(),
  body('expiry_ts').optional({ nullable: true }).isInt(),
  body('qr_color').optional().matches(/^#[0-9a-fA-F]{6}$/),
  body('bg_color').optional().matches(/^#[0-9a-fA-F]{6}$/),
  body('qr_size').optional().matches(/^\d+x\d+$/),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;

      const { qr_type, content, label, is_encrypted, expiry_ts, qr_color, bg_color, qr_size } = req.body;
      const cleanContent = is_encrypted ? content : sanitize(content);
      const contentHash = sha256(cleanContent);
      const salt = sha256(String(Math.random()) + Date.now()).slice(0, 16);
      const signature = sha256(`SAO-QR|${salt}|${cleanContent}`).slice(0, 16);

      const inserted = await insertEncryptedQR({
        userId: req.user.id, qrType: qr_type, content: cleanContent,
        contentHash, label: label || null, salt, signature,
        isEncrypted: is_encrypted, expiryTs: expiry_ts || null,
        qrColor: qr_color || null, bgColor: bg_color || null, qrSize: qr_size || null,
      });

      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'GENERATE_QR',
        detail: `type=${qr_type} salt=${salt} encrypted=${is_encrypted}`, req,
      });

      res.status(201).json({
        id: inserted.id, salt, signature, created_at: inserted.created_at,
      });
    } catch (e) { next(e); }
  }
);

router.post('/batch',
  authenticate, requirePermission('qr.batch'), userRateLimit,
  body('items').isArray({ min: 1, max: 50 }),
  body('items.*.content').isString().notEmpty(),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;

      const results = [];
      for (const item of req.body.items) {
        const cleanContent = sanitize(item.content);
        const contentHash = sha256(cleanContent);
        const salt = sha256(String(Math.random()) + Date.now()).slice(0, 16);
        const signature = sha256(`SAO-QR|${salt}|${cleanContent}`).slice(0, 16);

        const inserted = await insertEncryptedQR({
          userId: req.user.id, qrType: item.qr_type || 'Text/URL',
          content: cleanContent, contentHash, label: null,
          salt, signature, isEncrypted: false, expiryTs: null,
          qrColor: null, bgColor: null, qrSize: null,
        });
        results.push({ id: inserted.id, salt, signature, content: cleanContent });
      }

      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'BATCH_GENERATE', detail: `count=${results.length}`, req,
      });

      res.status(201).json({ count: results.length, items: results });
    } catch (e) { next(e); }
  }
);

router.get('/history',
  authenticate, requirePermission('qr.history'),
  queryParam('limit').optional().isInt({ min: 1, max: 200 }).toInt(),
  queryParam('offset').optional().isInt({ min: 0 }).toInt(),
  async (req, res, next) => {
    try {
      const limit = req.query.limit || 50;
      const offset = req.query.offset || 0;
      const userId = req.user.role === 'auditor' ? null : req.user.id;
      let items;

      if (userId) {
        items = await selectDecryptedQR({ userId, limit, offset });
      } else {
        const result = await query(
          `SELECT qh.id, qh.qr_type, qh.label, qh.salt, qh.signature, qh.is_encrypted,
                  qh.expiry_ts, qh.created_at, u.username,
                  pgp_sym_decrypt(qh.content_encrypted::bytea, current_setting('app.encryption_key')) AS content
           FROM qr_history qh JOIN users u ON u.id = qh.user_id
           WHERE qh.deleted_at IS NULL
           ORDER BY qh.created_at DESC LIMIT $1 OFFSET $2`,
          [limit, offset]
        );
        items = result.rows;
      }
      res.json({ items, limit, offset });
    } catch (e) { next(e); }
  }
);

router.post('/verify',
  authenticate, requirePermission('qr.decode'),
  body('content').isString().notEmpty(),
  async (req, res, next) => {
    try {
      const { content } = req.body;
      const contentHash = sha256(content);
      const record = await findByContentHash(contentHash);

      if (!record) {
        return res.json({
          verified: false, reason: 'NOT_FOUND',
          message: 'No matching record in SAO system',
        });
      }

      const expired = record.expiry_ts && record.expiry_ts < Date.now();

      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'VERIFY_QR',
        detail: `record_id=${record.id} verified=${!expired}`, req,
      });

      res.json({
        verified: !expired,
        reason: expired ? 'EXPIRED' : 'VALID',
        record: {
          id: record.id, qr_type: record.qr_type,
          salt: record.salt, signature: record.signature,
          is_encrypted: record.is_encrypted,
          created_at: record.created_at, expiry_ts: record.expiry_ts,
        },
      });
    } catch (e) { next(e); }
  }
);

router.delete('/:id', authenticate, async (req, res, next) => {
  try {
    if (!validators.uuid(req.params.id)) throw new ApiError(400, 'INVALID_ID', 'Invalid UUID');
    const result = await query(
      `UPDATE qr_history SET deleted_at = NOW()
       WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL RETURNING id`,
      [req.params.id, req.user.id]
    );
    if (!result.rows.length) throw new ApiError(404, 'NOT_FOUND', 'Record not found');
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'DELETE_QR', detail: `id=${req.params.id}`, req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

export default router;

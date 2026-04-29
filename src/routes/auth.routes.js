import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { body, validationResult } from 'express-validator';
import { config } from '../config.js';
import { query, transaction } from '../db.js';
import { hashPassword, verifyPassword, validators, sha256, randomHex, ApiError, getClientIp } from '../utils/helpers.js';
import { logAudit } from '../services/audit.service.js';
import { authenticate, requireRole } from '../middleware/auth.js';
import { authRateLimit } from '../middleware/security.js';

const router = Router();

const MAX_FAILED_LOGINS = 5;
const LOCKOUT_MINUTES = 15;

router.post('/register',
  authenticate, requireRole('admin'),
  body('username').custom(v => validators.username(v) || Promise.reject('Invalid username (3-64 chars, alphanumeric)')),
  body('password').custom(v => validators.password(v) || Promise.reject('Password too weak (min 8 chars)')),
  body('role').custom(v => validators.role(v) || Promise.reject('Invalid role')),
  body('email').optional().isEmail(),
  body('full_name').optional().isString().isLength({ max: 255 }),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;
      const { username, password, role, email, full_name } = req.body;
      const passwordHash = await hashPassword(password);
      const result = await query(
        `INSERT INTO users (username, password_hash, email, full_name, role)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, username, email, full_name, role, created_at`,
        [username, passwordHash, email || null, full_name || null, role]
      );
      await logAudit({
        userId: req.user.id, username: req.user.username, role: req.user.role,
        action: 'CREATE_USER', detail: `created user=${username} role=${role}`, req,
      });
      res.status(201).json({ user: result.rows[0] });
    } catch (e) { next(e); }
  }
);

router.post('/login',
  authRateLimit,
  body('username').isString().notEmpty(),
  body('password').isString().notEmpty(),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) throw errors;
      const { username, password } = req.body;

      const result = await query(
        `SELECT id, username, password_hash, role, active, failed_login_count, locked_until, pdpa_accepted_at
         FROM users WHERE username = $1 AND deleted_at IS NULL`,
        [username]
      );

      if (!result.rows.length) {
        await new Promise(r => setTimeout(r, 200));
        throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid username or password');
      }

      const user = result.rows[0];
      if (!user.active) throw new ApiError(403, 'ACCOUNT_INACTIVE', 'Account inactive');
      if (user.locked_until && new Date(user.locked_until) > new Date()) {
        throw new ApiError(423, 'ACCOUNT_LOCKED', `Locked until ${user.locked_until}`);
      }

      const valid = await verifyPassword(password, user.password_hash);

      if (!valid) {
        const newFailed = user.failed_login_count + 1;
        const shouldLock = newFailed >= MAX_FAILED_LOGINS;
        await query(
          `UPDATE users SET failed_login_count = $1, locked_until = $2 WHERE id = $3`,
          [newFailed, shouldLock ? new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000) : null, user.id]
        );
        await logAudit({
          userId: user.id, username, role: user.role,
          action: 'LOGIN_FAILED',
          detail: `attempt ${newFailed}/${MAX_FAILED_LOGINS}${shouldLock ? ' [LOCKED]' : ''}`, req,
        });
        throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid username or password');
      }

      await query(
        `UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = NOW() WHERE id = $1`,
        [user.id]
      );

      const accessToken = jwt.sign(
        { sub: user.id, username: user.username, role: user.role },
        config.jwt.secret,
        { expiresIn: config.jwt.expiresIn }
      );

      const refreshToken = randomHex(32);
      const refreshExpiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
      await query(
        `INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)`,
        [user.id, sha256(refreshToken), refreshExpiresAt]
      );

      await logAudit({
        userId: user.id, username, role: user.role,
        action: 'LOGIN', detail: 'success', req,
      });

      res.json({
        access_token: accessToken,
        refresh_token: refreshToken,
        expires_in: config.jwt.expiresIn,
        user: {
          id: user.id, username: user.username, role: user.role,
          pdpa_accepted: !!user.pdpa_accepted_at,
        },
      });
    } catch (e) { next(e); }
  }
);

router.post('/refresh',
  body('refresh_token').isString().notEmpty(),
  async (req, res, next) => {
    try {
      const { refresh_token } = req.body;
      const tokenHash = sha256(refresh_token);
      const result = await query(
        `SELECT rt.user_id, u.username, u.role, u.active
         FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id
         WHERE rt.token_hash = $1 AND rt.revoked = false AND rt.expires_at > NOW() AND u.deleted_at IS NULL`,
        [tokenHash]
      );
      if (!result.rows.length || !result.rows[0].active) {
        throw new ApiError(401, 'INVALID_REFRESH', 'Invalid or expired refresh token');
      }
      const u = result.rows[0];
      const accessToken = jwt.sign(
        { sub: u.user_id, username: u.username, role: u.role },
        config.jwt.secret, { expiresIn: config.jwt.expiresIn }
      );
      res.json({ access_token: accessToken, expires_in: config.jwt.expiresIn });
    } catch (e) { next(e); }
  }
);

router.post('/logout', authenticate, async (req, res, next) => {
  try {
    const { refresh_token } = req.body || {};
    if (refresh_token) {
      await query('UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1', [sha256(refresh_token)]);
    }
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'LOGOUT', detail: '', req,
    });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

router.post('/pdpa/accept', authenticate, async (req, res, next) => {
  try {
    const ip = getClientIp(req);
    const ua = req.headers['user-agent']?.slice(0, 500);
    await transaction(async (client) => {
      await client.query(
        `UPDATE users SET pdpa_accepted_at = NOW(), pdpa_version = $1 WHERE id = $2`,
        [config.pdpa.version, req.user.id]
      );
      await client.query(
        `INSERT INTO pdpa_consents (user_id, pdpa_version, accepted, ip_address, user_agent)
         VALUES ($1, $2, true, $3, $4)`,
        [req.user.id, config.pdpa.version, ip, ua]
      );
    });
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'PDPA_ACCEPT', detail: `version=${config.pdpa.version}`, req,
    });
    res.json({ ok: true, version: config.pdpa.version });
  } catch (e) { next(e); }
});

router.get('/me', authenticate, async (req, res, next) => {
  try {
    const result = await query(
      `SELECT id, username, email, full_name, role, last_login_at,
              pdpa_accepted_at, pdpa_version, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );
    res.json({ user: result.rows[0] });
  } catch (e) { next(e); }
});

router.delete('/me', authenticate, async (req, res, next) => {
  try {
    await query('SELECT pdpa_erase_user($1)', [req.user.id]);
    await logAudit({
      userId: req.user.id, username: req.user.username, role: req.user.role,
      action: 'PDPA_ERASE', detail: 'user requested erasure', req,
    });
    res.json({ ok: true, message: 'Personal data erased per PDPA right to erasure' });
  } catch (e) { next(e); }
});

export default router;

import jwt from 'jsonwebtoken';
import { config } from '../config.js';
import { query } from '../db.js';
import { sha256, ApiError } from '../utils/helpers.js';
import { logger } from '../utils/logger.js';

export async function authenticate(req, res, next) {
  try {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) {
      throw new ApiError(401, 'NO_TOKEN', 'Missing or invalid Authorization header');
    }
    const token = header.slice(7);
    let payload;
    try {
      payload = jwt.verify(token, config.jwt.secret);
    } catch {
      throw new ApiError(401, 'INVALID_TOKEN', 'Invalid or expired token');
    }
    const result = await query(
      'SELECT id, username, role, active FROM users WHERE id = $1 AND deleted_at IS NULL',
      [payload.sub]
    );
    if (!result.rows.length || !result.rows[0].active) {
      throw new ApiError(401, 'USER_INACTIVE', 'User no longer active');
    }
    req.user = result.rows[0];
    next();
  } catch (e) { next(e); }
}

export async function authenticateApiKey(req, res, next) {
  try {
    const key = req.headers['x-api-key'];
    if (!key || !key.startsWith('sao_')) {
      throw new ApiError(401, 'NO_API_KEY', 'Missing X-API-Key header');
    }
    const keyHash = sha256(key);
    const result = await query(
      `SELECT k.id AS key_id, k.user_id, u.username, u.role
       FROM api_keys k JOIN users u ON u.id = k.user_id
       WHERE k.key_hash = $1 AND k.active = true AND u.active = true AND u.deleted_at IS NULL`,
      [keyHash]
    );
    if (!result.rows.length) throw new ApiError(401, 'INVALID_API_KEY', 'API key not recognized');
    query('UPDATE api_keys SET last_used_at = NOW(), use_count = use_count + 1 WHERE id = $1', [result.rows[0].key_id])
      .catch(err => logger.warn({ err }, 'Failed to update API key usage'));
    req.user = result.rows[0];
    req.apiKey = true;
    next();
  } catch (e) { next(e); }
}

export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return next(new ApiError(401, 'NOT_AUTH', 'Authentication required'));
    if (!roles.includes(req.user.role)) {
      return next(new ApiError(403, 'FORBIDDEN', `Role '${req.user.role}' cannot access this resource`));
    }
    next();
  };
}

const PERMISSIONS = {
  'qr.generate': ['admin', 'user'],
  'qr.batch':    ['admin', 'user'],
  'qr.decode':   ['admin', 'user', 'auditor'],
  'qr.history':  ['admin', 'user', 'auditor'],
  'admin.audit': ['admin', 'auditor'],
  'admin.users': ['admin'],
  'admin.api':   ['admin'],
  'admin.webhooks': ['admin'],
};

export function requirePermission(action) {
  return (req, res, next) => {
    if (!req.user) return next(new ApiError(401, 'NOT_AUTH', 'Authentication required'));
    const allowed = PERMISSIONS[action] || [];
    if (!allowed.includes(req.user.role)) {
      return next(new ApiError(403, 'NO_PERMISSION', `Permission '${action}' denied`));
    }
    next();
  };
}

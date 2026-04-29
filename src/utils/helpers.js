import crypto from 'crypto';
import bcrypt from 'bcryptjs';

const BCRYPT_COST = 12;

export const sha256 = (str) => crypto.createHash('sha256').update(String(str)).digest('hex');
export const randomHex = (bytes = 16) => crypto.randomBytes(bytes).toString('hex');
export const hashPassword = (pw) => bcrypt.hash(pw, BCRYPT_COST);
export const verifyPassword = (pw, hash) => bcrypt.compare(pw, hash);

export function generateApiKey() {
  const raw = `sao_${randomHex(24)}`;
  return { raw, hash: sha256(raw), prefix: raw.slice(0, 8) };
}

export const validators = {
  username: (s) => typeof s === 'string' && /^[a-zA-Z0-9_.-]{3,64}$/.test(s),
  password: (s) => typeof s === 'string' && s.length >= 8 && s.length <= 128,
  email: (s) => typeof s === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s),
  role: (s) => ['admin', 'user', 'auditor'].includes(s),
  qrType: (s) => ['Text/URL', 'WiFi', 'Email', 'SMS'].includes(s),
  uuid: (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s),
};

export function sanitize(str) {
  if (typeof str !== 'string') return '';
  return str.replace(/[<>"'`]/g, '').replace(/javascript:/gi, '').replace(/on\w+=/gi, '');
}

export function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    || req.socket?.remoteAddress || 'unknown';
}

export class ApiError extends Error {
  constructor(status, code, message, details = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

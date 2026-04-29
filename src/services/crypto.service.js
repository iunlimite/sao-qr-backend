import { query } from '../db.js';

export async function insertEncryptedQR({
  userId, qrType, content, contentHash, label, salt, signature,
  isEncrypted, expiryTs, qrColor, bgColor, qrSize
}) {
  const result = await query(
    `INSERT INTO qr_history
     (user_id, qr_type, content_encrypted, content_hash, label, salt, signature,
      is_encrypted, expiry_ts, qr_color, bg_color, qr_size)
     VALUES (
       $1, $2,
       pgp_sym_encrypt($3::text, current_setting('app.encryption_key')),
       $4, $5, $6, $7, $8, $9, $10, $11, $12
     )
     RETURNING id, created_at`,
    [userId, qrType, content, contentHash, label, salt, signature,
     isEncrypted, expiryTs, qrColor, bgColor, qrSize]
  );
  return result.rows[0];
}

export async function selectDecryptedQR({ userId, limit = 50, offset = 0 }) {
  const result = await query(
    `SELECT id, qr_type, label, salt, signature, is_encrypted,
       expiry_ts, qr_color, bg_color, qr_size, created_at,
       pgp_sym_decrypt(content_encrypted::bytea, current_setting('app.encryption_key')) AS content
     FROM qr_history WHERE user_id = $1 AND deleted_at IS NULL
     ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
    [userId, limit, offset]
  );
  return result.rows;
}

export async function findByContentHash(contentHash) {
  const result = await query(
    `SELECT id, user_id, qr_type, salt, signature, is_encrypted, expiry_ts, created_at,
       pgp_sym_decrypt(content_encrypted::bytea, current_setting('app.encryption_key')) AS content
     FROM qr_history WHERE content_hash = $1 AND deleted_at IS NULL LIMIT 1`,
    [contentHash]
  );
  return result.rows[0] || null;
}

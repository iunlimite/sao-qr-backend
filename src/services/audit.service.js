import { query, transaction } from '../db.js';
import { sha256, getClientIp } from '../utils/helpers.js';

export async function logAudit({ userId, username, role, action, detail, req }) {
  return transaction(async (client) => {
    const last = await client.query('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1 FOR UPDATE');
    const prevHash = last.rows[0]?.hash || 'GENESIS';

    const ip = req ? getClientIp(req) : null;
    const ua = req?.headers['user-agent']?.slice(0, 500) || null;

    const payload = JSON.stringify({ action, detail, userId, role, prevHash, ts: Date.now() });
    const hash = sha256(payload + prevHash);

    const result = await client.query(
      `INSERT INTO audit_log (user_id, username, role, action, detail, ip_address, user_agent, prev_hash, hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, created_at`,
      [userId, username, role, action, detail, ip, ua, prevHash, hash]
    );
    return result.rows[0];
  });
}

export async function verifyChain() {
  const result = await query('SELECT * FROM verify_audit_chain()');
  return { valid: result.rows.length === 0, breaks: result.rows };
}

export async function listAudit({ limit = 50, offset = 0, userId = null, action = null }) {
  const params = [];
  let where = '1=1';
  if (userId) { params.push(userId); where += ` AND user_id = $${params.length}`; }
  if (action) { params.push(action); where += ` AND action = $${params.length}`; }
  params.push(limit, offset);
  const result = await query(
    `SELECT id, username, role, action, detail, ip_address, hash, prev_hash, created_at
     FROM audit_log WHERE ${where}
     ORDER BY id DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params
  );
  return result.rows;
}

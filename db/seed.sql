-- ═══════════════════════════════════════════
-- Initial seed - 3 default users for testing all roles
--
-- Default credentials (CHANGE IMMEDIATELY in production):
--   admin     / ChangeMe!123   → role: admin
--   user1     / User@2026      → role: user
--   auditor1  / Auditor@2026   → role: auditor
-- ═══════════════════════════════════════════

INSERT INTO users (username, password_hash, full_name, role, pdpa_accepted_at, pdpa_version)
VALUES
  (
    'admin',
    '$2b$12$jIZJEj4ay1sp5B9LwwTPdeo3R3aKTOmEc9CMAM5ZoGrxanjkZeR3W',
    'System Administrator',
    'admin',
    NOW(),
    '2562'
  ),
  (
    'user1',
    '$2b$12$kvQbwE0pK7MbDGYu7AAFxedm06uHpoDUjZbg.1rh7/avIByhmlu1m',
    'เจ้าหน้าที่ทั่วไป',
    'user',
    NOW(),
    '2562'
  ),
  (
    'auditor1',
    '$2b$12$rTJfuEQBim.gMnisDP7oLe50isEWIg0ClIh5LyW/i6mAsOjz9dhw2',
    'ผู้ตรวจสอบ',
    'auditor',
    NOW(),
    '2562'
  )
ON CONFLICT (username) DO NOTHING;

-- Genesis audit log entry
INSERT INTO audit_log (action, detail, prev_hash, hash, username, role, created_at)
SELECT
    'SYSTEM_INIT',
    'Database initialized with 3 default users (admin/user1/auditor1)',
    'GENESIS',
    encode(sha256(('SYSTEM_INIT_GENESIS_' || NOW()::text)::bytea), 'hex'),
    'system',
    'system',
    NOW()
WHERE NOT EXISTS (SELECT 1 FROM audit_log);

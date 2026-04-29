# SAO QR Backend

Backend API สำหรับ SAO QR Code Generator — พร้อมใช้งานกับ **Supabase** + **Node.js** + **VS Code**

✅ Authentication + RBAC (admin/user/auditor)
✅ Encryption at Rest (pgcrypto)
✅ Audit Hash Chain (immutable)
✅ PDPA Compliance (retention, right to erasure)
✅ Rate Limiting + Security Headers
✅ Pure Node.js — ไม่ต้อง Docker

---

## 🚀 เริ่มต้นใช้งาน (5 นาที)

### ขั้นที่ 1: เตรียม Supabase

1. ไปที่ https://supabase.com → Sign in → **New Project**
2. ตั้งค่า:
   - **Name:** `sao-qr-backend`
   - **Password:** กดปุ่ม Generate → **คัดลอกเก็บไว้**
   - **Region:** `Southeast Asia (Singapore)`
3. รอ 1-2 นาที จน project พร้อม
4. ไปที่ **Database → Extensions** เปิด:
   - ✅ `pgcrypto` (เปิด toggle)
   - ✅ `uuid-ossp` (เปิด toggle)
5. ไปที่ **Project Settings → Database → Connection string → URI**
6. เลือกแท็บ **Direct connection** (ไม่ใช่ Pooler)
7. คัดลอก hostname แบบนี้: `db.xxxxxxxxxx.supabase.co`

### ขั้นที่ 2: เตรียม Local

ตรวจว่ามีของพวกนี้:
- **Node.js 20+** — `node --version`
- **VS Code** — https://code.visualstudio.com

### ขั้นที่ 3: ติดตั้งและ Config

เปิด VS Code → Open Folder → เลือก `sao-qr-backend`

เปิด Terminal (`` Ctrl+` `` หรือ `` Cmd+` ``):

```bash
# 1. ติดตั้ง dependencies (ใช้เวลา 1-2 นาที)
npm install

# 2. Generate JWT secrets อัตโนมัติ
npm run setup
```

### ขั้นที่ 4: แก้ .env

เปิดไฟล์ `.env` ใน VS Code แก้ค่าเหล่านี้ (จาก Supabase):

```bash
DB_HOST=db.xxxxxxxxxx.supabase.co     # ← เปลี่ยนเป็น hostname จริงจาก Supabase
DB_PASSWORD=your_supabase_password    # ← password ที่คัดลอกไว้
```

ค่าอื่นใช้ default ก็ได้

### ขั้นที่ 5: รัน Migration + Server

```bash
# สร้าง tables ใน Supabase
npm run db:migrate

# รัน backend (auto-reload)
npm run dev
```

ถ้าเห็นแบบนี้แปลว่าสำเร็จ:
```
🚀 SAO QR Backend listening on http://0.0.0.0:3000
   Environment: development
   Database: db.xxx.supabase.co:5432/postgres
```

### ขั้นที่ 6: ทดสอบ

ติดตั้ง VS Code extension: **REST Client** (by Huachao Mao)

เปิดไฟล์ `test.http` → กด **"Send Request"** เหนือแต่ละ block

```http
### 1. Health
GET http://localhost:3000/health

### 2. Login
POST http://localhost:3000/auth/login
Content-Type: application/json

{ "username": "admin", "password": "ChangeMe!123" }
```

---

## 🔐 Default Login

```
Username: admin
Password: ChangeMe!123
```

**⚠️ เปลี่ยน password ทันทีหลัง login ครั้งแรก**

---

## 📡 API Endpoints

### Auth
| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/auth/login` | - | ล็อกอิน |
| POST | `/auth/refresh` | - | ต่ออายุ token |
| POST | `/auth/logout` | JWT | ออกจากระบบ |
| POST | `/auth/register` | admin | สร้างผู้ใช้ |
| GET | `/auth/me` | JWT | ข้อมูลตัวเอง |
| POST | `/auth/pdpa/accept` | JWT | ยอมรับ PDPA |
| DELETE | `/auth/me` | JWT | PDPA: ลบข้อมูลตัวเอง |

### QR
| Method | Path | Permission | Purpose |
|--------|------|------------|---------|
| POST | `/qr` | qr.generate | บันทึก QR ที่สร้าง |
| POST | `/qr/batch` | qr.batch | สร้าง QR ชุด (≤50) |
| GET | `/qr/history` | qr.history | ประวัติ |
| POST | `/qr/verify` | qr.decode | ตรวจสอบ QR |
| DELETE | `/qr/:id` | owner | ลบรายการ |

### Templates
| Method | Path | Purpose |
|--------|------|---------|
| GET | `/templates` | รายการ |
| POST | `/templates` | บันทึก |
| DELETE | `/templates/:id` | ลบ |

### Admin
| Method | Path | Role | Purpose |
|--------|------|------|---------|
| GET | `/admin/stats` | admin | สถิติระบบ |
| GET | `/admin/users` | admin | รายการ users |
| DELETE | `/admin/users/:id` | admin | PDPA erase |
| GET/POST | `/admin/api-keys` | admin | API keys |
| POST | `/admin/api-keys/:id/rotate` | admin | หมุน key |
| POST | `/admin/api-keys/:id/revoke` | admin | เพิกถอน |
| GET/POST/DELETE | `/admin/webhooks` | admin | Webhooks |
| GET | `/admin/audit` | admin/auditor | Audit log |
| GET | `/admin/audit/verify-chain` | admin/auditor | ตรวจ hash chain |
| GET | `/admin/audit/stats` | admin/auditor | Audit stats |

---

## 🎯 Workflow ใช้กับ Frontend

ใน React app เปลี่ยนจาก in-memory state เป็น API calls:

```javascript
// Login
const res = await fetch('http://localhost:3000/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username, password })
});
const { access_token, refresh_token, user } = await res.json();
localStorage.setItem('token', access_token);

// Generate QR (frontend creates QR + saves metadata to backend)
const saveRes = await fetch('http://localhost:3000/qr', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${localStorage.getItem('token')}`
  },
  body: JSON.stringify({
    qr_type: 'Text/URL',
    content: 'https://www.sao.go.th',
    is_encrypted: false
  })
});

// Get history
const historyRes = await fetch('http://localhost:3000/qr/history', {
  headers: { Authorization: `Bearer ${localStorage.getItem('token')}` }
});
const { items } = await historyRes.json();
```

---

## 🛠 NPM Scripts

```bash
npm run setup       # Generate JWT_SECRET + ENCRYPTION_KEY
npm run db:migrate  # Create tables in Supabase
npm run db:reset    # Drop all tables (dev only)
npm run dev         # Run with auto-reload
npm start           # Run (production mode)
```

---

## 🔧 Debug ใน VS Code

กด `F5` → เลือก **"🚀 Start Backend"**

ตั้ง breakpoint โดยคลิกซ้ายข้างหมายเลขบรรทัด → ส่ง request → debugger จะหยุดให้ดู

---

## 📊 ดูข้อมูลใน Supabase

1. Supabase Dashboard → **Table Editor** → เลือก table
2. หรือไปที่ **SQL Editor** รัน query:

```sql
-- ดู QR ทั้งหมด (decrypt content)
SELECT id, qr_type, label, created_at,
  pgp_sym_decrypt(content_encrypted, current_setting('app.encryption_key')) AS content
FROM qr_history
WHERE deleted_at IS NULL
ORDER BY created_at DESC LIMIT 10;
-- หมายเหตุ: ต้อง SET app.encryption_key = '<key from .env>' ก่อน

-- ตรวจ hash chain
SELECT * FROM verify_audit_chain();

-- สถิติผู้ใช้
SELECT role, COUNT(*) FROM users WHERE deleted_at IS NULL GROUP BY role;
```

---

## 🐛 Troubleshooting

### `❌ Missing required env vars`
→ รัน `npm run setup` แล้วแก้ DB_HOST, DB_PASSWORD ใน `.env`

### `connection terminated due to connection timeout`
→ Supabase Free มี cold start — รอ 30 วินาที แล้วรันอีกครั้ง

### `password authentication failed for user "postgres"`
→ DB_PASSWORD ผิด — Supabase: Project Settings → Database → Reset password

### `function gen_random_uuid() does not exist`
→ ไม่ได้เปิด pgcrypto extension ใน Supabase Dashboard

### `permission denied to set parameter "app.encryption_key"`
→ ใช้ Direct connection (port 5432) ไม่ใช่ Pooler (6543)

### Login error: `Invalid username or password`
→ ตรวจว่า migration รันสำเร็จ — รัน `npm run db:reset && npm run db:migrate`

### Port 3000 already in use
→ แก้ใน `.env`: `PORT=3001`

---

## 🔒 Security Features

| Feature | How it works |
|---------|-------------|
| **Encryption at Rest** | QR content เข้ารหัสด้วย `pgcrypto` (AES) |
| **Audit Hash Chain** | DB triggers ห้าม UPDATE/DELETE บน audit_log |
| **Account Lockout** | 5 fails → ล็อก 15 นาที |
| **Bcrypt Password** | cost 12 (~250ms hash time) |
| **JWT + Refresh** | Access token 8h + Refresh token 7d |
| **Rate Limiting** | IP, User, Auth-specific limits |
| **PDPA Erasure** | `DELETE /auth/me` → anonymize ทุกข้อมูล |
| **Helmet Headers** | HSTS, CSP, X-Frame-Options, etc. |
| **Input Validation** | express-validator ทุก endpoint |
| **SQL Injection** | parameterized queries เท่านั้น |

---

## 📁 โครงสร้างไฟล์

```
sao-qr-backend/
├── package.json
├── .env.example
├── .gitignore
├── README.md
├── test.http                 # REST Client tests
├── .vscode/
│   ├── launch.json           # Debug configs
│   ├── settings.json
│   └── extensions.json       # Recommended extensions
├── db/
│   ├── schema.sql            # Tables, indexes
│   ├── triggers.sql          # Audit immutability
│   └── seed.sql              # Default admin
└── src/
    ├── server.js             # Express entry
    ├── config.js             # Env validation
    ├── db.js                 # PG pool
    ├── middleware/
    │   ├── auth.js           # JWT + RBAC
    │   └── security.js       # Rate limit + errors
    ├── routes/
    │   ├── auth.routes.js    # login, register, PDPA
    │   ├── qr.routes.js      # QR CRUD
    │   └── admin.routes.js   # templates, keys, audit
    ├── services/
    │   ├── audit.service.js  # Hash chain
    │   └── crypto.service.js # Encryption helpers
    ├── jobs/
    │   └── retention.job.js  # PDPA cron
    └── utils/
        ├── helpers.js        # validators, hash, ApiError
        ├── logger.js         # Pino
        ├── migrate.js        # DB setup
        ├── reset.js          # Drop tables
        └── setup.js          # Generate secrets
```

---

## 📞 Support

- **Developer:** นายปิยชาญ ตาลอำไพ (อ๊อฟ)
- **Office:** สำนักตรวจสอบระบบสารสนเทศ สำนักงานการตรวจเงินแผ่นดิน
- **Tel:** 0-2271-8000 ต่อ 1661 / 099-123-5664 / 098-664-9138

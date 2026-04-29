#!/usr/bin/env node
// One-time setup: generates JWT_SECRET + ENCRYPTION_KEY in .env
import fs from 'fs';
import crypto from 'crypto';
import path from 'path';

const ENV_FILE = path.resolve(process.cwd(), '.env');
const EXAMPLE_FILE = path.resolve(process.cwd(), '.env.example');

if (!fs.existsSync(ENV_FILE)) {
  if (!fs.existsSync(EXAMPLE_FILE)) {
    console.error('❌ .env.example not found. Run from project root.');
    process.exit(1);
  }
  fs.copyFileSync(EXAMPLE_FILE, ENV_FILE);
  console.log('✅ Created .env from .env.example');
}

let env = fs.readFileSync(ENV_FILE, 'utf8');

const jwtSecret = crypto.randomBytes(48).toString('base64');
const encKey = crypto.randomBytes(32).toString('base64');

const replacements = [
  { match: /^JWT_SECRET=.*/m, value: `JWT_SECRET=${jwtSecret}`, name: 'JWT_SECRET' },
  { match: /^ENCRYPTION_KEY=.*/m, value: `ENCRYPTION_KEY=${encKey}`, name: 'ENCRYPTION_KEY' },
];

for (const r of replacements) {
  if (r.match.test(env)) {
    env = env.replace(r.match, r.value);
    console.log(`✅ Generated new ${r.name}`);
  } else {
    env += `\n${r.value}`;
    console.log(`✅ Added ${r.name}`);
  }
}

fs.writeFileSync(ENV_FILE, env);
console.log('\n✅ Setup complete!');
console.log('   Next: edit .env and fill in DB_HOST, DB_PASSWORD from Supabase\n');

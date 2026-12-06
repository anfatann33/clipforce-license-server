'use strict';

const fs = require('node:fs');
const path = require('node:path');

function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = value;
    }
  }
}

const ROOT_DIR = path.resolve(__dirname, '..');
loadDotEnv(path.join(ROOT_DIR, '.env'));

const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));

module.exports = {
  ROOT_DIR,
  DATA_DIR,
  PORT: Number.parseInt(process.env.PORT || '8787', 10),
  HOST: process.env.HOST || '0.0.0.0',
  DB_PATH: path.resolve(process.env.DB_PATH || path.join(DATA_DIR, 'licenses.sqlite')),
  SIGNING_PRIVATE_KEY_PATH: path.resolve(
    process.env.SIGNING_PRIVATE_KEY_PATH || path.join(DATA_DIR, 'signing_private.pem')
  ),
  SIGNING_PUBLIC_KEY_B64_PATH: path.resolve(
    process.env.SIGNING_PUBLIC_KEY_B64_PATH || path.join(DATA_DIR, 'signing_public.b64')
  ),
  SIGNING_PRIVATE_KEY_PEM: process.env.LICENSE_SIGNING_PRIVATE_KEY_PEM || '',
  ADMIN_USERNAME: process.env.ADMIN_USERNAME || 'admin',
  ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || 'ClipForceAdmin!2026',
  ADMIN_API_KEY: process.env.ADMIN_API_KEY || 'cf_admin_change_this_secret_key_2026',
  JWT_SECRET: process.env.JWT_SECRET || '',
  TOKEN_TTL_SECONDS: Number.parseInt(process.env.TOKEN_TTL_SECONDS || String(60 * 60 * 24 * 7), 10),
  OFFLINE_GRACE_HOURS: Number.parseInt(process.env.OFFLINE_GRACE_HOURS || '24', 10),
};

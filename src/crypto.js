'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const config = require('./config');

const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

let cachedKeys = null;
let cachedJwtSecret = null;

function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

/**
 * Ensures an ECDSA P-256 (prime256v1) signing keypair exists.
 * Android API 26+ verifies ASN.1 DER SHA256withECDSA natively with X.509 SPKI public keys.
 */
function ensureSigningKeys(customDataDir) {
  if (cachedKeys && !customDataDir) return cachedKeys;

  const dataDir = customDataDir || config.DATA_DIR;
  const privPath = customDataDir
    ? path.join(customDataDir, 'signing_private.pem')
    : config.SIGNING_PRIVATE_KEY_PATH;
  const pubB64Path = customDataDir
    ? path.join(customDataDir, 'signing_public.b64')
    : config.SIGNING_PUBLIC_KEY_B64_PATH;

  ensureDir(dataDir);

  let privateKey;
  if (!customDataDir && config.SIGNING_PRIVATE_KEY_PEM) {
    const normalizedPem = config.SIGNING_PRIVATE_KEY_PEM.replace(/\\n/g, '\n');
    privateKey = crypto.createPrivateKey(normalizedPem);
  } else if (fs.existsSync(privPath)) {
    privateKey = crypto.createPrivateKey(fs.readFileSync(privPath, 'utf8'));
  } else {
    const pair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    privateKey = pair.privateKey;
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    fs.writeFileSync(privPath, privPem, { mode: 0o600 });
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeySpkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeySpkiBase64 = publicKeySpkiDer.toString('base64');
  fs.writeFileSync(pubB64Path, publicKeySpkiBase64 + '\n', 'utf8');

  const keys = { privateKey, publicKey, publicKeySpkiBase64 };
  if (!customDataDir) cachedKeys = keys;
  return keys;
}

function getJwtSecret(customDataDir) {
  if (!customDataDir && cachedJwtSecret) return cachedJwtSecret;
  if (!customDataDir && config.JWT_SECRET) {
    cachedJwtSecret = config.JWT_SECRET;
    return cachedJwtSecret;
  }
  const dataDir = customDataDir || config.DATA_DIR;
  ensureDir(dataDir);
  const secretPath = path.join(dataDir, 'jwt_secret.key');
  let secret;
  if (fs.existsSync(secretPath)) {
    secret = fs.readFileSync(secretPath, 'utf8').trim();
  } else {
    secret = crypto.randomBytes(48).toString('hex');
    fs.writeFileSync(secretPath, secret + '\n', { mode: 0o600 });
  }
  if (!customDataDir) cachedJwtSecret = secret;
  return secret;
}

function signLeasePayload(leaseObject, customDataDir) {
  const { privateKey } = ensureSigningKeys(customDataDir);
  const payload = JSON.stringify(leaseObject);
  const sig = crypto.sign('sha256', Buffer.from(payload, 'utf8'), privateKey);
  return {
    leasePayload: payload,
    signature: sig.toString('base64'),
  };
}

function verifyLeasePayload(leasePayload, signatureBase64, publicKeySpkiBase64) {
  const pubKey = crypto.createPublicKey({
    key: Buffer.from(publicKeySpkiBase64, 'base64'),
    format: 'der',
    type: 'spki',
  });
  return crypto.verify(
    'sha256',
    Buffer.from(leasePayload, 'utf8'),
    pubKey,
    Buffer.from(signatureBase64, 'base64')
  );
}

function generateLicenseKey(prefix = 'CLIP') {
  const cleanPrefix = String(prefix || 'CLIP')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 6) || 'CLIP';

  const randomSegment = (len) => {
    const bytes = crypto.randomBytes(len);
    let out = '';
    for (let i = 0; i < len; i++) {
      out += KEY_ALPHABET[bytes[i] % KEY_ALPHABET.length];
    }
    return out;
  };
  return `${cleanPrefix}-${randomSegment(4)}-${randomSegment(4)}-${randomSegment(4)}`;
}

function hashPassword(password, saltHex) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derivedHex = crypto.scryptSync(String(password), salt, 64).toString('hex');
  const a = Buffer.from(expectedHex, 'hex');
  const b = Buffer.from(derivedHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function safeEqualString(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function createAdminToken(username, customDataDir) {
  const secret = getJwtSecret(customDataDir);
  const nowSec = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({
      sub: username,
      role: 'admin',
      iat: nowSec,
      exp: nowSec + config.TOKEN_TTL_SECONDS,
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyAdminToken(token, customDataDir) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const secret = getJwtSecret(customDataDir);
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url');
  if (!safeEqualString(sig, expectedSig)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin') return null;
    if (typeof payload.exp !== 'number' || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

module.exports = {
  ensureSigningKeys,
  signLeasePayload,
  verifyLeasePayload,
  generateLicenseKey,
  hashPassword,
  verifyPassword,
  safeEqualString,
  createAdminToken,
  verifyAdminToken,
};

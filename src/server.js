'use strict';

const http = require('node:http');
const { URL } = require('node:url');
const config = require('./config');
const { LicenseDatabase } = require('./db');
const {
  ensureSigningKeys,
  createAdminToken,
  verifyAdminToken,
  safeEqualString,
} = require('./crypto');

const MAX_BODY_BYTES = 1024 * 256; // 256 KB

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Admin-Key',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400 }));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function createRateLimiter(maxPerMinute = 180) {
  const buckets = new Map();
  return (ip) => {
    const now = Date.now();
    const entry = buckets.get(ip);
    if (!entry || now > entry.resetAt) {
      buckets.set(ip, { count: 1, resetAt: now + 60_000 });
      return true;
    }
    entry.count += 1;
    return entry.count <= maxPerMinute;
  };
}

function createLicenseServer(options = {}) {
  const dataDir = options.dataDir || config.DATA_DIR;
  const dbPath = options.dbPath || config.DB_PATH;
  const adminApiKey = options.adminApiKey !== undefined ? options.adminApiKey : config.ADMIN_API_KEY;
  const graceHours = options.graceHours || config.OFFLINE_GRACE_HOURS;

  const signingKeys = ensureSigningKeys(dataDir);
  const store = new LicenseDatabase(dbPath, dataDir, graceHours);
  const checkRateLimit = createRateLimiter(options.rateLimitPerMin || 300);

  function authenticateAdminRequest(req) {
    const apiKeyHeader = req.headers['x-admin-key'];
    if (apiKeyHeader && adminApiKey && safeEqualString(apiKeyHeader, adminApiKey)) {
      return { username: 'api-key-admin' };
    }
    const authHeader = String(req.headers.authorization || '');
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      const token = authHeader.slice(7).trim();
      const payload = verifyAdminToken(token, dataDir);
      if (payload) {
        return { username: payload.sub };
      }
    }
    return null;
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Admin-Key',
        });
        return res.end();
      }

      const clientIp = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown')
        .split(',')[0]
        .trim();
      if (!checkRateLimit(clientIp)) {
        return sendJson(res, 429, {
          ok: false,
          code: 'RATE_LIMITED',
          message: 'Too many requests. Please wait a moment and try again.',
        });
      }

      const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';
      const method = req.method.toUpperCase();

      // Root & Health
      if (method === 'GET' && (pathname === '/' || pathname === '/api/health')) {
        return sendJson(res, 200, {
          ok: true,
          service: 'ClipForce License Server',
          version: '1.0.0',
          serverTime: new Date().toISOString(),
          publicKeySpkiBase64: signingKeys.publicKeySpkiBase64,
        });
      }

      // ---------- Public Client Endpoints ----------
      if (method === 'POST' && pathname === '/api/license/activate') {
        const body = await readJsonBody(req);
        const result = store.activateDevice(body);
        return sendJson(res, result.status, result);
      }

      if (method === 'POST' && pathname === '/api/license/verify') {
        const body = await readJsonBody(req);
        const result = store.verifyDevice(body);
        return sendJson(res, result.status, result);
      }

      if (method === 'POST' && pathname === '/api/license/deactivate') {
        const body = await readJsonBody(req);
        const result = store.deactivateClientDevice(body);
        return sendJson(res, result.status, result);
      }

      // ---------- Admin Login ----------
      if (method === 'POST' && pathname === '/api/admin/login') {
        const body = await readJsonBody(req);
        // Support either username+password OR apiKey login
        if (body.apiKey && adminApiKey && safeEqualString(body.apiKey, adminApiKey)) {
          const token = createAdminToken('admin', dataDir);
          store.logAudit('ADMIN_LOGIN', '', '', 'admin', 'API key login');
          return sendJson(res, 200, {
            ok: true,
            token,
            username: 'admin',
            serverTime: new Date().toISOString(),
            publicKeySpkiBase64: signingKeys.publicKeySpkiBase64,
          });
        }
        const user = store.authenticateAdmin(body.username, body.password);
        if (!user) {
          store.logAudit('ADMIN_LOGIN_FAILED', '', '', String(body.username || ''), `Failed login from ${clientIp}`);
          return sendJson(res, 401, {
            ok: false,
            code: 'INVALID_CREDENTIALS',
            message: 'Invalid admin username or password.',
          });
        }
        const token = createAdminToken(user.username, dataDir);
        store.logAudit('ADMIN_LOGIN', '', '', user.username, 'Password login');
        return sendJson(res, 200, {
          ok: true,
          token,
          username: user.username,
          serverTime: new Date().toISOString(),
          publicKeySpkiBase64: signingKeys.publicKeySpkiBase64,
        });
      }

      // ---------- Protected Admin Endpoints ----------
      if (pathname.startsWith('/api/admin/')) {
        const admin = authenticateAdminRequest(req);
        if (!admin) {
          return sendJson(res, 401, {
            ok: false,
            code: 'UNAUTHORIZED',
            message: 'Admin authentication required.',
          });
        }

        if (method === 'GET' && pathname === '/api/admin/stats') {
          return sendJson(res, 200, { ok: true, stats: store.getStats() });
        }

        if (method === 'GET' && pathname === '/api/admin/audit') {
          const limit = parsedUrl.searchParams.get('limit') || '100';
          return sendJson(res, 200, { ok: true, logs: store.getAuditLogs(limit) });
        }

        if (method === 'GET' && pathname === '/api/admin/licenses') {
          const status = parsedUrl.searchParams.get('status') || '';
          const search = parsedUrl.searchParams.get('search') || '';
          return sendJson(res, 200, {
            ok: true,
            licenses: store.listLicenses({ status, search }),
            stats: store.getStats(),
          });
        }

        if (method === 'POST' && pathname === '/api/admin/licenses') {
          const body = await readJsonBody(req);
          const result = store.createLicenses({ ...body, actor: admin.username });
          return sendJson(res, result.status, result);
        }

        // /api/admin/licenses/:id
        let m = pathname.match(/^\/api\/admin\/licenses\/(\d+)$/);
        if (m) {
          const id = Number(m[1]);
          if (method === 'GET') {
            const lic = store.getLicenseById(id);
            if (!lic) return sendJson(res, 404, { ok: false, message: 'License not found.' });
            return sendJson(res, 200, { ok: true, license: lic });
          }
          if (method === 'PATCH') {
            const body = await readJsonBody(req);
            const result = store.updateLicense(id, body, admin.username);
            return sendJson(res, result.status, result);
          }
          if (method === 'DELETE') {
            const result = store.deleteLicense(id, admin.username);
            return sendJson(res, result.status, result);
          }
        }

        // /api/admin/licenses/:id/revoke
        m = pathname.match(/^\/api\/admin\/licenses\/(\d+)\/revoke$/);
        if (m && method === 'POST') {
          const body = await readJsonBody(req);
          const result = store.revokeLicense(Number(m[1]), admin.username, body.reason || '');
          return sendJson(res, result.status, result);
        }

        // /api/admin/licenses/:id/activate
        m = pathname.match(/^\/api\/admin\/licenses\/(\d+)\/activate$/);
        if (m && method === 'POST') {
          const result = store.reactivateLicense(Number(m[1]), admin.username);
          return sendJson(res, result.status, result);
        }

        // /api/admin/licenses/:id/devices/reset
        m = pathname.match(/^\/api\/admin\/licenses\/(\d+)\/devices\/reset$/);
        if (m && method === 'POST') {
          const result = store.resetLicenseDevices(Number(m[1]), admin.username);
          return sendJson(res, result.status, result);
        }

        // /api/admin/licenses/:id/devices/:deviceRowId
        m = pathname.match(/^\/api\/admin\/licenses\/(\d+)\/devices\/(\d+)$/);
        if (m && method === 'DELETE') {
          const result = store.deactivateDeviceByAdmin(Number(m[1]), Number(m[2]), admin.username);
          return sendJson(res, result.status, result);
        }
      }

      return sendJson(res, 404, { ok: false, code: 'NOT_FOUND', message: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = err.statusCode || 500;
      if (code >= 500) {
        console.error('[ClipForce License Server] Error:', err);
      }
      return sendJson(res, code, {
        ok: false,
        code: code === 400 ? 'BAD_REQUEST' : 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
      });
    }
  });

  return { server, store, signingKeys };
}

if (require.main === module) {
  const { server, signingKeys } = createLicenseServer();
  server.listen(config.PORT, config.HOST, () => {
    console.log(`ClipForce License Server listening on http://${config.HOST}:${config.PORT}`);
    console.log(`SQLite DB: ${config.DB_PATH}`);
    console.log(`Admin username: ${config.ADMIN_USERNAME}`);
    console.log(`ECDSA P-256 Public Key (SPKI Base64):`);
    console.log(signingKeys.publicKeySpkiBase64);
  });
}

module.exports = { createLicenseServer };

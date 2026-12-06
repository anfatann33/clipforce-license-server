'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');
const {
  generateLicenseKey,
  hashPassword,
  verifyPassword,
  signLeasePayload,
} = require('./crypto');

function nowIso() {
  return new Date().toISOString();
}

function normalizeKey(raw) {
  return String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
}

function isExpired(expiresAtIso, referenceMs = Date.now()) {
  if (!expiresAtIso) return false;
  const expMs = Date.parse(expiresAtIso);
  if (Number.isNaN(expMs)) return false;
  return referenceMs >= expMs;
}

class LicenseDatabase {
  constructor(dbPath = config.DB_PATH, dataDir = config.DATA_DIR, graceHours = config.OFFLINE_GRACE_HOURS) {
    this.dbPath = dbPath;
    this.dataDir = dataDir;
    this.graceHours = graceHours;

    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }

    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
    this.seedDefaultAdmin();
  }

  close() {
    this.db.close();
  }

  initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS admin_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS licenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        license_key TEXT NOT NULL UNIQUE,
        customer_name TEXT NOT NULL DEFAULT '',
        customer_email TEXT NOT NULL DEFAULT '',
        plan TEXT NOT NULL DEFAULT 'Pro',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
        max_devices INTEGER NOT NULL DEFAULT 1 CHECK (max_devices >= 1),
        expires_at TEXT NULL,
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        revoked_at TEXT NULL
      );

      CREATE TABLE IF NOT EXISTS license_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        license_id INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        device_name TEXT NOT NULL DEFAULT 'Android Device',
        os_version TEXT NOT NULL DEFAULT '',
        app_version TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deactivated')),
        activated_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        UNIQUE(license_id, device_id),
        FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        license_key TEXT NOT NULL DEFAULT '',
        device_id TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT 'system',
        details TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_licenses_key ON licenses(license_key);
      CREATE INDEX IF NOT EXISTS idx_devices_license ON license_devices(license_id);
      CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
    `);
  }

  seedDefaultAdmin() {
    const existing = this.db
      .prepare('SELECT id FROM admin_users WHERE username = ?')
      .get(config.ADMIN_USERNAME);
    if (!existing) {
      const hash = hashPassword(config.ADMIN_PASSWORD);
      this.db
        .prepare('INSERT INTO admin_users (username, password_hash, created_at) VALUES (?, ?, ?)')
        .run(config.ADMIN_USERNAME, hash, nowIso());
    }
  }

  authenticateAdmin(username, password) {
    const user = this.db
      .prepare('SELECT id, username, password_hash FROM admin_users WHERE username = ?')
      .get(String(username || '').trim());
    if (!user) return null;
    if (!verifyPassword(password, user.password_hash)) return null;
    return { id: user.id, username: user.username };
  }

  logAudit(eventType, licenseKey = '', deviceId = '', actor = 'system', details = '') {
    this.db
      .prepare(
        'INSERT INTO audit_logs (event_type, license_key, device_id, actor, details, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(eventType, licenseKey || '', deviceId || '', actor || 'system', details || '', nowIso());
  }

  hydrateLicense(row) {
    if (!row) return null;
    const devices = this.db
      .prepare(
        `SELECT id, license_id, device_id, device_name, os_version, app_version, status, activated_at, last_seen_at
         FROM license_devices
         WHERE license_id = ?
         ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, last_seen_at DESC`
      )
      .all(row.id);

    const activeDevices = devices.filter((d) => d.status === 'active').length;
    const expired = isExpired(row.expires_at);
    const effectiveStatus =
      row.status === 'revoked'
        ? 'revoked'
        : row.status === 'suspended'
        ? 'suspended'
        : expired
        ? 'expired'
        : 'active';

    return {
      id: row.id,
      licenseKey: row.license_key,
      customerName: row.customer_name,
      customerEmail: row.customer_email,
      plan: row.plan,
      status: row.status,
      effectiveStatus,
      isExpired: expired,
      maxDevices: row.max_devices,
      activeDevices,
      expiresAt: row.expires_at,
      notes: row.notes,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      revokedAt: row.revoked_at,
      devices: devices.map((d) => ({
        id: d.id,
        deviceId: d.device_id,
        deviceName: d.device_name,
        osVersion: d.os_version,
        appVersion: d.app_version,
        status: d.status,
        activatedAt: d.activated_at,
        lastSeenAt: d.last_seen_at,
      })),
    };
  }

  buildSignedLease(licenseRow, deviceId, activeDevicesCount) {
    const serverMs = Date.now();
    const graceMs = serverMs + this.graceHours * 60 * 60 * 1000;
    const expMs = licenseRow.expires_at ? Date.parse(licenseRow.expires_at) : null;
    // Offline grace can never extend past the actual license expiration date.
    const effectiveGraceMs = expMs && !Number.isNaN(expMs) ? Math.min(graceMs, expMs) : graceMs;

    const lease = {
      version: 1,
      licenseKey: licenseRow.license_key,
      deviceId,
      customerName: licenseRow.customer_name,
      plan: licenseRow.plan,
      status: 'active',
      maxDevices: licenseRow.max_devices,
      activeDevices: activeDevicesCount,
      expiresAt: licenseRow.expires_at || null,
      serverTime: new Date(serverMs).toISOString(),
      graceUntil: new Date(effectiveGraceMs).toISOString(),
    };

    const { leasePayload, signature } = signLeasePayload(lease, this.dataDir);
    return { lease, leasePayload, signature };
  }

  // ---------- Client License Flows ----------

  activateDevice({ licenseKey, deviceId, deviceName, osVersion, appVersion }) {
    const key = normalizeKey(licenseKey);
    const devId = String(deviceId || '').trim();
    if (!key) {
      return { ok: false, status: 400, code: 'INVALID_KEY_FORMAT', message: 'Please enter a valid license key.' };
    }
    if (!devId) {
      return { ok: false, status: 400, code: 'INVALID_DEVICE_ID', message: 'Device identifier is required.' };
    }

    const row = this.db.prepare('SELECT * FROM licenses WHERE license_key = ?').get(key);
    if (!row) {
      this.logAudit('ACTIVATE_FAILED', key, devId, 'client', 'License key not found');
      return { ok: false, status: 404, code: 'LICENSE_NOT_FOUND', message: 'License key not found. Please check the key and try again.' };
    }
    if (row.status === 'revoked') {
      this.logAudit('ACTIVATE_FAILED', key, devId, 'client', 'License revoked');
      return { ok: false, status: 403, code: 'LICENSE_REVOKED', message: 'This license has been revoked by the administrator.' };
    }
    if (row.status === 'suspended') {
      this.logAudit('ACTIVATE_FAILED', key, devId, 'client', 'License suspended');
      return { ok: false, status: 403, code: 'LICENSE_SUSPENDED', message: 'This license is currently suspended. Please contact support.' };
    }
    if (isExpired(row.expires_at)) {
      this.logAudit('ACTIVATE_FAILED', key, devId, 'client', `License expired at ${row.expires_at}`);
      return {
        ok: false,
        status: 403,
        code: 'LICENSE_EXPIRED',
        message: `This license expired on ${row.expires_at.slice(0, 10)}. Please renew your license.`,
      };
    }

    const now = nowIso();
    const existingDevice = this.db
      .prepare('SELECT * FROM license_devices WHERE license_id = ? AND device_id = ?')
      .get(row.id, devId);

    const activeCountRow = this.db
      .prepare("SELECT COUNT(*) as cnt FROM license_devices WHERE license_id = ? AND status = 'active'")
      .get(row.id);
    let activeCount = Number(activeCountRow.cnt || 0);

    if (existingDevice && existingDevice.status === 'active') {
      // Idempotent re-activation on the same device: update metadata without consuming another slot.
      this.db
        .prepare(
          `UPDATE license_devices
           SET device_name = ?, os_version = ?, app_version = ?, last_seen_at = ?
           WHERE id = ?`
        )
        .run(
          deviceName || existingDevice.device_name,
          osVersion || existingDevice.os_version,
          appVersion || existingDevice.app_version,
          now,
          existingDevice.id
        );
      this.logAudit('DEVICE_REACTIVATED', key, devId, 'client', `Re-activated ${deviceName || devId}`);
    } else {
      if (activeCount >= row.max_devices) {
        this.logAudit(
          'DEVICE_LIMIT_EXCEEDED',
          key,
          devId,
          'client',
          `Active ${activeCount}/${row.max_devices} devices`
        );
        return {
          ok: false,
          status: 403,
          code: 'DEVICE_LIMIT_EXCEEDED',
          message: `Device limit reached (${activeCount}/${row.max_devices} active devices). Deactivate an existing device or contact the administrator.`,
          maxDevices: row.max_devices,
          activeDevices: activeCount,
        };
      }

      if (existingDevice) {
        this.db
          .prepare(
            `UPDATE license_devices
             SET status = 'active', device_name = ?, os_version = ?, app_version = ?, activated_at = ?, last_seen_at = ?
             WHERE id = ?`
          )
          .run(
            deviceName || existingDevice.device_name,
            osVersion || existingDevice.os_version,
            appVersion || existingDevice.app_version,
            now,
            now,
            existingDevice.id
          );
      } else {
        this.db
          .prepare(
            `INSERT INTO license_devices (license_id, device_id, device_name, os_version, app_version, status, activated_at, last_seen_at)
             VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`
          )
          .run(row.id, devId, deviceName || 'Android Device', osVersion || '', appVersion || '', now, now);
      }
      activeCount += 1;
      this.logAudit('DEVICE_ACTIVATED', key, devId, 'client', `Activated ${deviceName || devId} (${activeCount}/${row.max_devices})`);
    }

    const signed = this.buildSignedLease(row, devId, activeCount);
    return {
      ok: true,
      status: 200,
      valid: true,
      code: 'ACTIVATED',
      message: 'License activated successfully.',
      ...signed,
    };
  }

  verifyDevice({ licenseKey, deviceId, appVersion }) {
    const key = normalizeKey(licenseKey);
    const devId = String(deviceId || '').trim();
    if (!key || !devId) {
      return { ok: false, status: 400, valid: false, code: 'INVALID_REQUEST', message: 'License key and device ID are required.' };
    }

    const row = this.db.prepare('SELECT * FROM licenses WHERE license_key = ?').get(key);
    if (!row) {
      return { ok: false, status: 403, valid: false, code: 'LICENSE_NOT_FOUND', message: 'License no longer exists. Please enter a valid license key.' };
    }
    if (row.status === 'revoked') {
      this.logAudit('VERIFY_BLOCKED_REVOKED', key, devId, 'client', 'Blocked revoked license on verify');
      return { ok: false, status: 403, valid: false, code: 'LICENSE_REVOKED', message: 'Your license has been revoked by the administrator.' };
    }
    if (row.status === 'suspended') {
      this.logAudit('VERIFY_BLOCKED_SUSPENDED', key, devId, 'client', 'Blocked suspended license on verify');
      return { ok: false, status: 403, valid: false, code: 'LICENSE_SUSPENDED', message: 'Your license has been suspended by the administrator.' };
    }
    if (isExpired(row.expires_at)) {
      this.logAudit('VERIFY_BLOCKED_EXPIRED', key, devId, 'client', `Expired at ${row.expires_at}`);
      return {
        ok: false,
        status: 403,
        valid: false,
        code: 'LICENSE_EXPIRED',
        message: `Your license expired on ${row.expires_at.slice(0, 10)}. Please renew to continue using ClipForce.`,
      };
    }

    const dev = this.db
      .prepare('SELECT * FROM license_devices WHERE license_id = ? AND device_id = ?')
      .get(row.id, devId);
    if (!dev || dev.status !== 'active') {
      this.logAudit('VERIFY_BLOCKED_DEVICE', key, devId, 'client', 'Device not active on license');
      return {
        ok: false,
        status: 403,
        valid: false,
        code: 'DEVICE_DEACTIVATED',
        message: 'This device was deactivated or removed from the license. Please re-activate with a valid license.',
      };
    }

    const now = nowIso();
    this.db
      .prepare("UPDATE license_devices SET last_seen_at = ?, app_version = COALESCE(NULLIF(?, ''), app_version) WHERE id = ?")
      .run(now, appVersion || '', dev.id);

    const activeCount = Number(
      this.db
        .prepare("SELECT COUNT(*) as cnt FROM license_devices WHERE license_id = ? AND status = 'active'")
        .get(row.id).cnt || 0
    );

    const signed = this.buildSignedLease(row, devId, activeCount);
    return {
      ok: true,
      status: 200,
      valid: true,
      code: 'VALID',
      message: 'License is active and valid.',
      ...signed,
    };
  }

  deactivateClientDevice({ licenseKey, deviceId }) {
    const key = normalizeKey(licenseKey);
    const devId = String(deviceId || '').trim();
    const row = this.db.prepare('SELECT * FROM licenses WHERE license_key = ?').get(key);
    if (!row) {
      return { ok: false, status: 404, code: 'LICENSE_NOT_FOUND', message: 'License key not found.' };
    }
    const dev = this.db
      .prepare('SELECT * FROM license_devices WHERE license_id = ? AND device_id = ?')
      .get(row.id, devId);
    if (!dev) {
      return { ok: false, status: 404, code: 'DEVICE_NOT_FOUND', message: 'Device is not bound to this license.' };
    }
    this.db
      .prepare("UPDATE license_devices SET status = 'deactivated', last_seen_at = ? WHERE id = ?")
      .run(nowIso(), dev.id);
    this.logAudit('DEVICE_SELF_DEACTIVATED', key, devId, 'client', 'Device deactivated from ClipForce');
    return { ok: true, status: 200, message: 'Device deactivated successfully.' };
  }

  // ---------- Admin License Management ----------

  createLicenses({
    customerName = '',
    customerEmail = '',
    plan = 'Pro',
    maxDevices = 1,
    expiresAt = null,
    durationDays = null,
    notes = '',
    quantity = 1,
    customKey = '',
    actor = 'admin',
  }) {
    const count = Math.max(1, Math.min(50, Number.parseInt(quantity || 1, 10) || 1));
    const maxDev = Math.max(1, Math.min(100, Number.parseInt(maxDevices || 1, 10) || 1));

    let finalExpiresAt = null;
    if (expiresAt !== undefined && expiresAt !== null && String(expiresAt).trim() !== '') {
      const parsed = Date.parse(expiresAt);
      if (Number.isNaN(parsed)) {
        return { ok: false, status: 400, message: 'Invalid expiresAt ISO date format.' };
      }
      finalExpiresAt = new Date(parsed).toISOString();
    } else if (durationDays !== undefined && durationDays !== null && String(durationDays).trim() !== '') {
      const days = Number(durationDays);
      if (!Number.isFinite(days) || days <= 0) {
        return { ok: false, status: 400, message: 'durationDays must be a positive number.' };
      }
      finalExpiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
    }

    const created = [];
    const now = nowIso();
    const insertStmt = this.db.prepare(
      `INSERT INTO licenses (license_key, customer_name, customer_email, plan, status, max_devices, expires_at, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)`
    );

    for (let i = 0; i < count; i++) {
      const key = count === 1 && customKey ? normalizeKey(customKey) : generateLicenseKey('CLIP');
      try {
        const res = insertStmt.run(
          key,
          String(customerName || '').trim(),
          String(customerEmail || '').trim(),
          String(plan || 'Pro').trim() || 'Pro',
          maxDev,
          finalExpiresAt,
          String(notes || '').trim(),
          now,
          now
        );
        const row = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(res.lastInsertRowid);
        this.logAudit(
          'LICENSE_CREATED',
          key,
          '',
          actor,
          `Plan=${row.plan}, maxDevices=${maxDev}, expiresAt=${finalExpiresAt || 'Lifetime'}`
        );
        created.push(this.hydrateLicense(row));
      } catch (err) {
        if (String(err.message || '').includes('UNIQUE')) {
          return { ok: false, status: 409, message: `License key ${key} already exists.` };
        }
        throw err;
      }
    }

    return { ok: true, status: 201, licenses: created, license: created[0] };
  }

  listLicenses({ status = '', search = '' } = {}) {
    const rows = this.db.prepare('SELECT * FROM licenses ORDER BY created_at DESC, id DESC').all();
    let list = rows.map((r) => this.hydrateLicense(r));

    const filterStatus = String(status || '').trim().toLowerCase();
    if (filterStatus && filterStatus !== 'all') {
      list = list.filter((l) => l.effectiveStatus === filterStatus);
    }

    const q = String(search || '').trim().toLowerCase();
    if (q) {
      list = list.filter(
        (l) =>
          l.licenseKey.toLowerCase().includes(q) ||
          l.customerName.toLowerCase().includes(q) ||
          l.customerEmail.toLowerCase().includes(q) ||
          l.plan.toLowerCase().includes(q) ||
          l.notes.toLowerCase().includes(q)
      );
    }
    return list;
  }

  getLicenseById(id) {
    const row = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(id));
    return this.hydrateLicense(row);
  }

  updateLicense(id, patch, actor = 'admin') {
    const existing = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(id));
    if (!existing) return { ok: false, status: 404, message: 'License not found.' };

    const customerName = patch.customerName !== undefined ? String(patch.customerName).trim() : existing.customer_name;
    const customerEmail = patch.customerEmail !== undefined ? String(patch.customerEmail).trim() : existing.customer_email;
    const plan = patch.plan !== undefined ? String(patch.plan).trim() || existing.plan : existing.plan;
    const notes = patch.notes !== undefined ? String(patch.notes).trim() : existing.notes;
    const maxDevices =
      patch.maxDevices !== undefined
        ? Math.max(1, Math.min(100, Number.parseInt(patch.maxDevices, 10) || existing.max_devices))
        : existing.max_devices;

    let expiresAt = existing.expires_at;
    if (patch.expiresAt !== undefined) {
      if (patch.expiresAt === null || String(patch.expiresAt).trim() === '') {
        expiresAt = null;
      } else {
        const parsed = Date.parse(patch.expiresAt);
        if (Number.isNaN(parsed)) {
          return { ok: false, status: 400, message: 'Invalid expiresAt date format.' };
        }
        expiresAt = new Date(parsed).toISOString();
      }
    }

    let status = existing.status;
    let revokedAt = existing.revoked_at;
    if (patch.status !== undefined) {
      const s = String(patch.status).toLowerCase();
      if (!['active', 'suspended', 'revoked'].includes(s)) {
        return { ok: false, status: 400, message: 'Invalid status. Must be active, suspended, or revoked.' };
      }
      status = s;
      if (s === 'revoked') revokedAt = nowIso();
      if (s === 'active') revokedAt = null;
    }

    const now = nowIso();
    this.db
      .prepare(
        `UPDATE licenses
         SET customer_name = ?, customer_email = ?, plan = ?, max_devices = ?, expires_at = ?, notes = ?, status = ?, revoked_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(customerName, customerEmail, plan, maxDevices, expiresAt, notes, status, revokedAt, now, existing.id);

    this.logAudit(
      'LICENSE_UPDATED',
      existing.license_key,
      '',
      actor,
      `status=${status}, maxDevices=${maxDevices}, expiresAt=${expiresAt || 'Lifetime'}`
    );

    const updated = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(existing.id);
    return { ok: true, status: 200, license: this.hydrateLicense(updated) };
  }

  revokeLicense(id, actor = 'admin', reason = '') {
    const existing = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(id));
    if (!existing) return { ok: false, status: 404, message: 'License not found.' };

    const now = nowIso();
    this.db
      .prepare("UPDATE licenses SET status = 'revoked', revoked_at = ?, updated_at = ? WHERE id = ?")
      .run(now, now, existing.id);
    this.db
      .prepare("UPDATE license_devices SET status = 'deactivated', last_seen_at = ? WHERE license_id = ?")
      .run(now, existing.id);

    this.logAudit('LICENSE_REVOKED', existing.license_key, '', actor, reason || 'Revoked by administrator');
    const updated = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(existing.id);
    return { ok: true, status: 200, license: this.hydrateLicense(updated) };
  }

  reactivateLicense(id, actor = 'admin') {
    const existing = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(id));
    if (!existing) return { ok: false, status: 404, message: 'License not found.' };

    const now = nowIso();
    this.db
      .prepare("UPDATE licenses SET status = 'active', revoked_at = NULL, updated_at = ? WHERE id = ?")
      .run(now, existing.id);

    this.logAudit('LICENSE_ACTIVATED', existing.license_key, '', actor, 'Re-activated by administrator');
    const updated = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(existing.id);
    return { ok: true, status: 200, license: this.hydrateLicense(updated) };
  }

  deleteLicense(id, actor = 'admin') {
    const existing = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(id));
    if (!existing) return { ok: false, status: 404, message: 'License not found.' };
    this.db.prepare('DELETE FROM licenses WHERE id = ?').run(existing.id);
    this.logAudit('LICENSE_DELETED', existing.license_key, '', actor, 'Deleted by administrator');
    return { ok: true, status: 200, message: 'License deleted.' };
  }

  deactivateDeviceByAdmin(licenseId, deviceRowId, actor = 'admin') {
    const lic = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(licenseId));
    if (!lic) return { ok: false, status: 404, message: 'License not found.' };

    const dev = this.db
      .prepare('SELECT * FROM license_devices WHERE id = ? AND license_id = ?')
      .get(Number(deviceRowId), lic.id);
    if (!dev) return { ok: false, status: 404, message: 'Device not found on this license.' };

    this.db
      .prepare("UPDATE license_devices SET status = 'deactivated', last_seen_at = ? WHERE id = ?")
      .run(nowIso(), dev.id);
    this.logAudit('DEVICE_REMOVED_BY_ADMIN', lic.license_key, dev.device_id, actor, `Removed ${dev.device_name}`);
    return { ok: true, status: 200, license: this.hydrateLicense(lic) };
  }

  resetLicenseDevices(licenseId, actor = 'admin') {
    const lic = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(Number(licenseId));
    if (!lic) return { ok: false, status: 404, message: 'License not found.' };

    this.db
      .prepare("UPDATE license_devices SET status = 'deactivated', last_seen_at = ? WHERE license_id = ?")
      .run(nowIso(), lic.id);
    this.logAudit('DEVICES_RESET', lic.license_key, '', actor, 'All devices deactivated by administrator');
    return { ok: true, status: 200, license: this.hydrateLicense(lic) };
  }

  getStats() {
    const all = this.listLicenses();
    const active = all.filter((l) => l.effectiveStatus === 'active').length;
    const expired = all.filter((l) => l.effectiveStatus === 'expired').length;
    const revoked = all.filter((l) => l.effectiveStatus === 'revoked').length;
    const suspended = all.filter((l) => l.effectiveStatus === 'suspended').length;
    const activeDevices = all.reduce((sum, l) => sum + l.activeDevices, 0);
    return {
      totalLicenses: all.length,
      activeLicenses: active,
      expiredLicenses: expired,
      revokedLicenses: revoked,
      suspendedLicenses: suspended,
      activeDevices,
      serverTime: nowIso(),
    };
  }

  getAuditLogs(limit = 100) {
    const lim = Math.max(1, Math.min(500, Number.parseInt(limit || 100, 10) || 100));
    return this.db
      .prepare(
        `SELECT id, event_type, license_key, device_id, actor, details, created_at
         FROM audit_logs
         ORDER BY id DESC
         LIMIT ?`
      )
      .all(lim)
      .map((r) => ({
        id: r.id,
        eventType: r.event_type,
        licenseKey: r.license_key,
        deviceId: r.device_id,
        actor: r.actor,
        details: r.details,
        createdAt: r.created_at,
      }));
  }
}

module.exports = { LicenseDatabase, normalizeKey, isExpired };

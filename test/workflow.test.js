'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createLicenseServer } = require('../src/server');
const { verifyLeasePayload } = require('../src/crypto');

async function reqJson(baseUrl, method, urlPath, body, headers = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  return { status: res.status, data };
}

async function runTests() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clipforce-lic-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');
  const { server, store, signingKeys } = createLicenseServer({
    dataDir: tmpDir,
    dbPath,
    adminApiKey: 'test-admin-key',
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    console.log('1. Testing health endpoint & public key...');
    const health = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    assert.equal(health.data.publicKeySpkiBase64, signingKeys.publicKeySpkiBase64);

    console.log('2. Testing admin auth enforcement & login...');
    const unauth = await reqJson(baseUrl, 'GET', '/api/admin/licenses');
    assert.equal(unauth.status, 401);

    const badLogin = await reqJson(baseUrl, 'POST', '/api/admin/login', {
      username: 'admin',
      password: 'wrong-password',
    });
    assert.equal(badLogin.status, 401);

    const login = await reqJson(baseUrl, 'POST', '/api/admin/login', {
      username: 'admin',
      password: process.env.ADMIN_PASSWORD || 'ClipForceAdmin!2026',
    });
    assert.equal(login.status, 200);
    assert.ok(login.data.token);
    const adminHeaders = { Authorization: `Bearer ${login.data.token}` };

    console.log('3. Testing license generation (1-device, 30 days)...');
    const createRes = await reqJson(
      baseUrl,
      'POST',
      '/api/admin/licenses',
      {
        customerName: 'Sokha Test',
        customerEmail: 'sokha@example.com',
        plan: 'Pro',
        maxDevices: 1,
        durationDays: 30,
        notes: 'Initial customer test',
      },
      adminHeaders
    );
    assert.equal(createRes.status, 201);
    const license = createRes.data.license;
    assert.match(license.licenseKey, /^CLIP-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(license.effectiveStatus, 'active');

    console.log('4. Testing first-launch activation & ECDSA signature...');
    const act1 = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-1',
      deviceName: 'Samsung Galaxy S24',
      osVersion: 'Android 14',
      appVersion: '1.0.1',
    });
    assert.equal(act1.status, 200);
    assert.equal(act1.data.valid, true);
    assert.ok(act1.data.leasePayload);
    assert.ok(act1.data.signature);
    assert.equal(
      verifyLeasePayload(act1.data.leasePayload, act1.data.signature, signingKeys.publicKeySpkiBase64),
      true,
      'ECDSA signature must verify cleanly'
    );

    console.log('5. Testing app reopen verification & idempotent re-activation...');
    const ver1 = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-1',
      appVersion: '1.0.1',
    });
    assert.equal(ver1.status, 200);
    assert.equal(ver1.data.valid, true);
    assert.equal(ver1.data.lease.activeDevices, 1);

    const react1 = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-1',
      deviceName: 'Samsung Galaxy S24',
      osVersion: 'Android 14',
      appVersion: '1.0.2',
    });
    assert.equal(react1.status, 200);
    assert.equal(react1.data.lease.activeDevices, 1);

    console.log('6. Testing device-limit enforcement (second device blocked)...');
    const act2Blocked = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
      deviceName: 'Pixel 9 Pro',
      osVersion: 'Android 15',
      appVersion: '1.0.1',
    });
    assert.equal(act2Blocked.status, 403);
    assert.equal(act2Blocked.data.code, 'DEVICE_LIMIT_EXCEEDED');

    console.log('7. Testing admin device removal -> device 1 blocked, device 2 allowed...');
    const detail = await reqJson(baseUrl, 'GET', `/api/admin/licenses/${license.id}`, undefined, adminHeaders);
    assert.equal(detail.data.license.devices.length, 1);
    const devRowId = detail.data.license.devices[0].id;

    const rmDev = await reqJson(
      baseUrl,
      'DELETE',
      `/api/admin/licenses/${license.id}/devices/${devRowId}`,
      undefined,
      adminHeaders
    );
    assert.equal(rmDev.status, 200);
    assert.equal(rmDev.data.license.activeDevices, 0);

    const ver1Kicked = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-1',
    });
    assert.equal(ver1Kicked.status, 403);
    assert.equal(ver1Kicked.data.code, 'DEVICE_DEACTIVATED');

    const act2Allowed = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
      deviceName: 'Pixel 9 Pro',
    });
    assert.equal(act2Allowed.status, 200);
    assert.equal(act2Allowed.data.valid, true);

    console.log('8. Testing expiration workflow...');
    const pastIso = new Date(Date.now() - 60_000).toISOString();
    const expirePatch = await reqJson(
      baseUrl,
      'PATCH',
      `/api/admin/licenses/${license.id}`,
      { expiresAt: pastIso },
      adminHeaders
    );
    assert.equal(expirePatch.status, 200);
    assert.equal(expirePatch.data.license.effectiveStatus, 'expired');

    const verExpired = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
    });
    assert.equal(verExpired.status, 403);
    assert.equal(verExpired.data.code, 'LICENSE_EXPIRED');

    // Extend expiration again
    const futureIso = new Date(Date.now() + 7 * 86400_000).toISOString();
    await reqJson(baseUrl, 'PATCH', `/api/admin/licenses/${license.id}`, { expiresAt: futureIso }, adminHeaders);
    const verRestored = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
    });
    assert.equal(verRestored.status, 200);
    assert.equal(verRestored.data.valid, true);

    console.log('9. Testing revocation & reactivation workflow...');
    const revokeRes = await reqJson(
      baseUrl,
      'POST',
      `/api/admin/licenses/${license.id}/revoke`,
      { reason: 'Chargeback test' },
      adminHeaders
    );
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.data.license.effectiveStatus, 'revoked');

    const verRevoked = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
    });
    assert.equal(verRevoked.status, 403);
    assert.equal(verRevoked.data.code, 'LICENSE_REVOKED');

    const reactivateRes = await reqJson(
      baseUrl,
      'POST',
      `/api/admin/licenses/${license.id}/activate`,
      {},
      adminHeaders
    );
    assert.equal(reactivateRes.status, 200);
    assert.equal(reactivateRes.data.license.effectiveStatus, 'active');

    // Re-activate phone 2 after admin reactivated license
    const act2Again = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: license.licenseKey,
      deviceId: 'dev-phone-2',
      deviceName: 'Pixel 9 Pro',
    });
    assert.equal(act2Again.status, 200);

    console.log('10. Testing audit log & stats...');
    const statsRes = await reqJson(baseUrl, 'GET', '/api/admin/stats', undefined, adminHeaders);
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.data.stats.activeLicenses, 1);
    assert.equal(statsRes.data.stats.activeDevices, 1);

    const auditRes = await reqJson(baseUrl, 'GET', '/api/admin/audit?limit=20', undefined, adminHeaders);
    assert.equal(auditRes.status, 200);
    assert.ok(auditRes.data.logs.length >= 6);

    console.log('\nALL 10 LICENSE WORKFLOW TESTS PASSED!');
  } finally {
    server.close();
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});

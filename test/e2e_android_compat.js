'use strict';

/**
 * Full End-to-End Integration Test:
 * Exercises the live ClipForce License Server across ALL required workflows AND
 * verifies every signed lease using Java 17's exact Android JCA ECDSA P-256 verifier
 * (KeyFactory("EC") + X509EncodedKeySpec + Signature("SHA256withECDSA")) with the
 * real public key baked into ClipForce.apk!
 */

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createLicenseServer } = require('../src/server');
const config = require('../src/config');

const JAVA_BIN = process.env.JAVA_BIN || 'd:\\clipforge\\.toolchain\\jdk17\\bin\\java.exe';
const JAVAC_BIN = process.env.JAVAC_BIN || 'd:\\clipforge\\.toolchain\\jdk17\\bin\\javac.exe';

function compileJavaVerifier(tmpDir) {
  const srcFile = path.join(tmpDir, 'VerifyLeaseJca.java');
  fs.writeFileSync(
    srcFile,
    `
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class VerifyLeaseJca {
    public static void main(String[] args) throws Exception {
        String pubB64 = args[0].trim();
        String payload = args[1];
        String sigB64 = args[2].trim();
        byte[] keyBytes = Base64.getDecoder().decode(pubB64);
        byte[] sigBytes = Base64.getDecoder().decode(sigB64);
        PublicKey pubKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(keyBytes));
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initVerify(pubKey);
        sig.update(payload.getBytes(StandardCharsets.UTF_8));
        boolean ok = sig.verify(sigBytes);
        System.out.println(ok ? "JCA_VALID" : "JCA_INVALID");
        System.exit(ok ? 0 : 2);
    }
}
`,
    'utf8'
  );
  execFileSync(JAVAC_BIN, [srcFile], { stdio: 'inherit' });
  return tmpDir;
}

function verifyWithJavaJca(classDir, pubB64, payload, sigB64) {
  const out = execFileSync(JAVA_BIN, ['-cp', classDir, 'VerifyLeaseJca', pubB64, payload, sigB64], {
    encoding: 'utf8',
  }).trim();
  assert.equal(out, 'JCA_VALID');
}

async function reqJson(baseUrl, method, urlPath, body, headers = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, data: await res.json() };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clipforce-e2e-'));
  const classDir = compileJavaVerifier(tmpDir);

  // Use the REAL signing keys in d:\clipforge\license-server\data (the exact key baked into ClipForce.apk!)
  // with an isolated temporary SQLite DB so we don't pollute production data.
  const dbPath = path.join(tmpDir, 'e2e.sqlite');
  const { server, store, signingKeys } = createLicenseServer({
    dataDir: config.DATA_DIR,
    dbPath,
  });

  // Read LICENSE_PUBLIC_KEY straight from ClipForce's gradle.properties to guarantee byte-for-byte match!
  const gradleProps = fs.readFileSync('d:\\clipforge\\clipforge\\gradle.properties', 'utf8');
  const match = gradleProps.match(/^LICENSE_PUBLIC_KEY=(.+)$/m);
  assert.ok(match, 'LICENSE_PUBLIC_KEY must exist in gradle.properties');
  const apkPublicKey = match[1].trim();
  assert.equal(
    apkPublicKey,
    signingKeys.publicKeySpkiBase64,
    'Public key baked into ClipForce APK must match license server signing key!'
  );

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    console.log('[E2E 1/7] Admin login from License Manager...');
    const login = await reqJson(baseUrl, 'POST', '/api/admin/login', {
      username: config.ADMIN_USERNAME,
      password: config.ADMIN_PASSWORD,
    });
    assert.equal(login.status, 200);
    const adminAuth = { Authorization: `Bearer ${login.data.token}` };

    console.log('[E2E 2/7] License generation (1 device, 30-day expiration)...');
    const gen = await reqJson(
      baseUrl,
      'POST',
      '/api/admin/licenses',
      {
        customerName: 'Khmer Tech Customer',
        customerEmail: 'customer@example.com',
        plan: 'Pro',
        maxDevices: 1,
        durationDays: 30,
      },
      adminAuth
    );
    assert.equal(gen.status, 201);
    const lic = gen.data.license;
    console.log(`          Generated key: ${lic.licenseKey}`);

    console.log('[E2E 3/7] First-launch ClipForce activation + Java/Android JCA ECDSA verification...');
    const act1 = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0001',
      deviceName: 'Samsung Galaxy S24 Ultra',
      osVersion: 'Android 14 (API 34)',
      appVersion: '1.0.1',
    });
    assert.equal(act1.status, 200);
    assert.equal(act1.data.valid, true);
    verifyWithJavaJca(classDir, apkPublicKey, act1.data.leasePayload, act1.data.signature);
    console.log('          Java/Android SHA256withECDSA signature verified cleanly!');

    console.log('[E2E 4/7] App reopen verification + refreshed signed lease...');
    const reopen = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0001',
      appVersion: '1.0.1',
    });
    assert.equal(reopen.status, 200);
    assert.equal(reopen.data.valid, true);
    verifyWithJavaJca(classDir, apkPublicKey, reopen.data.leasePayload, reopen.data.signature);

    console.log('[E2E 5/7] Device-limit enforcement & admin device management...');
    const dev2Blocked = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0002',
      deviceName: 'Google Pixel 9',
    });
    assert.equal(dev2Blocked.status, 403);
    assert.equal(dev2Blocked.data.code, 'DEVICE_LIMIT_EXCEEDED');

    // Admin removes device 1
    const licDetail = await reqJson(baseUrl, 'GET', `/api/admin/licenses/${lic.id}`, undefined, adminAuth);
    const dev1RowId = licDetail.data.license.devices[0].id;
    const removed = await reqJson(
      baseUrl,
      'DELETE',
      `/api/admin/licenses/${lic.id}/devices/${dev1RowId}`,
      undefined,
      adminAuth
    );
    assert.equal(removed.status, 200);

    // Device 1 is now locked out on next verify; device 2 can now activate!
    const dev1Kicked = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0001',
    });
    assert.equal(dev1Kicked.status, 403);
    assert.equal(dev1Kicked.data.code, 'DEVICE_DEACTIVATED');

    const dev2Ok = await reqJson(baseUrl, 'POST', '/api/license/activate', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0002',
      deviceName: 'Google Pixel 9',
    });
    assert.equal(dev2Ok.status, 200);
    verifyWithJavaJca(classDir, apkPublicKey, dev2Ok.data.leasePayload, dev2Ok.data.signature);

    console.log('[E2E 6/7] License expiration detection...');
    await reqJson(
      baseUrl,
      'PATCH',
      `/api/admin/licenses/${lic.id}`,
      { expiresAt: new Date(Date.now() - 120_000).toISOString() },
      adminAuth
    );
    const expiredCheck = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0002',
    });
    assert.equal(expiredCheck.status, 403);
    assert.equal(expiredCheck.data.code, 'LICENSE_EXPIRED');

    // Restore future expiration
    await reqJson(
      baseUrl,
      'PATCH',
      `/api/admin/licenses/${lic.id}`,
      { expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString() },
      adminAuth
    );
    const restoredCheck = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0002',
    });
    assert.equal(restoredCheck.status, 200);

    console.log('[E2E 7/7] License revocation detection & re-activation...');
    const rev = await reqJson(
      baseUrl,
      'POST',
      `/api/admin/licenses/${lic.id}/revoke`,
      { reason: 'Admin revocation E2E test' },
      adminAuth
    );
    assert.equal(rev.status, 200);
    const revokedCheck = await reqJson(baseUrl, 'POST', '/api/license/verify', {
      licenseKey: lic.licenseKey,
      deviceId: 'ANDROID-DEVICE-HASH-0002',
    });
    assert.equal(revokedCheck.status, 403);
    assert.equal(revokedCheck.data.code, 'LICENSE_REVOKED');

    console.log('\nALL 7 CROSS-PLATFORM E2E WORKFLOWS (NODE SERVER <-> ANDROID JCA CRYPTO) PASSED!');
  } finally {
    server.close();
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('E2E TEST FAILED:', err);
  process.exit(1);
});

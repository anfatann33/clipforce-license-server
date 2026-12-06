# ClipForce Centralized License Server

Zero-dependency Node.js (v22.5+/v24+) + SQLite REST API server powering both **ClipForce** (`com.clipforge.app`) and **ClipForce License Manager** (`com.clipforge.licensemanager`).

## Quick Start (Local)

```bash
cd license-server
cp .env.example .env   # edit ADMIN_PASSWORD and ADMIN_API_KEY
node src/server.js
```

Run the automated workflow test suite:
```bash
node test/workflow.test.js
```

Print the ECDSA P-256 public key (SPKI Base64) to bake into ClipForce APK:
```bash
node -e "const { ensureSigningKeys } = require('./src/crypto'); console.log(ensureSigningKeys().publicKeySpkiBase64);"
```

## Deploy (Docker / Render / Railway / VPS)

1. Deploy `license-server/` using the included `Dockerfile` or `render.yaml`.
2. Mount a persistent volume at `/data` (so `licenses.sqlite` and `signing_private.pem` persist across redeploys) OR set `LICENSE_SIGNING_PRIVATE_KEY_PEM` in your host's environment variables.
3. Set `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and `ADMIN_API_KEY` in environment variables.
4. Set `LICENSE_SERVER_URL` (e.g. `https://license.yourdomain.com`) and `LICENSE_PUBLIC_KEY` when building `ClipForce.apk` (via `gradle.properties` or GitHub Actions secrets).

## API Endpoints

- `GET /api/health` — Server status, UTC time, and public verification key
- `POST /api/license/activate` — Activate license on a device and return ECDSA-signed lease
- `POST /api/license/verify` — Verify active license & device status; refresh signed lease
- `POST /api/license/deactivate` — Deactivate current device from license
- `POST /api/admin/login` — Authenticate administrator and return Bearer JWT
- `GET /api/admin/stats` — Dashboard counters
- `GET /api/admin/licenses` — List & filter licenses (`?status=active|expired|revoked|suspended&search=...`)
- `POST /api/admin/licenses` — Generate one or more licenses
- `GET /api/admin/licenses/:id` — Inspect license & bound devices
- `PATCH /api/admin/licenses/:id` — Update expiration date, device limit, customer info, status
- `POST /api/admin/licenses/:id/revoke` — Revoke license and deactivate all bound devices
- `POST /api/admin/licenses/:id/activate` — Re-activate a revoked/suspended license
- `DELETE /api/admin/licenses/:id` — Delete license
- `DELETE /api/admin/licenses/:id/devices/:deviceRowId` — Deactivate/remove a bound device
- `POST /api/admin/licenses/:id/devices/reset` — Deactivate all bound devices
- `GET /api/admin/audit` — View recent license audit events

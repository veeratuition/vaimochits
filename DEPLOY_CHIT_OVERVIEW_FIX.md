# VAIMO CHITS – Chit Overview API deployment

The Flutter screen calls:
`GET /api/admin/chits/:chitId/overview`

The backend route is registered in `src/routes.js`, and `src/server.js` mounts
that router under `/api`. The screenshot showing `Cannot GET ...` as an HTML page
means the running Render service is not serving this backend build (or is using
a different Root Directory / Start Command). A Flutter APK rebuild alone cannot
add a missing server route.

## Render settings (when GitHub repository root contains `backend/`)

- Root Directory: `backend`
- Build Command: `npm install`
- Start Command: `npm start`
- Health Check Path: `/api/health`
- Node version: use the version allowed by `backend/package.json` engines.

If the GitHub repository instead contains a parent folder named
`VAIMO_CHITS_323232/` and `backend/` is inside it, set Root Directory to
`VAIMO_CHITS_323232/backend`.

## Verify after deployment

1. Open `https://vaimochits.onrender.com/api/version`
   Expected JSON build: `chit-overview-route-2026-12-25`.
2. Open `https://vaimochits.onrender.com/api/health`
   Expected JSON with `ok: true`.
3. The protected overview endpoint requires a valid Admin Bearer token:
   `GET /api/admin/chits/001/overview`
   Without a token, expected response is JSON `401`, not an HTML `Cannot GET` page.
4. If `/api/version` is also HTML/404 or does not show the build string, Render has
   not deployed this backend folder. Check Render deploy logs and linked branch/commit.

Do not make the overview endpoint public to suppress the error. It must remain
Admin-authenticated. Do not upload `.env` or `serviceAccountKey.json` to Git.

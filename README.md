# VAIMO CHITS API (Render + Firebase Admin SDK)

This backend intentionally uses **no Firebase Cloud Functions**. It runs as a normal Node.js/Express web service on Render. Firebase Authentication REST API is used for username/password sign-in; Firebase Admin SDK is used only on the trusted server.

## Local Windows setup (no Cloud Functions)

1. Open PowerShell in the `backend` folder.
2. Copy `.env.example` to `.env`:

   `Copy-Item .env.example .env`

3. In Firebase Console, open **Project settings → Service accounts → Generate new private key**. Save the downloaded JSON in this `backend` folder as `serviceAccountKey.json`. Do not upload it to GitHub or share it in chat.
4. The supplied Android Firebase configuration points to project `novacart-4dcd8`; the `.env.example` is prefilled with that project ID and its Storage bucket. Confirm this is the intended production Firebase project before using real customer data.
5. Run:

   `npm install`
   `npm run check`
   `npm start`

If you use a different filename/location for the service-account JSON, update `FIREBASE_SERVICE_ACCOUNT_PATH` in `.env`. The backend supports either this JSON file or the `FIREBASE_CLIENT_EMAIL` + `FIREBASE_PRIVATE_KEY` environment-variable method.

## Render service

- Root Directory: `backend`
- Build Command: `npm install`
- Start Command: `npm start`
- Health Check Path: `/api/health`
- Runtime: Node.js 24.12 or newer (the locked Firebase dependency tree declares this minimum)

Set these Render environment variables (never commit a real service-account key):

- `NODE_ENV=production`
- `FIREBASE_PROJECT_ID`
- `FIREBASE_CLIENT_EMAIL`
- `FIREBASE_PRIVATE_KEY` (one line; preserve `\\n` between key lines)
- `FIREBASE_WEB_API_KEY`
- `FIREBASE_STORAGE_BUCKET`
- `CASHFREE_ENV=sandbox` (switch to `production` only after approval and testing)
- `CASHFREE_CLIENT_ID`
- `CASHFREE_CLIENT_SECRET`
- `CASHFREE_API_VERSION=2026-01-01`
- `CASHFREE_WEBHOOK_URL=https://<your-render-domain>/api/payments/cashfree/webhook`
- `CASHFREE_RETURN_URL=https://<your-render-domain>/payment-return?order_id={order_id}`
- `CORS_ORIGINS=https://your-admin-web-domain.example` (optional; when `NODE_ENV=production`, browser origins must be allow-listed; native Android/iOS requests without an Origin header are accepted)

All values must come from the same Firebase project. Enable Email/Password in Firebase Authentication and create the Firestore database. This app maps each username to an internal Firebase Auth alias (`username@users.vaimochits.com`); users must use the username shown by the administrator, not that alias.

## First admin bootstrap

1. Create the initial admin user in Firebase Authentication using an internal alias such as `adminname@users.vaimochits.com` and a strong password.
2. Copy that Firebase Auth UID.
3. Run from `backend` with the same environment variables configured:

   `node scripts/promote-admin.js FIREBASE_AUTH_UID`

4. Ask the admin to sign out and sign in again so the new custom claim is present.

Do not make admin creation publicly accessible. The bootstrap script is intentionally a manual operator action.

## Implemented API routes

All routes are prefixed with `/api`.

- `GET /health`
- `POST /auth/login` — `{ username, password }`
- `GET /me` — authenticated profile
- `GET /chits` — admin sees all; customer sees assigned chits
- `GET /chits/:chitId`
- `POST /admin/chits` — create chit
- `PUT /admin/chits/:chitId` — update chit configuration
- `POST /admin/customers` — create Firebase Auth account and Firestore member atomically; admin only
- `GET /admin/customers?chitId=...` — admin only
- `GET /chits/:chitId/members`
- `POST /admin/chits/:chitId/auctions` — create auction schedule
- `GET /chits/:chitId/auctions`
- `GET /chits/:chitId/auctions/:auctionId/bids` — authenticated bid history for chit members/admin
- `POST /chits/:chitId/auctions/:auctionId/bids` — server-validated atomic bid
- `POST /admin/auctions/:auctionId/status` — admin sets scheduled/live/closed/cancelled
- `POST /admin/chits/:chitId/auctions/:auctionId/settle` — close auction and record winner/prize calculation (does not execute bank payout)
- `GET /transactions`
- `POST /admin/chits/:chitId/installments/generate` — create missing monthly installment schedule rows
- `GET /chits/:chitId/installments` — member/admin installment list
- `POST /payments/cashfree/orders` — server-side Cashfree order creation; member only
- `GET /payments/cashfree/orders/:orderId` — provider order status lookup; owner/admin only
- `POST /payments/cashfree/webhook` — raw-body signature verification and idempotent paid transaction reconciliation
- `POST /admin/chits/:chitId/documents/upload` — authenticated multipart upload to Firebase Storage (10 MB limit)
- `GET /chits/:chitId/documents/:documentId/download` — 10-minute signed download URL for authorized chit members/admin
- `POST /admin/customers/:uid/status` — activate/disable customer
- `GET /admin/reports/chit/:chitId` — chit-level member/installment/auction/collection report
- `GET /admin/reports/export.csv` — CSV export of up to 5,000 transactions
- `GET /admin/reports/summary` — admin only
- `GET /chits/:chitId/documents`
- `POST /admin/chits/:chitId/documents` — stores document metadata/path only
- `POST /devices/fcm-token` — register Android FCM token
- `POST /admin/notifications` — send FCM notice to a chit or all active customers
- `GET /notifications` — fetch notices visible to the signed-in user's chit memberships

Every protected request uses `Authorization: Bearer <Firebase ID token>`. Customer access is restricted to assigned chit IDs/membership. Admin operations require an admin custom claim or admin profile.

## Important production boundaries

- Cashfree order creation and signed webhook reconciliation are implemented as an initial integration. Refund execution, settlement transfers, automated reconciliation jobs and end-to-end provider verification remain external work. Do not enable production payments until Cashfree sandbox tests pass.
- Authenticated PDF/JPG/PNG document upload and signed download URL endpoints are implemented; Firebase Storage bucket permissions and device-side downloads still require live testing.
- Installment schedules, per-member payment ledger, financial adjustment audit trail and auction settlement records are implemented. Automated interest accrual, reserve calculation policy, bank payouts, statutory disclosures and legal compliance are not provided by this software and must be defined/approved separately.
- The Android source currently has the complete screen navigation/UI scaffold. Login and Add Customer call the backend; other screens still contain sample/demo content and are not yet fully wired to the new APIs. The FCM token registration hook is included, but foreground notification presentation and notification preferences need device testing.
- Do not use this build to collect real money or operate a live chit until the missing payment, accounting, legal and security workflows are independently tested.

## Cashfree webhook setup

Configure a Cashfree Payment Gateway webhook for `https://<your-render-domain>/api/payments/cashfree/webhook`. Subscribe to Success Payment, Failed Payment and User Dropped Payment events. Use the same API secret as `CASHFREE_CLIENT_SECRET`. The server verifies the exact raw body signature and only marks installments paid for a verified `SUCCESS` event. Do not expose Cashfree credentials in Android.

## Firebase Storage setup

Set `FIREBASE_STORAGE_BUCKET` to the bucket from the same Firebase project as Authentication/Firestore. Deploy `storage.rules` (deny-all client access; trusted Render Admin SDK performs operations). Upload endpoint accepts multipart field `file` plus `title` and `type`, maximum 10 MB.

## Checks

Run `npm run check` before deployment. `npm start` requires the Firebase environment variables above.


## Backend hardening update

- Admin API login accepts a real Firebase email; customer username login maps to the internal `@users.vaimochits.com` alias. The Flutter Admin screen continues to use Firebase Email/Password directly and checks `/api/me` for the server-side role.
- Member account summaries are calculated per member and per month, including partial payments and exact outstanding balances.
- Admin manual payments create an immutable payment event and transaction record in a Firestore transaction. An optional `idempotencyKey` prevents duplicate manual collection requests.
- Cashfree installment orders use a per-member/chit/month lock to reduce duplicate active orders. Signed webhooks validate amount/currency, process each provider payment ID once, and place mismatches/overpayments into `reconciliation_required` rather than silently marking them paid.
- Chit configuration changes that alter amount, duration or monthly installment are blocked after schedules or payments exist. Future installment edits are blocked for months with existing member payments.
- Admin edits, payment entries and financial adjustments write audit records. Admin endpoints expose `/api/admin/chits/:chitId/audit-logs` and `/api/admin/chits/:chitId/payment-events`.
- Auction status changes follow a state transition policy; settlement is limited to live/closed auctions after the configured end time. Settlement only records the calculated award; it does not transfer money.
- Document upload accepts PDF/JPG/PNG only, up to 10 MB.
- Added request IDs, no-store responses, a general API rate limit, production CORS allow-list support, Firestore readiness probe `/api/ready`, and graceful shutdown.
- Pure backend domain tests run with `npm test`; syntax checks run with `npm run check`.
- Firestore composite index definitions are provided in `firestore.indexes.json`; deploy them with Firebase CLI before using the matching filtered/orderBy queries.

## Required production validation (not performed in this package build)

1. Set Node 24.12+ on Render and deploy the backend folder.
2. Configure Firebase Admin credentials, Web API key, Storage bucket, Cashfree sandbox credentials and webhook URL in Render environment variables.
3. Configure Firestore composite indexes if the console reports missing indexes for filtered/orderBy queries.
4. Test with one admin and at least two customer accounts, including partial payments and concurrent Cashfree order creation.
5. Verify Cashfree webhook payload fields and signatures using Cashfree sandbox before enabling production mode.
6. Review chit contract, auction discount/prize formula, reserve/interest accounting, tax/statutory disclosures and payout process with a qualified professional before accepting real funds.

This code does not provide bank payouts, refunds, automatic interest accrual, statutory compliance certification, or legal approval. Do not treat the API as production-money-ready until the above external tests and business-rule approvals are complete.

Deploy composite indexes from the backend directory or repository root using:

`firebase deploy --only firestore:indexes --project novacart-4dcd8`

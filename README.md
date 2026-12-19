# VirtualSIM Master Backend

Node.js 20+ / Express / PostgreSQL backend. Telnyx is the carrier for imported phone numbers, inbound SMS, and per-user SIP credential connections. The Telnyx API key remains on the backend; numbers, OTP messages, wallet state, and SIP credentials are scoped to an authenticated account.

## Run locally

1. Create a PostgreSQL database and copy `.env.example` to `.env`.
2. Set `DATABASE_URL`, a random `JWT_SECRET`, a separate random `ADMIN_API_KEY`, and `DATA_ENCRYPTION_KEY`.
3. Generate application secrets with Node:

   ```powershell
   node -e "const c=require('node:crypto'); console.log('JWT_SECRET='+c.randomBytes(48).toString('base64url')); console.log('ADMIN_API_KEY='+c.randomBytes(48).toString('base64url')); console.log('DATA_ENCRYPTION_KEY='+c.randomBytes(32).toString('base64'))"
   ```

4. Configure the Telnyx environment variables described below, then run `npm install`, `npm test`, and `npm start`.

The server creates and migrates its schema at startup. `/health` checks the database and reports whether Telnyx is configured and when inventory was last synced. Deploy behind HTTPS and set secrets in the hosting provider; do not commit `.env`.

## Telnyx setup

- Set `TELNYX_API_KEY` to a backend-only API key with permission to list purchased phone numbers, send SMS, manage phone-number connections, and create/delete credential connections. Never put it in the Android app.
- Set `TELNYX_MESSAGING_PROFILE_ID` to the profile used to send VirtualSIM Pro sign-in codes and to attach ordered VIP numbers. Phone authentication sends a six-digit code that expires after 10 minutes; requests are rate-limited and verification permits at most five guesses.
- The authenticated `GET /api/numbers/available` endpoint searches Telnyx live and only returns numbers from US, Canada, and Puerto Rico (`SAFE_COUNTRIES`). `city=ALL` (the default) requests 20 US and 10 Canadian numbers sequentially, using only country and limit filters. City keys first use the matching Telnyx administrative-area filter (15 results), then fall back to a country-wide query (20 US or 15 Canada) when that search is empty or errors. Puerto Rico first searches US destination code 787 (10 results), then falls back to a country-wide US query (15 results). Catalog requests omit phone-type and feature filters to avoid Telnyx error 10014. Results are filtered in the backend to monthly and upfront costs of at most $1.00 when those costs are provided (missing cost fields are accepted because Telnyx local numbers default to $1/month), and are bound to `VIP_PRODUCT_ID`. Results are cached in memory for 60 seconds to reduce provider calls; number availability is revalidated with Telnyx before purchase. Other countries and legacy inventory-number purchase requests are rejected.
- A user selects a live number and completes its ₹250.00 Google Play Billing purchase. The backend verifies the Play token, rechecks the exact number, country, city, and cost with Telnyx, provisions/uses the user's SIP credential connection, and orders the selected number attached to that connection. Each active VIP purchase grants 1,500 monthly call seconds and unlimited OTPs. Purchases are recorded in `vip_purchase_audit_logs` with account, email (if available), request IP, Google Play order ID, number, and timestamp. Number ordering requires `TELNYX_API_KEY`, `TELNYX_OUTBOUND_VOICE_PROFILE_ID`, and `TELNYX_MESSAGING_PROFILE_ID`; a number that becomes unavailable or exceeds the cost cap before ordering stays pending rather than being silently replaced.
- For inbound OTPs, configure each Telnyx Messaging Profile used by these numbers to send the `message.received` event to `https://<your-host>/api/webhook/sms`. Set `TELNYX_PUBLIC_KEY` to the webhook verification public key shown in Telnyx Mission Control. The backend verifies the Ed25519 signature over the original request body and rejects stale callbacks. Do not disable signature verification.
- SIP credentials are generated individually for each active VIP SIM customer and encrypted at rest. The authenticated `GET /api/voip-config` endpoint returns credentials only while the user has an active VIP number and registers the app to `sip.telnyx.com` over TLS on port 5061. The Android Linphone core uses ICE/STUN and tracks the default Wi-Fi or cellular network. `TELNYX_OUTBOUND_VOICE_PROFILE_ID` is required before the backend provisions SIP credentials; configure that profile's allowed destinations, caller-ID policy, and spend limits in Telnyx. The backend does not grant free PSTN calling—Telnyx account configuration and rates apply.
- `POST /api/voip/call-authorize` reserves the caller's remaining monthly allowance and rejects configured high-risk/premium prefixes; `/api/voip/call-complete` reconciles the reservation using server elapsed time. These checks cover app-authorized outgoing calls only. They are not a carrier-enforced limit, do not prevent credentials being used outside the app, and do not yet apply to incoming calls. Configure destination restrictions and spend limits on the Telnyx outbound voice profile as the provider-side control. The country allowlist and catalog price filter are not legal or regulatory determinations: number eligibility, identity/address requirements, and permitted use vary by jurisdiction and number type. Obtain appropriate legal/privacy advice for the service and audit-log retention.
- Account deletion detaches assigned Telnyx numbers and deletes the user's credential connection before removing local account data.

After adding these values in Render (or another host), redeploy the backend and check `/health` for Telnyx configuration and a successful inventory sync. No live carrier requests are made by the test suite.

For isolated staging tests, set `NODE_ENV=staging` and explicitly enable `STAGING_SHARED_FREE_NUMBERS=true` and/or `STAGING_AD_REWARD_FALLBACK=true`. The synthetic staging OTP is never sourced from or routed through Telnyx; staging does not list or claim a free number. The ad fallback grants 10 credits once per account only in staging; production continues to require a verified rewarded-ad callback, which grants exactly 10 app credits.

## API

- `POST /api/auth/register` and `POST /api/auth/login` — create an account or receive a 30-day bearer token.
- `POST /api/auth/guest` — create or resume a no-email account using `{ "device_id": "<UUID>" }`.
- `POST /api/auth/phone/request` and `POST /api/auth/phone/verify` — send and verify a six-digit sign-in code, then create or authenticate a phone-based account.
- `GET /api/profile` — return the caller's profile, wallet credits, and VIP availability.
- `GET /api/numbers` — return only numbers assigned to the caller.
- `GET /api/numbers/available?city=ALL` — live-search affordable VIP numbers across configured US, Canadian, and Puerto Rico cities. Use a supported `city` key to filter.
- `GET /api/numbers/vip` — list legacy unassigned VIP inventory.
- `POST /api/store/verify-vip` — verify a Google Play Billing token, provision/attach the selected VIP SIM, and activate its calling entitlement.
- `POST /api/vip/restore` — with bearer auth, submit `{ "purchaseTokens": ["..."] }` to restore active purchases to the current account and retrieve its VIP numbers and entitlement status.
- `GET /api/messages` — return only the active VIP customer's SMS messages from the last 24 hours.
- `GET /api/voip-config` — automatically provision or return the caller's Telnyx SIP account; requires bearer auth and uses `Cache-Control: no-store`.
- `POST /api/voip/call-authorize` and `POST /api/voip/call-complete` — reserve and reconcile monthly outgoing call allowance for app-managed calls.
- `DELETE /api/account` — detach the caller's Telnyx numbers, delete their SIP connection, and remove their account data.
- `POST /api/webhook/sms` — signature-verified Telnyx inbound SMS callback.
- `POST /api/rewards/ad-token` and `GET /api/webhooks/admob` — issue one-use reward tokens and verify AdMob SSV before crediting a wallet.
- `POST /api/rewards/staging-fallback` — staging-only, once-per-account 10-credit fallback when a rewarded ad fails to fill.
- `POST /api/store/verify-vip` — verify a Play product purchase before assigning the selected private VIP number.
- `POST /api/admin/numbers` — admin-only inventory/assignment operation using `X-Admin-Key`.
- `PUT /api/admin/users/:userId/voip` — admin-only Telnyx SIP provisioning trigger; credentials are not returned by this route.
- `POST /admin/reset-users` — destructive test-database reset using `X-Admin-Key`; requires JSON `{ "confirm": true }`, deletes all users and phone sign-in challenges, releases assigned numbers, and detaches associated Telnyx resources.

SMS bodies, extracted OTP codes, and SIP passwords are encrypted at rest using `DATA_ENCRYPTION_KEY`. Inbox messages expire after 24 hours; phone sign-in challenge codes are stored as keyed digests and expire after 10 minutes. Telnyx message IDs are retained for idempotency. VIP purchase audit rows include personal data and IP addresses; define and enforce a retention period consistent with applicable privacy requirements. Free numbers are never exposed in a shared inbox; messages to unassigned numbers are discarded.

## Store configuration

For rewarded ads, enable server-side verification with `https://<your-host>/api/webhooks/admob`. For VIP purchases, create the `VIP_PRODUCT_ID` in Play Console at the intended ₹250.00 price and grant the service account in `GOOGLE_SERVICE_ACCOUNT_JSON` Android Publisher access for `PLAY_PACKAGE_NAME`. Purchases are verified server-side; no purchase is credited solely from a client callback.

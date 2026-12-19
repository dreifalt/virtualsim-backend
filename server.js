"use strict";

require("dotenv").config();

const crypto = require("node:crypto");
const express = require("express");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { rateLimit } = require("express-rate-limit");
const { Pool } = require("pg");
const { google } = require("googleapis");
const {
  createPhoneOtp,
  decryptText,
  encryptText,
  extractOtp,
  hashPhoneOtp,
  normalizePhoneNumber,
  safeEqual,
  verifyAdMobSignature,
  verifyTelnyxSignature
} = require("./security");
const {
  TelnyxApiError,
  COUNTRY_DETAILS,
  countryFlag,
  createCredentialConnection,
  deleteCredentialConnection,
  inventoryRecord,
  isSipProvisioningConfigured,
  listPurchasedNumbers,
  orderPhoneNumber,
  parseInboundSms,
  searchAvailablePhoneNumbers,
  sendSms,
  telnyxRequest,
  updatePhoneNumberConnection
} = require("./telnyx");
const { Resend } = require("resend");
const nodemailer = require("nodemailer");
const SAFE_COUNTRIES = Object.freeze(["US", "CA", "PR"]);
const VIP_CATALOG_CACHE_TTL_MS = 60_000;
const configuredVipCatalogSearchTimeoutMs = Number.parseInt(
  process.env.VIP_CATALOG_SEARCH_TIMEOUT_MS || "",
  10
);
const VIP_CATALOG_SEARCH_TIMEOUT_MS =
  Number.isSafeInteger(configuredVipCatalogSearchTimeoutMs) && configuredVipCatalogSearchTimeoutMs > 0
    ? Math.min(configuredVipCatalogSearchTimeoutMs, 30000)
    : 8000;
const vipCatalogCache = new Map();
const vipCatalogRefreshes = new Map();
let telnyxAvailableNumberQueue = Promise.resolve();
const SAFE_CITY_SEARCHES = Object.freeze([
  { key: "NEW_YORK", countryCode: "US", city: "New York", administrativeArea: "NY" },
  { key: "LOS_ANGELES", countryCode: "US", city: "Los Angeles", administrativeArea: "CA" },
  { key: "MIAMI", countryCode: "US", city: "Miami", administrativeArea: "FL" },
  { key: "TEXAS", countryCode: "US", city: "Texas", administrativeArea: "TX" },
  { key: "HOUSTON", countryCode: "US", city: "Houston", administrativeArea: "TX" },
  { key: "CHICAGO", countryCode: "US", city: "Chicago", administrativeArea: "IL" },
  { key: "SEATTLE", countryCode: "US", city: "Seattle", administrativeArea: "WA" },
  { key: "TORONTO", countryCode: "CA", city: "Toronto", administrativeArea: "ON" },
  { key: "VANCOUVER", countryCode: "CA", city: "Vancouver", administrativeArea: "BC" },
  { key: "MONTREAL", countryCode: "CA", city: "Montreal", administrativeArea: "QC" },
  { key: "PUERTO_RICO", countryCode: "PR", city: "San Juan", administrativeArea: "PR" }
]);
const BLOCKED_CALL_PREFIXES = Object.freeze([
  "+1900", "+1976", "+900", "+979", "+870", "+871", "+872", "+873",
  "+874", "+878", "+881", "+882", "+883"
]);
const MONTHLY_CALL_LIMIT_SECONDS = 1500;
const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;
const smtpTransporter = process.env.SMTP_USER && process.env.SMTP_PASS
  ? nodemailer.createTransport({
    ...(process.env.SMTP_HOST
      ? {
          host: process.env.SMTP_HOST,
          port: Number(process.env.SMTP_PORT || 587),
          secure: process.env.SMTP_SECURE === "true" || Number(process.env.SMTP_PORT) === 465,
          connectionTimeout: 8000,
          greetingTimeout: 8000,
          socketTimeout: 10000
        }
      : {
          service: "gmail",
          connectionTimeout: 8000,
          greetingTimeout: 8000,
          socketTimeout: 10000
        }),
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  })
  : null;


const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_API_KEY = process.env.ADMIN_API_KEY;
const TELNYX_API_KEY = process.env.TELNYX_API_KEY;
const TELNYX_PUBLIC_KEY = process.env.TELNYX_PUBLIC_KEY;
const TELNYX_VIP_TAG = process.env.TELNYX_VIP_TAG || "vip";
const TELNYX_SYNC_INTERVAL_MS = Number(process.env.TELNYX_SYNC_INTERVAL_MS || 15 * 60 * 1000);
const PLAY_PACKAGE_NAME = process.env.PLAY_PACKAGE_NAME || "com.virtualsim.pro";
const VIP_PRODUCT_ID = process.env.VIP_PRODUCT_ID || "virtualsim_vip_number";
const REWARD_CREDITS = 10;
const resetCodes = new Map();
const STAGING_SHARED_FREE_NUMBERS_ENABLED =
  process.env.NODE_ENV === "staging" && process.env.STAGING_SHARED_FREE_NUMBERS === "true";
const STAGING_AD_REWARD_FALLBACK_ENABLED =
  process.env.NODE_ENV === "staging" && process.env.STAGING_AD_REWARD_FALLBACK === "true";
const STAGING_AD_FALLBACK_CREDITS = 10;
const STAGING_SHARED_FREE_NUMBER = Object.freeze({
  id: "staging-shared-free-us",
  country: "United States",
  city: "Synthetic test number",
  dialingCode: "+1",
  number: "+15555550100",
  flag: "🇺🇸",
  label: "FREE_SHARED",
  active: true
});
const DATA_KEY = process.env.DATA_ENCRYPTION_KEY
  ? Buffer.from(process.env.DATA_ENCRYPTION_KEY, "base64")
  : null;

if (!DATABASE_URL) throw new Error("DATABASE_URL is required.");
if (!JWT_SECRET || Buffer.byteLength(JWT_SECRET) < 32) {
  throw new Error("JWT_SECRET must be at least 32 bytes.");
}
if (!ADMIN_API_KEY || Buffer.byteLength(ADMIN_API_KEY) < 32) {
  throw new Error("ADMIN_API_KEY must be at least 32 bytes.");
}
if (!DATA_KEY || DATA_KEY.length !== 32) {
  throw new Error("DATA_ENCRYPTION_KEY must be a base64-encoded 32-byte key.");
}
if (!Number.isInteger(TELNYX_SYNC_INTERVAL_MS) || TELNYX_SYNC_INTERVAL_MS < 60000) {
  throw new Error("TELNYX_SYNC_INTERVAL_MS must be at least 60000.");
}

const pool = new Pool({ connectionString: DATABASE_URL });
const app = express();
const dummyPasswordHash = bcrypt.hashSync(crypto.randomBytes(32).toString("hex"), 12);
app.set("trust proxy", 1);
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-8",
  legacyHeaders: false
});
const phoneOtpRequestLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 3,
  standardHeaders: "draft-8",
  legacyHeaders: false
});
const phoneOtpVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false
});
const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({
  limit: "32kb",
  verify(req, _res, buffer) {
    if (req.path === "/api/webhook/sms") req.rawBody = Buffer.from(buffer);
  }
}));
app.use(express.urlencoded({ extended: false, limit: "32kb" }));

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY,
  email text UNIQUE,
  password_hash text,
  device_id text UNIQUE,
  phone_number text,
  phone_verified_at timestamptz,
  credits integer NOT NULL DEFAULT 0 CHECK (credits >= 0),
  token_version integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_identity_check CHECK (email IS NOT NULL OR phone_number IS NOT NULL OR device_id IS NOT NULL)
);
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS device_id text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_number text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_verified_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_code text;
ALTER TABLE users ADD COLUMN IF NOT EXISTS two_factor_expires_at timestamptz;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'users'::regclass
      AND conname = 'users_identity_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%device_id%'
  ) THEN
    ALTER TABLE users DROP CONSTRAINT users_identity_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'users'::regclass AND conname = 'users_identity_check'
  ) THEN
    ALTER TABLE users
      ADD CONSTRAINT users_identity_check
      CHECK (email IS NOT NULL OR phone_number IS NOT NULL OR device_id IS NOT NULL);
  END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS users_device_id_idx ON users(device_id);
CREATE UNIQUE INDEX IF NOT EXISTS users_phone_number_idx ON users(phone_number);
CREATE TABLE IF NOT EXISTS phone_numbers (
  id text PRIMARY KEY,
  user_id text REFERENCES users(id) ON DELETE SET NULL,
  phone_number text NOT NULL UNIQUE,
  country text NOT NULL,
  city text NOT NULL DEFAULT '',
  dialing_code text NOT NULL DEFAULT '',
  flag text NOT NULL DEFAULT '🌐',
  number_type text NOT NULL CHECK (number_type IN ('FREE_POOL', 'FREE_ASSIGNED', 'VIP_PRIVATE')),
  telnyx_phone_number_id text,
  telnyx_connection_id text,
  vip_expires_at timestamptz,
  monthly_call_limit_seconds integer NOT NULL DEFAULT 1500 CHECK (monthly_call_limit_seconds >= 0),
  remaining_call_seconds integer NOT NULL DEFAULT 1500 CHECK (remaining_call_seconds >= 0),
  call_period_started_at timestamptz NOT NULL DEFAULT now(),
  is_vip boolean NOT NULL DEFAULT false,
  tier text,
  product_id text,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS phone_auth_challenges (
  phone_number text PRIMARY KEY,
  code_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  sent_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS telnyx_phone_number_id text;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS telnyx_connection_id text;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS vip_expires_at timestamptz;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS monthly_call_limit_seconds integer NOT NULL DEFAULT 1500;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS remaining_call_seconds integer NOT NULL DEFAULT 1500;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS call_period_started_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS is_vip boolean NOT NULL DEFAULT false;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS tier text;
ALTER TABLE phone_numbers ADD COLUMN IF NOT EXISTS product_id text;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'phone_numbers_number_type_check'
      AND pg_get_constraintdef(oid) NOT LIKE '%FREE_POOL%'
  ) THEN
    ALTER TABLE phone_numbers DROP CONSTRAINT phone_numbers_number_type_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'phone_numbers_number_type_check'
  ) THEN
    ALTER TABLE phone_numbers
      ADD CONSTRAINT phone_numbers_number_type_check
      CHECK (number_type IN ('FREE_POOL', 'FREE_ASSIGNED', 'VIP_PRIVATE'));
  END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS phone_numbers_telnyx_id_idx
  ON phone_numbers(telnyx_phone_number_id) WHERE telnyx_phone_number_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS phone_numbers_user_idx ON phone_numbers(user_id, active);
CREATE TABLE IF NOT EXISTS sms_messages (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  number_id text NOT NULL REFERENCES phone_numbers(id) ON DELETE CASCADE,
  sender text NOT NULL,
  body_ciphertext bytea NOT NULL,
  body_iv bytea NOT NULL,
  body_tag bytea NOT NULL,
  code_ciphertext bytea NOT NULL,
  code_iv bytea NOT NULL,
  code_tag bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sms_messages_user_time_idx ON sms_messages(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS sip_accounts (
  user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  sip_domain text NOT NULL,
  sip_username text NOT NULL,
  password_ciphertext bytea NOT NULL,
  password_iv bytea NOT NULL,
  password_tag bytea NOT NULL,
  telnyx_connection_id text,
  is_vip boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE sip_accounts ADD COLUMN IF NOT EXISTS telnyx_connection_id text;
ALTER TABLE sip_accounts ADD COLUMN IF NOT EXISTS is_vip boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS sip_accounts_telnyx_id_idx
  ON sip_accounts(telnyx_connection_id) WHERE telnyx_connection_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS webhook_nonces (
  nonce text PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS processed_sms (
  provider_message_id text PRIMARY KEY,
  processed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ad_reward_tokens (
  token_hash text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE TABLE IF NOT EXISTS ad_rewards (
  transaction_id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credits integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS vip_purchases (
  purchase_token_hash text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  product_id text NOT NULL,
  number_id text UNIQUE REFERENCES phone_numbers(id) ON DELETE CASCADE,
  requested_number_id text REFERENCES phone_numbers(id) ON DELETE SET NULL,
  requested_phone_number text,
  requested_country_code text,
  requested_city_key text,
  status text NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE vip_purchases ALTER COLUMN number_id DROP NOT NULL;
ALTER TABLE vip_purchases ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'active';
ALTER TABLE vip_purchases ADD COLUMN IF NOT EXISTS requested_number_id text
  REFERENCES phone_numbers(id) ON DELETE SET NULL;
ALTER TABLE vip_purchases ADD COLUMN IF NOT EXISTS requested_phone_number text;
ALTER TABLE vip_purchases ADD COLUMN IF NOT EXISTS requested_country_code text;
ALTER TABLE vip_purchases ADD COLUMN IF NOT EXISTS requested_city_key text;
CREATE TABLE IF NOT EXISTS vip_entitlements (
  user_id text PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  number_id text REFERENCES phone_numbers(id) ON DELETE SET NULL,
  monthly_talktime_seconds integer NOT NULL DEFAULT 1500 CHECK (monthly_talktime_seconds >= 0),
  talktime_remaining_seconds integer NOT NULL DEFAULT 1500 CHECK (talktime_remaining_seconds >= 0),
  unlimited_otps boolean NOT NULL DEFAULT true,
  period_started_at timestamptz NOT NULL DEFAULT now(),
  period_ends_at timestamptz NOT NULL
);
ALTER TABLE vip_entitlements ALTER COLUMN monthly_talktime_seconds SET DEFAULT 1500;
ALTER TABLE vip_entitlements ALTER COLUMN talktime_remaining_seconds SET DEFAULT 1500;
CREATE TABLE IF NOT EXISTS vip_purchase_audit_logs (
  id text PRIMARY KEY,
  purchase_token_hash text NOT NULL UNIQUE REFERENCES vip_purchases(purchase_token_hash) ON DELETE CASCADE,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email text,
  ip_address text NOT NULL,
  purchased_number text,
  google_play_order_id text,
  purchased_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS vip_call_sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  number_id text NOT NULL REFERENCES phone_numbers(id) ON DELETE CASCADE,
  destination text NOT NULL,
  reserved_seconds integer NOT NULL CHECK (reserved_seconds > 0),
  used_seconds integer NOT NULL DEFAULT 0 CHECK (used_seconds >= 0),
  status text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'completed')),
  started_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz
);
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'vip_purchases_status_check'
  ) THEN
    ALTER TABLE vip_purchases
      ADD CONSTRAINT vip_purchases_status_check
      CHECK (status IN ('active', 'pending_provision'));
  END IF;
END $$;
`;

function createToken(user) {
  return jwt.sign(
    { sub: user.id, ver: user.token_version },
    JWT_SECRET,
    { expiresIn: "30d", issuer: "virtualsim-master" }
  );
}

async function sendBrevoEmail({ to, subject, text }) {
  const apiKey = process.env.BREVO_API_KEY;
  const senderEmail = process.env.SMTP_USER || process.env.BREVO_SENDER_EMAIL;
  if (!apiKey || !senderEmail) {
    throw new Error("Brevo email is not configured.");
  }

  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      accept: "application/json",
      "api-key": apiKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      sender: { name: "Infinit eSIM", email: senderEmail },
      to: [{ email: to }],
      subject,
      textContent: text
    }),
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) {
    throw new Error(`Brevo API rejected email delivery (${response.status}).`);
  }
}

async function authenticate(req, res, next) {
  res.set("Cache-Control", "no-store");
  const match = req.get("authorization")?.match(/^Bearer (.+)$/i);
  if (!match) return res.status(401).json({ error: "Authentication required." });
  try {
    const claims = jwt.verify(match[1], JWT_SECRET, { issuer: "virtualsim-master" });
    const result = await pool.query(
      "SELECT id, email, phone_number, credits, token_version, two_factor_enabled FROM users WHERE id = $1",
      [claims.sub]
    );
    const user = result.rows[0];
    if (!user || user.token_version !== claims.ver) {
      return res.status(401).json({ error: "Session expired. Please sign in again." });
    }
    req.user = user;
    return next();
  } catch (error) {
    if (error instanceof jwt.JsonWebTokenError || error instanceof jwt.TokenExpiredError) {
      return res.status(401).json({ error: "Session expired. Please sign in again." });
    }
    return next(error);
  }
}

function requireAdmin(req, res, next) {
  const supplied = req.get("x-admin-key");
  if (!supplied || !safeEqual(supplied, ADMIN_API_KEY)) {
    return res.status(401).json({ error: "Unauthorized." });
  }
  return next();
}

app.post("/api/cron/release-expired-vip", async (req, res, next) => {
  const cronSecret = process.env.CRON_SECRET;
  if (!cronSecret || req.headers["x-cron-secret"] !== cronSecret) {
    return res.status(401).json({ error: "Unauthorized." });
  }

  const errors = [];
  let releasedCount = 0;
  try {
    const expiredNumbers = await pool.query(
      `SELECT p.id, p.user_id, p.phone_number
       FROM phone_numbers p
       WHERE p.is_vip = true
         AND p.user_id IS NOT NULL
         AND p.vip_expires_at < now() - interval '24 hours'
         AND EXISTS (
           SELECT 1
           FROM vip_entitlements e
           WHERE e.user_id = p.user_id
             AND e.number_id = p.id
             AND e.period_ends_at < now() - interval '24 hours'
         )
       ORDER BY p.vip_expires_at`
    );

    for (const number of expiredNumbers.rows) {
      try {
        const query = new URLSearchParams({
          "filter[phone_number]": number.phone_number
        });
        const inventory = await telnyxRequest(`/phone_numbers?${query}`);
        if (!inventory || !Array.isArray(inventory.data)) {
          throw new TelnyxApiError(502, "Telnyx returned an invalid phone-number response.");
        }
        const telnyxNumber = inventory.data.find(
          (item) => item.phone_number === number.phone_number
        );
        if (telnyxNumber) {
          if (!telnyxNumber.id) {
            throw new TelnyxApiError(502, "Telnyx did not return a phone-number ID.");
          }
          await telnyxRequest(`/phone_numbers/${encodeURIComponent(telnyxNumber.id)}`, {
            method: "DELETE"
          });
        }

        const cleanup = await pool.query(
          `WITH expired_number AS (
             UPDATE phone_numbers p
             SET active = false,
                 is_vip = false,
                 telnyx_phone_number_id = NULL,
                 telnyx_connection_id = NULL
             WHERE p.id = $1
               AND p.user_id = $2
               AND p.is_vip = true
               AND p.vip_expires_at < now() - interval '24 hours'
               AND EXISTS (
                 SELECT 1
                 FROM vip_entitlements e
                 WHERE e.user_id = p.user_id
                   AND e.number_id = p.id
                   AND e.period_ends_at < now() - interval '24 hours'
               )
             RETURNING p.id, p.user_id
           ),
           updated_entitlement AS (
             UPDATE vip_entitlements e
             SET number_id = NULL,
                 unlimited_otps = false,
                 talktime_remaining_seconds = 0
             FROM expired_number p
             WHERE e.user_id = p.user_id
               AND e.number_id = p.id
               AND e.period_ends_at < now() - interval '24 hours'
             RETURNING e.user_id
           )
           SELECT COUNT(*)::integer AS updated_numbers,
                  (SELECT COUNT(*)::integer FROM updated_entitlement) AS updated_entitlements
           FROM expired_number`,
          [number.id, number.user_id]
        );
        if (cleanup.rows[0].updated_numbers !== 1) {
          continue;
        }
        if (cleanup.rows[0].updated_entitlements !== 1) {
          errors.push({
            phoneNumber: number.phone_number,
            error: "The expired VIP entitlement could not be updated."
          });
          continue;
        }
        releasedCount += 1;
      } catch (error) {
        errors.push({
          phoneNumber: number.phone_number,
          error: error.message
        });
      }
    }

    return res.json({ releasedCount, errors });
  } catch (error) {
    return next(error);
  }
});

app.post("/admin/reset-users", adminLimiter, requireAdmin, async (req, res, next) => {
  if (!req.body || req.body.confirm !== true) {
    return res.status(400).json({ error: "Set confirm to true to reset all users and number assignments." });
  }

  let client;
  let transactionStarted = false;
  try {
    const [numbers, sipAccounts] = await Promise.all([
      pool.query(
        `SELECT telnyx_phone_number_id, telnyx_connection_id
         FROM phone_numbers
         WHERE user_id IS NOT NULL OR number_type = 'FREE_ASSIGNED'`
      ),
      pool.query("SELECT telnyx_connection_id FROM sip_accounts WHERE telnyx_connection_id IS NOT NULL")
    ]);
    const assignedCarrierNumbers = numbers.rows.filter(
      (number) => number.telnyx_phone_number_id && number.telnyx_connection_id
    );
    const connectionIds = new Set(
      [
        ...sipAccounts.rows.map((account) => account.telnyx_connection_id),
        ...numbers.rows.map((number) => number.telnyx_connection_id)
      ].filter(Boolean)
    );
    if ((assignedCarrierNumbers.length || connectionIds.size) && !TELNYX_API_KEY) {
      throw new TelnyxApiError(503, "Telnyx is unavailable for account cleanup. Please retry later.");
    }

    for (const number of assignedCarrierNumbers) {
      await updatePhoneNumberConnection(number.telnyx_phone_number_id, null);
    }
    for (const connectionId of connectionIds) {
      await deleteCredentialConnection(connectionId);
    }

    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    const resetNumbers = await client.query(
      `UPDATE phone_numbers
       SET user_id = NULL,
           number_type = CASE WHEN number_type = 'FREE_ASSIGNED' THEN 'FREE_POOL' ELSE number_type END,
           active = CASE WHEN number_type = 'FREE_ASSIGNED' THEN true ELSE active END,
           telnyx_connection_id = NULL
       WHERE user_id IS NOT NULL OR number_type = 'FREE_ASSIGNED'
       RETURNING id`
    );
    const deletedUsers = await client.query("DELETE FROM users RETURNING id");
    const deletedChallenges = await client.query("DELETE FROM phone_auth_challenges");
    await client.query("COMMIT");
    transactionStarted = false;
    return res.json({
      usersDeleted: deletedUsers.rowCount,
      numbersReset: resetNumbers.rowCount,
      phoneAuthChallengesDeleted: deletedChallenges.rowCount
    });
  } catch (error) {
    if (client && transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    if (client) client.release();
  }
});

function normalizeEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new TypeError("Enter a valid email address.");
  }
  return email;
}

function encryptedFields(value) {
  const { ciphertext, iv, tag } = encryptText(value, DATA_KEY);
  return [ciphertext, iv, tag];
}

function decryptBody(row) {
  return decryptText(
    row.body_ciphertext,
    row.body_iv,
    row.body_tag,
    DATA_KEY
  );
}

function decryptCode(row) {
  return decryptText(
    row.code_ciphertext,
    row.code_iv,
    row.code_tag,
    DATA_KEY
  );
}

function publicSipAccount(row) {
  return {
    domain: row.sip_domain,
    username: row.sip_username,
    password: decryptText(
      row.password_ciphertext,
      row.password_iv,
      row.password_tag,
      DATA_KEY
    ),
    connectionId: row.telnyx_connection_id,
    isVip: Boolean(row.is_vip)
  };
}

async function ensureTelnyxSipAccount(userId) {
  const existing = await pool.query(
    `UPDATE sip_accounts
     SET is_vip = true, updated_at = now()
     WHERE user_id = $1 AND telnyx_connection_id IS NOT NULL
     RETURNING sip_domain, sip_username, password_ciphertext, password_iv,
               password_tag, telnyx_connection_id, is_vip`,
    [userId]
  );
  if (existing.rowCount > 0) return publicSipAccount(existing.rows[0]);
  if (!TELNYX_API_KEY) throw new TelnyxApiError(503, "Telnyx SIP provisioning is not configured.");

  const sipDomain = "sip.telnyx.com";
  const username = `vs${crypto.randomBytes(15).toString("hex")}`;
  const password = crypto.randomBytes(32).toString("base64url");
  let connectionId = null;
  try {
    connectionId = await createCredentialConnection({ username, password, userId });
    const [ciphertext, iv, tag] = encryptedFields(password);
    const inserted = await pool.query(
      `INSERT INTO sip_accounts
       (user_id, sip_domain, sip_username, password_ciphertext, password_iv,
        password_tag, telnyx_connection_id, is_vip)
       VALUES ($1, $2, $3, $4, $5, $6, $7, true)
       ON CONFLICT (user_id) DO UPDATE SET
         sip_domain = EXCLUDED.sip_domain,
         sip_username = EXCLUDED.sip_username,
         password_ciphertext = EXCLUDED.password_ciphertext,
         password_iv = EXCLUDED.password_iv,
         password_tag = EXCLUDED.password_tag,
         telnyx_connection_id = EXCLUDED.telnyx_connection_id,
         is_vip = true,
         updated_at = now()
       WHERE sip_accounts.telnyx_connection_id IS NULL
       RETURNING sip_domain, sip_username, password_ciphertext, password_iv,
                 password_tag, telnyx_connection_id, is_vip`,
      [userId, sipDomain, username, ciphertext, iv, tag, connectionId]
    );
    if (inserted.rowCount > 0) return publicSipAccount(inserted.rows[0]);

    const concurrent = await pool.query(
      `SELECT sip_domain, sip_username, password_ciphertext, password_iv,
              password_tag, telnyx_connection_id, is_vip
       FROM sip_accounts WHERE user_id = $1 AND telnyx_connection_id IS NOT NULL`,
      [userId]
    );
    if (concurrent.rowCount === 0) {
      throw new Error("Telnyx SIP account could not be saved.");
    }
    await deleteCredentialConnection(connectionId);
    connectionId = null;
    return publicSipAccount(concurrent.rows[0]);
  } catch (error) {
    if (connectionId) {
      try {
        await deleteCredentialConnection(connectionId);
      } catch (cleanupError) {
        console.error(`Unable to remove an unused Telnyx SIP connection: ${cleanupError.message}`);
      }
    }
    throw error;
  }
}

function vipNumberResponse(row) {
  return {
    id: row.id,
    phoneNumber: row.phone_number,
    country: row.country,
    city: row.city,
    dialingCode: row.dialing_code,
    flag: row.flag,
    validUntil: row.vip_expires_at
  };
}

function isDollarOneNumber(number) {
  const isAtMostOneDollarOrUnspecified = (value) => {
    if (value == null || String(value).trim() === "") return true;
    const cost = Number.parseFloat(value);
    return Number.isFinite(cost) && cost <= 1.00;
  };
  return isAtMostOneDollarOrUnspecified(number.monthlyCost) &&
    isAtMostOneDollarOrUnspecified(number.upfrontCost);
}

function vipCatalogEntry(number, citySearch, requestedDisplayCountryCode = null) {
  const displayCountryCode = requestedDisplayCountryCode ||
    (citySearch && citySearch.key === "PUERTO_RICO" ? "PR" : number.countryCode);
  const country = COUNTRY_DETAILS[displayCountryCode] || COUNTRY_DETAILS[number.countryCode];
  return {
    id: number.phoneNumber,
    phoneNumber: number.phoneNumber,
    phone_number: number.phoneNumber,
    country: country.name,
    country_name: country.name,
    countryCode: displayCountryCode,
    country_code: displayCountryCode,
    cityKey: citySearch ? citySearch.key : "ALL",
    city: number.city || (citySearch && citySearch.city) || "",
    locality: number.locality,
    region: number.region || (citySearch && citySearch.administrativeArea) || "",
    state: number.region || (citySearch && citySearch.administrativeArea) || "",
    dialingCode: country.dialingCode,
    flag: countryFlag(displayCountryCode),
    number: number.phoneNumber,
    is_vip: true,
    tier: "vip",
    productId: VIP_PRODUCT_ID
  };
}

function queuedTelnyxNumberSearch(countryCode, options) {
  const request = telnyxAvailableNumberQueue.then(() =>
    searchAvailablePhoneNumbers(countryCode, options)
  );
  telnyxAvailableNumberQueue = request.then(() => undefined, () => undefined);
  return request;
}

function getVipCatalogCache(cacheKey) {
  const cached = vipCatalogCache.get(cacheKey);
  if (!cached) return null;
  if (Date.now() - cached.cachedAt >= VIP_CATALOG_CACHE_TTL_MS) {
    vipCatalogCache.delete(cacheKey);
    return null;
  }
  return cached;
}

function safeCitySearches(countryCode, cityKey = "ALL") {
  const country = String(countryCode || "").trim().toUpperCase();
  const key = String(cityKey || "ALL").trim().toUpperCase();
  if (!SAFE_COUNTRIES.includes(country)) {
    throw new TelnyxApiError(400, "VIP numbers are available only in the supported service countries.");
  }
  if (key === "ALL") return SAFE_CITY_SEARCHES.filter((search) => search.countryCode === country);
  const search = SAFE_CITY_SEARCHES.find((entry) => entry.key === key);
  if (!search || search.countryCode !== country) {
    throw new TelnyxApiError(400, "The selected city is not available in that country.");
  }
  return [search];
}

function vipCatalogSearches(countryCode, citySearch = null) {
  const code = String(countryCode || "").trim().toUpperCase();
  if ((citySearch && citySearch.key === "PUERTO_RICO") || code === "PR") {
    const puertoRico = citySearch || SAFE_CITY_SEARCHES.find((search) => search.key === "PUERTO_RICO");
    return [
      {
        countryCode: "US",
        displayCountryCode: "PR",
        nationalDestinationCode: "787",
        citySearch: puertoRico,
        limit: 10,
        fallbackGroup: "puerto-rico"
      },
      {
        countryCode: "US",
        displayCountryCode: "US",
        limit: 15,
        fallbackGroup: "puerto-rico",
        isFallback: true
      }
    ];
  }
  if (citySearch) {
    const broadLimit = citySearch.countryCode === "US" ? 20 : 15;
    return [{
      countryCode: citySearch.countryCode,
      displayCountryCode: citySearch.countryCode,
      administrativeArea: citySearch.administrativeArea,
      citySearch,
      limit: 15,
      fallbackGroup: citySearch.key
    }, {
      countryCode: citySearch.countryCode,
      displayCountryCode: citySearch.countryCode,
      limit: broadLimit,
      fallbackGroup: citySearch.key,
      isFallback: true
    }];
  }
  if (code === "ALL") {
    return [
      { countryCode: "US", displayCountryCode: "US", limit: 20 },
      { countryCode: "CA", displayCountryCode: "CA", limit: 10 }
    ];
  }
  return [{
    countryCode: code,
    displayCountryCode: code,
    limit: code === "US" ? 20 : 15
  }];
}

async function orderTelnyxVipNumber({
  phoneNumber = null,
  countryCode = null,
  cityKey = "ALL",
  connectionId
}) {
  const sipConnectionId = String(connectionId || "").trim();
  const messagingProfileId = String(process.env.TELNYX_MESSAGING_PROFILE_ID || "").trim();
  if (!sipConnectionId || !messagingProfileId) {
    throw new TelnyxApiError(503, "Telnyx number ordering is not configured.");
  }

  let candidate = null;
  if (phoneNumber) {
    const code = String(countryCode || "").trim().toUpperCase();
    const citySearch = cityKey === "ALL" ? null : safeCitySearches(code, cityKey)[0];
    const searches = vipCatalogSearches(code, citySearch);
    const normalizedPhoneNumber = normalizePhoneNumber(phoneNumber);
    for (const search of searches) {
      const available = await queuedTelnyxNumberSearch(search.countryCode, {
        limit: search.limit,
        phoneNumberType: null,
        features: [],
        ...(search.administrativeArea ? { administrativeArea: search.administrativeArea } : {}),
        ...(search.nationalDestinationCode
          ? { nationalDestinationCode: search.nationalDestinationCode }
          : {})
      });
      candidate = available.find((number) =>
        number.phoneNumber === normalizedPhoneNumber && isDollarOneNumber(number)
      ) || null;
      if (candidate) {
        const country = COUNTRY_DETAILS[search.displayCountryCode];
        candidate.country = country.name;
        candidate.countryCode = search.displayCountryCode;
        candidate.dialingCode = country.dialingCode;
        candidate.flag = countryFlag(search.displayCountryCode);
        candidate.cityKey = search.citySearch ? search.citySearch.key : "ALL";
        candidate.city = candidate.city || (search.citySearch && search.citySearch.city) || "";
        candidate.region = candidate.region ||
          (search.citySearch && search.citySearch.administrativeArea) || "";
        break;
      }
    }
    if (!candidate) {
      throw new TelnyxApiError(409, "The selected Telnyx number is no longer available.");
    }
  } else {
    const searches = vipCatalogSearches("ALL");
    for (const search of searches) {
      const available = await queuedTelnyxNumberSearch(search.countryCode, {
        limit: search.limit,
        phoneNumberType: null,
        features: []
      });
      const affordable = available.find(isDollarOneNumber);
      if (affordable) {
        const country = COUNTRY_DETAILS[search.displayCountryCode];
        candidate = {
          ...affordable,
          country: country.name,
          countryCode: search.displayCountryCode,
          dialingCode: country.dialingCode,
          flag: countryFlag(search.displayCountryCode),
          cityKey: "ALL"
        };
        break;
      }
    }
    if (!candidate) {
      throw new TelnyxApiError(404, "Telnyx has no available VIP numbers.");
    }
  }

  const order = await orderPhoneNumber({
    phoneNumber: candidate.phoneNumber,
    connectionId: sipConnectionId,
    messagingProfileId
  });
  const orderNumbers = order && order.phone_numbers;
  const orderedNumber = Array.isArray(orderNumbers)
    ? orderNumbers.find((number) => number.phone_number === candidate.phoneNumber) || orderNumbers[0]
    : null;
  const telnyxPhoneNumberId = orderedNumber && (orderedNumber.id || orderedNumber.phone_number_id);
  if (!orderedNumber || !orderedNumber.phone_number || !telnyxPhoneNumberId) {
    throw new TelnyxApiError(502, "Telnyx did not return the ordered phone number.");
  }

  return {
    ...candidate,
    phoneNumber: normalizePhoneNumber(orderedNumber.phone_number),
    telnyxPhoneNumberId: String(telnyxPhoneNumberId)
  };
}

async function fulfillVipPurchase({
  tokenHash,
  userId,
  productId,
  requestedNumberId = null,
  requestedPhoneNumber = null,
  requestedCountryCode = null,
  requestedCityKey = "ALL"
}) {
  const client = await pool.connect();
  let transactionStarted = false;
  let attachedNumberId = null;
  let newlyOrderedNumber = null;
  try {
    await client.query("BEGIN");
    transactionStarted = true;
    const purchase = await client.query(
      `SELECT user_id, product_id, number_id, requested_number_id,
              requested_phone_number, requested_country_code, requested_city_key, status
       FROM vip_purchases WHERE purchase_token_hash = $1 FOR UPDATE`,
      [tokenHash]
    );
    if (purchase.rowCount === 0) throw new Error("The verified VIP purchase could not be saved.");
    if (purchase.rows[0].user_id !== userId || purchase.rows[0].product_id !== productId) {
      throw new TelnyxApiError(409, "This Play purchase has already been applied to another account.");
    }
    const preferredNumberId = requestedNumberId || purchase.rows[0].requested_number_id || null;
    const preferredPhoneNumber = requestedPhoneNumber || purchase.rows[0].requested_phone_number || null;
    const preferredCountryCode = requestedCountryCode || purchase.rows[0].requested_country_code || null;
    const preferredCityKey = requestedCityKey || purchase.rows[0].requested_city_key || "ALL";

    if (purchase.rows[0].status === "active" && purchase.rows[0].number_id) {
      const active = await client.query(
        `SELECT id, phone_number, country, city, dialing_code, flag, vip_expires_at, active
         FROM phone_numbers WHERE id = $1 AND user_id = $2`,
        [purchase.rows[0].number_id, userId]
      );
      if (active.rowCount > 0) {
        if (!active.rows[0].active ||
            (active.rows[0].vip_expires_at && new Date(active.rows[0].vip_expires_at).getTime() <= Date.now())) {
          await client.query("COMMIT");
          transactionStarted = false;
          return { status: "expired" };
        }
        await client.query("COMMIT");
        transactionStarted = false;
        const sipAccount = await ensureTelnyxSipAccount(userId);
        return { status: "active", number: vipNumberResponse(active.rows[0]), sipConfig: sipAccount };
      }
    }

    if (preferredNumberId) {
      await client.query("COMMIT");
      transactionStarted = false;
      return { status: "pending_provision" };
    }

    const available = preferredNumberId
      ? await client.query(
          `SELECT id, phone_number, country, city, dialing_code, flag, telnyx_phone_number_id
           FROM phone_numbers
           WHERE id = $1 AND user_id IS NULL AND active
             AND number_type IN ('FREE_POOL', 'VIP_PRIVATE')
             AND telnyx_phone_number_id IS NOT NULL
             AND (vip_expires_at IS NULL OR vip_expires_at > now())
           LIMIT 1 FOR UPDATE SKIP LOCKED`,
          [preferredNumberId]
        )
      : { rows: [] };
    let number = available.rows[0] || null;
    if (preferredNumberId && !number) {
      await client.query("COMMIT");
      transactionStarted = false;
      return { status: "pending_provision" };
    }
    const shouldProvision = Boolean(preferredPhoneNumber) ||
      process.env.AUTO_PROVISION_TELNYX === "true";
    if (!number && !shouldProvision) {
      await client.query("COMMIT");
      transactionStarted = false;
      return { status: "pending_provision" };
    }

    const sipAccount = await ensureTelnyxSipAccount(userId);
    if (!number) {
      newlyOrderedNumber = await orderTelnyxVipNumber({
        phoneNumber: preferredPhoneNumber,
        countryCode: preferredCountryCode,
        cityKey: preferredCityKey,
        connectionId: sipAccount.connectionId
      });
      attachedNumberId = newlyOrderedNumber.telnyxPhoneNumberId;
      await updatePhoneNumberConnection(attachedNumberId, sipAccount.connectionId);
      const inserted = await client.query(
        `INSERT INTO phone_numbers
         (id, user_id, phone_number, country, city, dialing_code, flag, number_type,
          telnyx_phone_number_id, telnyx_connection_id, vip_expires_at,
          monthly_call_limit_seconds, remaining_call_seconds, call_period_started_at,
          is_vip, tier, product_id, active)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'VIP_PRIVATE', $8, $9,
                 now() + interval '30 days', $10, $11, now(), true, 'vip', $12, true)
         ON CONFLICT (phone_number) DO UPDATE SET
           user_id = EXCLUDED.user_id,
           country = EXCLUDED.country,
           city = EXCLUDED.city,
           dialing_code = EXCLUDED.dialing_code,
           flag = EXCLUDED.flag,
           number_type = 'VIP_PRIVATE',
           telnyx_phone_number_id = EXCLUDED.telnyx_phone_number_id,
           telnyx_connection_id = EXCLUDED.telnyx_connection_id,
           vip_expires_at = EXCLUDED.vip_expires_at,
           monthly_call_limit_seconds = EXCLUDED.monthly_call_limit_seconds,
           remaining_call_seconds = EXCLUDED.remaining_call_seconds,
           call_period_started_at = EXCLUDED.call_period_started_at,
           is_vip = true,
           tier = 'vip',
           product_id = EXCLUDED.product_id,
           active = true
         WHERE phone_numbers.user_id IS NULL
         RETURNING id, phone_number, country, city, dialing_code, flag, vip_expires_at`,
        [
          crypto.randomUUID(),
          userId,
          newlyOrderedNumber.phoneNumber,
          newlyOrderedNumber.country,
          newlyOrderedNumber.city,
          newlyOrderedNumber.dialingCode,
          newlyOrderedNumber.flag,
          newlyOrderedNumber.telnyxPhoneNumberId,
          sipAccount.connectionId,
          MONTHLY_CALL_LIMIT_SECONDS,
          MONTHLY_CALL_LIMIT_SECONDS,
          VIP_PRODUCT_ID
        ]
      );
      if (inserted.rowCount === 0) throw new Error("The ordered VIP number is already assigned.");
      number = inserted.rows[0];
    } else {
      attachedNumberId = number.telnyx_phone_number_id;
      await updatePhoneNumberConnection(attachedNumberId, sipAccount.connectionId);
      const assigned = await client.query(
        `UPDATE phone_numbers
         SET user_id = $1, telnyx_connection_id = $2,
             vip_expires_at = now() + interval '30 days',
             monthly_call_limit_seconds = $5,
             remaining_call_seconds = $5,
             call_period_started_at = now(),
             number_type = 'VIP_PRIVATE', is_vip = true, tier = 'vip', product_id = $4
         WHERE id = $3 AND user_id IS NULL AND active
           AND number_type IN ('FREE_POOL', 'VIP_PRIVATE')
         RETURNING id, phone_number, country, city, dialing_code, flag, vip_expires_at`,
        [userId, sipAccount.connectionId, number.id, VIP_PRODUCT_ID, MONTHLY_CALL_LIMIT_SECONDS]
      );
      if (assigned.rowCount === 0) throw new Error("The VIP number could not be assigned.");
      number = assigned.rows[0];
    }

    await client.query(
      `UPDATE vip_purchases
       SET number_id = $1, status = 'active'
       WHERE purchase_token_hash = $2`,
      [number.id, tokenHash]
    );
    await client.query(
      `INSERT INTO vip_entitlements
       (user_id, number_id, monthly_talktime_seconds, talktime_remaining_seconds,
        unlimited_otps, period_started_at, period_ends_at)
       VALUES ($1, $2, $3, $3, true, now(), now() + interval '30 days')
       ON CONFLICT (user_id) DO UPDATE
       SET number_id = EXCLUDED.number_id,
           monthly_talktime_seconds = EXCLUDED.monthly_talktime_seconds,
           talktime_remaining_seconds = EXCLUDED.talktime_remaining_seconds,
           unlimited_otps = true,
           period_started_at = EXCLUDED.period_started_at,
           period_ends_at = EXCLUDED.period_ends_at`,
      [userId, number.id, MONTHLY_CALL_LIMIT_SECONDS]
    );
    await client.query(
      `UPDATE vip_purchase_audit_logs
       SET purchased_number = $1
       WHERE purchase_token_hash = $2 AND user_id = $3`,
      [number.phone_number, tokenHash, userId]
    );
    await client.query("COMMIT");
    transactionStarted = false;
    attachedNumberId = null;
    newlyOrderedNumber = null;
    return { status: "active", number: vipNumberResponse(number), sipConfig: sipAccount };
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    if (newlyOrderedNumber) {
      try {
        await updatePhoneNumberConnection(newlyOrderedNumber.telnyxPhoneNumberId, null);
      } catch (cleanupError) {
        console.error(`Unable to detach an unassigned ordered VIP number: ${cleanupError.message}`);
      }
      try {
        await pool.query(
          `INSERT INTO phone_numbers
           (id, phone_number, country, city, dialing_code, flag, number_type,
            telnyx_phone_number_id, active)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'VIP_PRIVATE', $8, true)
           ON CONFLICT (phone_number) DO NOTHING`,
          [
            crypto.randomUUID(),
            newlyOrderedNumber.phoneNumber,
            newlyOrderedNumber.country,
            newlyOrderedNumber.city,
            newlyOrderedNumber.dialingCode,
            newlyOrderedNumber.flag,
            newlyOrderedNumber.telnyxPhoneNumberId
          ]
        );
      } catch (saveError) {
        console.error(`Unable to save the ordered VIP number for retry: ${saveError.message}`);
      }
    } else if (attachedNumberId) {
      try {
        await updatePhoneNumberConnection(attachedNumberId, null);
      } catch (cleanupError) {
        console.error(`Unable to detach an unassigned VIP Telnyx number: ${cleanupError.message}`);
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

let telnyxSyncStatus = { lastSuccessAt: null, importedNumbers: 0, skippedNumbers: 0 };

async function syncTelnyxInventory() {
  const providerNumbers = await listPurchasedNumbers();
  const records = [];
  let skippedNumbers = 0;
  for (const providerNumber of providerNumbers) {
    try {
      const record = inventoryRecord(providerNumber, TELNYX_VIP_TAG);
      if (record) records.push(record);
      else skippedNumbers += 1;
    } catch (error) {
      if (!(error instanceof TypeError)) throw error;
      skippedNumbers += 1;
    }
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const record of records) {
      await client.query(
        `INSERT INTO phone_numbers
         (id, phone_number, country, city, dialing_code, flag, number_type,
          telnyx_phone_number_id, is_vip, tier, product_id, active)
         VALUES ($1, $2, $3, $4, $5, $6, 'VIP_PRIVATE', $7, true, 'vip', $8, true)
         ON CONFLICT (phone_number) DO UPDATE SET
           telnyx_phone_number_id = EXCLUDED.telnyx_phone_number_id,
           country = EXCLUDED.country,
           city = EXCLUDED.city,
           dialing_code = EXCLUDED.dialing_code,
           flag = EXCLUDED.flag,
           number_type = CASE
             WHEN phone_numbers.user_id IS NULL THEN EXCLUDED.number_type
             ELSE phone_numbers.number_type
           END,
           is_vip = CASE WHEN phone_numbers.user_id IS NULL THEN true ELSE phone_numbers.is_vip END,
           tier = CASE WHEN phone_numbers.user_id IS NULL THEN 'vip' ELSE phone_numbers.tier END,
           product_id = CASE
             WHEN phone_numbers.user_id IS NULL THEN EXCLUDED.product_id
             ELSE phone_numbers.product_id
           END,
           active = true`,
        [
          crypto.randomUUID(),
          record.phoneNumber,
          record.country,
          record.city,
          record.dialingCode,
          record.flag,
          record.telnyxPhoneNumberId,
          VIP_PRODUCT_ID
        ]
      );
    }
    await client.query(
      `UPDATE phone_numbers SET active = false
       WHERE telnyx_phone_number_id IS NOT NULL
         AND NOT (telnyx_phone_number_id = ANY($1::text[]))`,
      [records.map((record) => record.telnyxPhoneNumberId)]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }

  telnyxSyncStatus = {
    lastSuccessAt: new Date().toISOString(),
    importedNumbers: records.length,
    skippedNumbers
  };
  console.log(`Telnyx inventory sync completed: ${records.length} active numbers.`);
  return telnyxSyncStatus;
}

app.get("/", (_req, res) => {
  return res.status(200).json({ status: "ok" });
});

app.get("/health", async (_req, res, next) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      status: "ok",
      telnyx: {
        configured: Boolean(TELNYX_API_KEY),
        webhookConfigured: Boolean(TELNYX_PUBLIC_KEY),
        messagingProfileConfigured: Boolean(String(process.env.TELNYX_MESSAGING_PROFILE_ID || "").trim()),
        outboundVoiceProfileConfigured: Boolean(
          String(
            process.env.TELNYX_OUTBOUND_VOICE_PROFILE_ID ||
            process.env.TELNYX_OUTBOUND_PROFILE_ID ||
            ""
          ).trim()
        ),
        lastInventorySync: telnyxSyncStatus.lastSuccessAt
      }
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/phone/request", phoneOtpRequestLimiter, async (req, res, next) => {
  let phoneNumber;
  try {
    phoneNumber = normalizePhoneNumber(req.body?.phoneNumber);
  } catch (error) {
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }

  const code = createPhoneOtp();
  const codeHash = hashPhoneOtp(phoneNumber, code, DATA_KEY);
  try {
    const challenge = await pool.query(
      `INSERT INTO phone_auth_challenges (phone_number, code_hash, expires_at, attempts, sent_at)
       VALUES ($1, $2, now() + interval '10 minutes', 0, now())
       ON CONFLICT (phone_number) DO UPDATE SET
         code_hash = EXCLUDED.code_hash,
         expires_at = EXCLUDED.expires_at,
         attempts = 0,
         sent_at = now()
       WHERE phone_auth_challenges.sent_at <= now() - interval '60 seconds'
       RETURNING phone_number`,
      [phoneNumber, codeHash]
    );
    if (challenge.rowCount === 0) {
      return res.status(429).json({ error: "Please wait before requesting another code." });
    }

    try {
      await sendSms({
        to: phoneNumber,
        text: `Your Infinit eSIM sign-in code is ${code}. It expires in 10 minutes.`
      });
    } catch (error) {
      try {
        await pool.query(
          "DELETE FROM phone_auth_challenges WHERE phone_number = $1 AND code_hash = $2",
          [phoneNumber, codeHash]
        );
      } catch (cleanupError) {
        console.error(`Unable to remove an unsent phone sign-in challenge: ${cleanupError.message}`);
      }
      return next(error);
    }
    return res.json({ sent: true, expiresInSeconds: 600 });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/auth/guest", authLimiter, async (req, res, next) => {
  const deviceId = String(req.body?.device_id || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(deviceId)) {
    return res.status(400).json({ error: "device_id must be a valid UUID." });
  }

  try {
    const result = await pool.query(
      `INSERT INTO users (id, email, password_hash, device_id)
       VALUES ($1, NULL, NULL, $2)
       ON CONFLICT (device_id) DO UPDATE SET device_id = EXCLUDED.device_id
       RETURNING id, email, phone_number, credits, token_version`,
      [crypto.randomUUID(), deviceId]
    );
    const user = result.rows[0];
    const hasVipNumber = await userHasActiveVipNumber(user.id);
    return res.json({
      token: createToken(user),
      profile: publicProfile(user, false, hasVipNumber)
    });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/auth/phone/verify", phoneOtpVerifyLimiter, async (req, res, next) => {
  let phoneNumber;
  try {
    phoneNumber = normalizePhoneNumber(req.body?.phoneNumber);
  } catch (error) {
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }
  const code = String(req.body?.code || "").trim();
  if (!/^\d{6}$/.test(code)) {
    return res.status(400).json({ error: "Enter the 6-digit verification code." });
  }

  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("BEGIN");
    transactionStarted = true;
    const challenge = await client.query(
      `SELECT code_hash, expires_at, attempts
       FROM phone_auth_challenges
       WHERE phone_number = $1
       FOR UPDATE`,
      [phoneNumber]
    );
    if (challenge.rowCount === 0) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(401).json({ error: "The verification code is invalid or expired." });
    }

    const row = challenge.rows[0];
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await client.query("DELETE FROM phone_auth_challenges WHERE phone_number = $1", [phoneNumber]);
      await client.query("COMMIT");
      transactionStarted = false;
      return res.status(401).json({ error: "The verification code is invalid or expired." });
    }

    if (Number(row.attempts) >= 5) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(401).json({ error: "The verification code is invalid or expired." });
    }

    if (!safeEqual(hashPhoneOtp(phoneNumber, code, DATA_KEY), row.code_hash)) {
      const attempts = Number(row.attempts) + 1;
      await client.query(
        "UPDATE phone_auth_challenges SET attempts = $2 WHERE phone_number = $1",
        [phoneNumber, attempts]
      );
      await client.query("COMMIT");
      transactionStarted = false;
      return res.status(401).json({ error: "The verification code is invalid or expired." });
    }

    await client.query("DELETE FROM phone_auth_challenges WHERE phone_number = $1", [phoneNumber]);
    const result = await client.query(
      `INSERT INTO users (id, email, password_hash, phone_number, phone_verified_at)
       VALUES ($1, NULL, NULL, $2, now())
       ON CONFLICT (phone_number) DO UPDATE SET phone_verified_at = now()
       RETURNING id, email, phone_number, credits, token_version`,
      [crypto.randomUUID(), phoneNumber]
    );
    await client.query("COMMIT");
    transactionStarted = false;
    const user = result.rows[0];
    const hasVipNumber = await userHasActiveVipNumber(user.id);
    return res.json({
      token: createToken(user),
      profile: publicProfile(user, false, hasVipNumber)
    });
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.post("/api/auth/register", authLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    if (password.length < 12 || Buffer.byteLength(password) > 72) {
      return res.status(400).json({ error: "Password must be 12–72 bytes." });
    }
    const id = crypto.randomUUID();
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3) RETURNING id, email, phone_number, credits, token_version",
      [id, email, passwordHash]
    );
    const user = result.rows[0];
    return res.status(201).json({
      token: createToken(user),
      profile: publicProfile(user)
    });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "An account already exists for that email." });
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email);
    const result = await pool.query(
      "SELECT id, email, phone_number, password_hash, credits, token_version, two_factor_enabled FROM users WHERE email = $1",
      [email]
    );
    const user = result.rows[0];
    const valid = await bcrypt.compare(String(req.body.password || ""), user?.password_hash || dummyPasswordHash);
    if (!user || !valid) return res.status(401).json({ error: "Email or password is incorrect." });

    if (user.two_factor_enabled) {
      const code = String(crypto.randomInt(100000, 1000000));
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
      await pool.query(
        "UPDATE users SET two_factor_code = $1, two_factor_expires_at = $2 WHERE id = $3",
        [code, expiresAt, user.id]
      );

      try {
        await sendBrevoEmail({
          to: email,
          subject: "Your Login Verification Code",
          text: `Your login verification code is: ${code}. It expires in 10 minutes.`
        });
      } catch (brevoError) {
        await pool.query(
          "UPDATE users SET two_factor_code = NULL, two_factor_expires_at = NULL WHERE id = $1",
          [user.id]
        );
        console.error("2FA Brevo email failed:", brevoError.message);
        return res.status(503).json({ error: "Login verification email could not be sent." });
      }

      return res.json({ requires2fa: true, email });
    }

    const hasVipNumber = await userHasActiveVipNumber(user.id);
    return res.json({
      token: createToken(user),
      profile: publicProfile(user, false, hasVipNumber)
    });
  } catch (error) {
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }
});

app.post("/api/auth/password/forgot", authLimiter, async (req, res, next) => {
  const { email } = req.body;
  if (!email || !email.includes("@")) return res.status(400).json({ error: "Invalid email." });

  try {
    const user = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
    if (user.rowCount === 0) return res.status(404).json({ error: "Email not found." });

    const code = String(crypto.randomInt(100000, 1000000));
    resetCodes.set(email, { code, expiresAt: Date.now() + 10 * 60 * 1000 });

    const message = {
      to: email,
      subject: "Your Password Reset Code",
      text: `Your password reset code is: ${code}. It expires in 10 minutes.`
    };

    if (process.env.BREVO_API_KEY) {
      try {
        await sendBrevoEmail(message);
      } catch (brevoError) {
        console.error("Brevo password-reset email failed:", brevoError.message);
        if (!resend) {
          resetCodes.delete(email);
          return res.status(503).json({ error: "Password reset email could not be sent. Please try again." });
        }
        try {
          const result = await resend.emails.send({
            ...message,
            from: "Infinit eSIM <verify@virtualsim.pro>"
          });
          if (result.error) throw result.error;
        } catch (fallbackError) {
          resetCodes.delete(email);
          console.error("Resend password-reset fallback failed:", fallbackError.message);
          return res.status(503).json({ error: "Password reset email could not be sent. Please try again." });
        }
      }
    } else if (smtpTransporter) {
      try {
        await smtpTransporter.sendMail({
          ...message,
          from: process.env.SMTP_FROM || `"Infinit eSIM" <${process.env.SMTP_USER}>`
        });
      } catch (smtpError) {
        console.error("SMTP password-reset email failed:", smtpError.message);
        if (!resend) {
          resetCodes.delete(email);
          return res.status(503).json({ error: "Password reset email could not be sent. Please try again." });
        }
        try {
          const result = await resend.emails.send({
            ...message,
            from: "Infinit eSIM <verify@virtualsim.pro>"
          });
          if (result.error) throw result.error;
        } catch (fallbackError) {
          resetCodes.delete(email);
          console.error("Resend password-reset fallback failed:", fallbackError.message);
          return res.status(503).json({ error: "Password reset email could not be sent. Please try again." });
        }
      }
    } else if (resend) {
      await resend.emails.send({
        ...message,
        from: "Infinit eSIM <verify@virtualsim.pro>"
      });
    } else {
      console.log(`Development reset code: ${code}`);
    }

    return res.json({ message: "Code sent." });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/auth/password/reset", authLimiter, async (req, res, next) => {
  const { email, code, newPassword } = req.body;
  const record = resetCodes.get(email);
  if (!record || record.code !== code || Date.now() > record.expiresAt) {
    return res.status(400).json({ error: "Invalid or expired code." });
  }
  if (typeof newPassword !== "string" ||
      newPassword.length < 12 ||
      Buffer.byteLength(newPassword) > 72) {
    return res.status(400).json({ error: "Password must be 12–72 bytes." });
  }

  try {
    const hashedPassword = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE users SET password_hash = $1 WHERE email = $2", [hashedPassword, email]);
    resetCodes.delete(email);
    return res.json({ success: true });
  } catch (error) {
    return next(error);
  }
});

async function userHasActiveVipNumber(userId) {
  const result = await pool.query(
    `SELECT EXISTS (
       SELECT 1 FROM phone_numbers
       WHERE user_id = $1 AND active AND number_type = 'VIP_PRIVATE'
         AND (vip_expires_at IS NULL OR vip_expires_at > now())
     ) AS has_vip`,
    [userId]
  );
  return Boolean(result.rows[0]?.has_vip);
}

function publicProfile(user, vipAvailable = false, hasVipNumber = false) {
  return {
    id: user.id,
    email: user.email || user.phone_number,
    credits: user.credits,
    vipAvailable,
    hasVipNumber
  };
}

app.get("/api/auth/2fa/status", authenticate, async (req, res, next) => {
  try {
    return res.json({ twoFactorEnabled: Boolean(req.user.two_factor_enabled) });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/auth/2fa/toggle", authenticate, async (req, res, next) => {
  try {
    const enabled = req.body?.enabled;
    if (typeof enabled !== "boolean") {
      return res.status(400).json({ error: "The enabled field must be a boolean." });
    }
    if (enabled && !req.user.email) {
      return res.status(400).json({ error: "Email 2FA requires an email account." });
    }
    if (enabled && (!process.env.BREVO_API_KEY ||
        !(process.env.BREVO_SENDER_EMAIL || process.env.SMTP_USER))) {
      return res.status(503).json({ error: "Email 2FA is not configured." });
    }
    await pool.query(
      "UPDATE users SET two_factor_enabled = $1, two_factor_code = NULL, two_factor_expires_at = NULL WHERE id = $2",
      [enabled, req.user.id]
    );
    return res.json({ success: true, twoFactorEnabled: enabled });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/auth/2fa/verify", authLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const code = String(req.body?.code || "").trim();
    if (!/^\d{6}$/.test(code)) {
      return res.status(400).json({ error: "Email and 2FA code are required." });
    }
    const result = await pool.query(
      `UPDATE users
       SET two_factor_code = NULL, two_factor_expires_at = NULL
       WHERE email = $1 AND two_factor_enabled AND two_factor_code = $2
         AND two_factor_expires_at > now()
       RETURNING id, email, phone_number, credits, token_version`,
      [email, code]
    );
    const user = result.rows[0];
    if (!user) {
      return res.status(400).json({ error: "Invalid or expired 2FA code." });
    }
    const hasVipNumber = await userHasActiveVipNumber(user.id);
    return res.json({
      token: createToken(user),
      profile: publicProfile(user, false, hasVipNumber)
    });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/profile", authenticate, async (req, res, next) => {
  try {
    const [available, vip] = await Promise.all([
      pool.query("SELECT EXISTS (SELECT 1 FROM phone_numbers WHERE user_id IS NULL AND active AND number_type = 'VIP_PRIVATE' AND telnyx_phone_number_id IS NOT NULL AND (vip_expires_at IS NULL OR vip_expires_at > now())) AS available"),
      pool.query("SELECT EXISTS (SELECT 1 FROM phone_numbers WHERE user_id = $1 AND active AND number_type = 'VIP_PRIVATE' AND (vip_expires_at IS NULL OR vip_expires_at > now())) AS has_vip", [req.user.id])
    ]);
    return res.json({
      profile: publicProfile(
        req.user,
        Boolean(available.rows[0].available),
        Boolean(vip.rows[0].has_vip)
      )
    });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/numbers", authenticate, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT country, city, dialing_code, phone_number, flag, active
       FROM phone_numbers
       WHERE active = true AND user_id = $1 AND number_type = 'VIP_PRIVATE'
         AND (vip_expires_at IS NULL OR vip_expires_at > now())
       ORDER BY country, phone_number`,
      [req.user.id]
    );
    const numbers = result.rows.map((row) => ({
      country: row.country,
      city: row.city,
      dialingCode: row.dialing_code,
      number: row.phone_number,
      flag: row.flag,
      label: "VIP_PRIVATE",
      active: row.active,
      is_vip: true,
      tier: "vip",
      productId: VIP_PRODUCT_ID
    }));
    return res.json({
      numbers
    });
  } catch (error) {
    return next(error);
  }
});

app.post(["/api/numbers/unlock-vip", "/api/vip/purchase"], authenticate, (_req, res) => {
  return res.status(410).json({
    error: "VIP SIM numbers must be purchased through Google Play Billing."
  });
});

async function getVipNumbersHandler(_req, res, next) {
  try {
    const databaseNumbers = await pool.query(
      `SELECT id, country, city, dialing_code, phone_number, flag
       FROM phone_numbers
       WHERE user_id IS NULL AND active AND number_type IN ('FREE_POOL', 'VIP_PRIVATE')
         AND telnyx_phone_number_id IS NOT NULL
         AND (vip_expires_at IS NULL OR vip_expires_at > now())
       ORDER BY created_at, id`
    );
    const numbers = databaseNumbers.rows.map((row) => ({
      id: row.id,
      country: row.country,
      city: row.city,
      dialingCode: row.dialing_code,
      number: row.phone_number,
      flag: row.flag,
      is_vip: true,
      tier: "vip",
      productId: VIP_PRODUCT_ID
    }));

    res.set("Cache-Control", "no-store");
    res.json({ numbers });
  } catch (error) {
    next(error);
  }
}

app.get("/api/vip/numbers", authenticate, getVipNumbersHandler);
app.get("/api/vip/available", authenticate, getVipNumbersHandler);
app.get("/api/numbers/vip", authenticate, getVipNumbersHandler);

app.get("/api/numbers/available", async (req, res, next) => {
  res.set("Cache-Control", "no-store");
  const countryCode = String(req.query.country_code || "ALL").trim().toUpperCase();
  const cityKey = String(req.query.city || "ALL").trim().toUpperCase();
  if (countryCode !== "ALL" && !SAFE_COUNTRIES.includes(countryCode)) {
    return res.status(400).json({ error: "VIP numbers are available only in the United States, Canada, and Puerto Rico." });
  }
  const selectedCity = cityKey === "ALL"
    ? null
    : SAFE_CITY_SEARCHES.find((search) => search.key === cityKey);
  if (cityKey !== "ALL" && !selectedCity) {
    return res.status(400).json({ error: "The selected city is not supported." });
  }
  if (selectedCity && countryCode !== "ALL" && selectedCity.countryCode !== countryCode) {
    return res.status(400).json({ error: "The selected city is not available in that country." });
  }
  try {
    const cacheKey = `${countryCode}:${cityKey}`;
    const respond = (numbers, source) => {
      res.set("Cache-Control", "no-store");
      res.set("X-VIP-Catalog-Source", source);
      return res.json({ numbers });
    };
    const cached = getVipCatalogCache(cacheKey);
    if (cached) return respond(cached.numbers, "cache");

    let refreshPromise = vipCatalogRefreshes.get(cacheKey);
    if (!refreshPromise) {
      refreshPromise = (async () => {
        const searches = vipCatalogSearches(countryCode, selectedCity);
        const numbersByPhone = new Map();
        const errors = [];
        let fallbackSucceeded = false;
        for (const search of searches) {
          const searchLabel = [
            search.countryCode,
            search.nationalDestinationCode
              ? `NDC ${search.nationalDestinationCode}`
              : null,
            search.administrativeArea
              ? `area ${search.administrativeArea}`
              : null,
            search.isFallback ? "country-wide fallback" : null
          ].filter(Boolean).join(" ");
          try {
            const available = await queuedTelnyxNumberSearch(search.countryCode, {
              limit: search.limit,
              phoneNumberType: null,
              features: [],
              ...(search.administrativeArea
                ? { administrativeArea: search.administrativeArea }
                : {}),
              ...(search.nationalDestinationCode
                ? { nationalDestinationCode: search.nationalDestinationCode }
                : {})
            });
            if (search.isFallback) fallbackSucceeded = true;
            const affordable = available.filter(isDollarOneNumber);
            if (available.length === 0) {
              console.error(`Telnyx VIP number search returned 0 numbers for ${searchLabel}.`);
            } else if (affordable.length === 0) {
              console.error(`Telnyx VIP number search returned 0 affordable numbers for ${searchLabel}.`);
            }
            for (const number of affordable) {
              const entry = vipCatalogEntry(
                number,
                search.citySearch,
                search.displayCountryCode
              );
              numbersByPhone.set(entry.phoneNumber, entry);
            }
            if (search.fallbackGroup && affordable.length > 0) break;
          } catch (error) {
            errors.push(error);
            console.error(
              `Telnyx available-phone-number search failed (HTTP ${error.status || "network"}) for ${searchLabel}: ${error.responseBody || error.message}`
            );
          }
        }
        return {
          numbers: [...numbersByPhone.values()],
          errors,
          fallbackSucceeded
        };
      })()
        .then((result) => {
          if (result.numbers.length > 0 || result.errors.length === 0 || result.fallbackSucceeded) {
            vipCatalogCache.set(cacheKey, {
              numbers: result.numbers,
              cachedAt: Date.now()
            });
          }
          return result;
        })
        .finally(() => {
          if (vipCatalogRefreshes.get(cacheKey) === refreshPromise) {
            vipCatalogRefreshes.delete(cacheKey);
          }
        });
      vipCatalogRefreshes.set(cacheKey, refreshPromise);
    }

    let timeoutId;
    const timeoutResult = new Promise((resolve) => {
      timeoutId = setTimeout(
        () => resolve({ type: "timeout" }),
        VIP_CATALOG_SEARCH_TIMEOUT_MS
      );
    });
    const result = await Promise.race([
      refreshPromise.then(
        (value) => ({ type: "success", value }),
        (error) => ({ type: "error", error })
      ),
      timeoutResult
    ]);
    clearTimeout(timeoutId);

    if (result.type === "timeout") {
      console.error(`Telnyx VIP number search exceeded ${VIP_CATALOG_SEARCH_TIMEOUT_MS}ms.`);
      const fallback = getVipCatalogCache(cacheKey);
      if (fallback) {
        return respond(fallback.numbers, "cache");
      }
      return res.status(503).json({ numbers: [] });
    }
    if (result.type === "error") {
      console.error(
        `Telnyx VIP catalog refresh failed (HTTP ${result.error.status || "network"}): ${result.error.responseBody || result.error.message}`
      );
      const fallback = getVipCatalogCache(cacheKey);
      if (fallback) {
        return respond(fallback.numbers, "cache");
      }
      return res.status(503).json({ numbers: [] });
    }
    if (result.value.errors.length > 0 && result.value.numbers.length === 0) {
      const fallback = getVipCatalogCache(cacheKey);
      if (fallback) {
        return respond(fallback.numbers, "cache");
      }
      if (result.value.errors.some((error) =>
        /10014|no numbers found for the given filters/i.test(
          `${error.responseBody || ""} ${error.message || ""}`
        )
      )) {
        return respond([], "partial");
      }
      return res.status(503).json({ numbers: [] });
    }
    return respond(result.value.numbers, result.value.errors.length > 0 ? "partial" : "live");
  } catch (error) {
    return next(error);
  }
});

app.post(["/api/numbers/claim-free", "/api/numbers/claim"], authenticate, (_req, res) => {
  return res.status(410).json({
    error: "Free SIM claiming is disabled. Choose a VIP SIM and purchase it through Google Play."
  });
});

app.get("/api/messages", authenticate, async (req, res, next) => {
  try {
    if (!await userHasActiveVipNumber(req.user.id)) {
      return res.status(403).json({ error: "Purchase an active VIP SIM to unlock the OTP Vault." });
    }
    const result = await pool.query(
      `SELECT id, sender, body_ciphertext, body_iv, body_tag, code_ciphertext,
              code_iv, code_tag, created_at
       FROM sms_messages
       WHERE user_id = $1 AND created_at > now() - interval '24 hours'
       ORDER BY created_at DESC
       LIMIT 100`,
      [req.user.id]
    );
    const messages = result.rows.map((row) => {
      const message = decryptBody(row);
      return {
        id: row.id,
        sender: row.sender,
        service: row.sender,
        time: row.created_at.toISOString(),
        code: decryptCode(row),
        message,
        flag: "✉️"
      };
    });
    if (STAGING_SHARED_FREE_NUMBERS_ENABLED) {
      messages.unshift({
        id: "staging-shared-free-test-message",
        sender: "VirtualSIM Test",
        service: "STAGING SYNTHETIC TEST",
        time: new Date().toISOString(),
        code: "246810",
        message: "Synthetic staging-only OTP for testing. This message is not from Telnyx or a third-party service.",
        flag: "🧪"
      });
    }
    return res.json({ messages });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/voip/call-authorize", authenticate, async (req, res, next) => {
  let destination;
  try {
    destination = normalizePhoneNumber(req.body.destination);
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
  if (BLOCKED_CALL_PREFIXES.some((prefix) => destination.startsWith(prefix))) {
    return res.status(403).json({ error: "Calls to premium or high-risk number prefixes are blocked." });
  }

  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("BEGIN");
    transactionStarted = true;
    const activeNumber = await client.query(
      `SELECT id, remaining_call_seconds
       FROM phone_numbers
       WHERE user_id = $1 AND active AND number_type = 'VIP_PRIVATE'
         AND (vip_expires_at IS NULL OR vip_expires_at > now())
       ORDER BY created_at, id
       LIMIT 1 FOR UPDATE`,
      [req.user.id]
    );
    if (activeNumber.rowCount === 0) {
      await client.query("COMMIT");
      transactionStarted = false;
      return res.status(403).json({ error: "An active VIP SIM is required to place calls." });
    }
    const availableSeconds = Number(activeNumber.rows[0].remaining_call_seconds);
    if (!Number.isInteger(availableSeconds) || availableSeconds <= 0) {
      await client.query("COMMIT");
      transactionStarted = false;
      return res.status(429).json({ error: "This VIP SIM has used its 25-minute monthly calling allowance." });
    }

    const sessionId = crypto.randomUUID();
    const reservedSeconds = Math.min(availableSeconds, MONTHLY_CALL_LIMIT_SECONDS);
    await client.query(
      `UPDATE phone_numbers
       SET remaining_call_seconds = remaining_call_seconds - $1
       WHERE id = $2 AND user_id = $3`,
      [reservedSeconds, activeNumber.rows[0].id, req.user.id]
    );
    await client.query(
      `INSERT INTO vip_call_sessions
       (id, user_id, number_id, destination, reserved_seconds, status)
       VALUES ($1, $2, $3, $4, $5, 'reserved')`,
      [sessionId, req.user.id, activeNumber.rows[0].id, destination, reservedSeconds]
    );
    await client.query("COMMIT");
    transactionStarted = false;
    return res.json({ sessionId, maxSeconds: reservedSeconds });
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.post("/api/voip/call-complete", authenticate, async (req, res, next) => {
  const sessionId = String(req.body.sessionId || "").trim();
  if (!/^[0-9a-f-]{36}$/i.test(sessionId)) {
    return res.status(400).json({ error: "A valid call session ID is required." });
  }
  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("BEGIN");
    transactionStarted = true;
    const callSession = await client.query(
      `SELECT number_id, reserved_seconds, used_seconds, status, started_at
       FROM vip_call_sessions
       WHERE id = $1 AND user_id = $2
       FOR UPDATE`,
      [sessionId, req.user.id]
    );
    if (callSession.rowCount === 0) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(404).json({ error: "Call session not found." });
    }
    const session = callSession.rows[0];
    if (session.status === "completed") {
      await client.query("COMMIT");
      transactionStarted = false;
      return res.json({ completed: true, usedSeconds: session.used_seconds });
    }
    const elapsedSeconds = Math.max(
      0,
      Math.min(
        Number(session.reserved_seconds),
        Math.floor((Date.now() - new Date(session.started_at).getTime()) / 1000)
      )
    );
    const refundedSeconds = Number(session.reserved_seconds) - elapsedSeconds;
    await client.query(
      `UPDATE vip_call_sessions
       SET status = 'completed', used_seconds = $1, completed_at = now()
       WHERE id = $2`,
      [elapsedSeconds, sessionId]
    );
    if (refundedSeconds > 0) {
      await client.query(
        `UPDATE phone_numbers
         SET remaining_call_seconds = LEAST(monthly_call_limit_seconds,
                                            remaining_call_seconds + $1)
         WHERE id = $2 AND user_id = $3 AND active
           AND number_type = 'VIP_PRIVATE'
           AND (vip_expires_at IS NULL OR vip_expires_at > now())`,
        [refundedSeconds, session.number_id, req.user.id]
      );
    }
    await client.query("COMMIT");
    transactionStarted = false;
    return res.json({ completed: true, usedSeconds: elapsedSeconds });
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.get("/api/voip-config", authenticate, async (req, res, next) => {
  try {
    res.set("Cache-Control", "no-store");
    const vip = await pool.query(
      `SELECT id, phone_number, telnyx_phone_number_id, telnyx_connection_id
       FROM phone_numbers
       WHERE user_id = $1 AND active AND number_type = 'VIP_PRIVATE'
         AND (vip_expires_at IS NULL OR vip_expires_at > now())
       ORDER BY created_at, id
       LIMIT 1`,
      [req.user.id]
    );
    if (vip.rowCount === 0) {
      return res.status(200).json({
        configured: false,
        sip_username: null,
        message: "Unlock a VIP number (50 CR) to enable outbound VoIP calling"
      });
    }
    if (!vip.rows[0].telnyx_phone_number_id) {
      return res.status(200).json({
        configured: false,
        sip_username: null,
        message: "Your VIP number is not linked to Telnyx for outbound VoIP calling."
      });
    }
    if (!isSipProvisioningConfigured()) {
      return res.status(200).json({
        configured: false,
        sip_username: null,
        message: "Telnyx SIP provisioning is not configured for this VIP account."
      });
    }

    const account = await ensureTelnyxSipAccount(req.user.id);
    const number = vip.rows[0];
    if (number.telnyx_connection_id !== account.connectionId) {
      const restoreConnection = async () => {
        try {
          await updatePhoneNumberConnection(
            number.telnyx_phone_number_id,
            number.telnyx_connection_id || null
          );
        } catch (cleanupError) {
          console.error(`Unable to restore the VIP number connection: ${cleanupError.message}`);
        }
      };
      try {
        await updatePhoneNumberConnection(number.telnyx_phone_number_id, account.connectionId);
        const updated = await pool.query(
          `UPDATE phone_numbers
           SET telnyx_connection_id = $1
           WHERE id = $2 AND user_id = $3 AND active AND number_type = 'VIP_PRIVATE'
             AND (vip_expires_at IS NULL OR vip_expires_at > now())
           RETURNING id`,
          [account.connectionId, number.id, req.user.id]
        );
        if (updated.rowCount === 0) {
          await restoreConnection();
          return res.status(200).json({
            configured: false,
            message: "Unlock a VIP number to enable VoIP calling."
          });
        }
      } catch (error) {
        await restoreConnection();
        throw error;
      }
    }
    return res.json({
      configured: true,
      is_vip: account.isVip,
      sip_username: account.username,
      domain: account.domain,
      username: account.username,
      password: account.password,
      callerId: number.phone_number,
      transport: "TLS",
      port: 5061
    });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/admin/numbers", adminLimiter, requireAdmin, async (req, res, next) => {
  try {
    const number = normalizePhoneNumber(req.body.phoneNumber);
    const type = String(req.body.type || "");
    if (!["FREE_ASSIGNED", "VIP_PRIVATE"].includes(type)) {
      return res.status(400).json({ error: "type must be FREE_ASSIGNED or VIP_PRIVATE." });
    }
    const userId = req.body.userId ? String(req.body.userId) : null;
    if (type === "FREE_ASSIGNED" && !userId) {
      return res.status(400).json({ error: "Free numbers must be assigned to a specific user." });
    }
    if (userId) {
      const owner = await pool.query("SELECT 1 FROM users WHERE id = $1", [userId]);
      if (owner.rowCount === 0) return res.status(404).json({ error: "User not found." });
    }
    const result = await pool.query(
      `INSERT INTO phone_numbers
       (id, user_id, phone_number, country, city, dialing_code, flag, number_type)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, phone_number, number_type`,
      [
        crypto.randomUUID(),
        userId,
        number,
        String(req.body.country || "Unknown").slice(0, 80),
        String(req.body.city || "").slice(0, 80),
        String(req.body.dialingCode || "").slice(0, 8),
        String(req.body.flag || "🌐").slice(0, 16),
        type
      ]
    );
    return res.status(201).json({ number: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "That number is already assigned or in inventory." });
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }
});

app.put("/api/admin/users/:userId/voip", adminLimiter, requireAdmin, async (req, res, next) => {
  try {
    const user = await pool.query("SELECT 1 FROM users WHERE id = $1", [req.params.userId]);
    if (user.rowCount === 0) return res.status(404).json({ error: "User not found." });
    if (!await userHasActiveVipNumber(req.params.userId)) {
      return res.status(409).json({
        error: "Unlock a VIP number (50 CR) to enable outbound VoIP calling"
      });
    }
    await ensureTelnyxSipAccount(req.params.userId);
    return res.status(204).end();
  } catch (error) {
    return next(error);
  }
});

app.delete("/api/account", authenticate, async (req, res, next) => {
  let client;
  let transactionStarted = false;
  try {
    const [numbers, sip] = await Promise.all([
      pool.query(
        "SELECT telnyx_phone_number_id, telnyx_connection_id FROM phone_numbers WHERE user_id = $1",
        [req.user.id]
      ),
      pool.query(
        "SELECT telnyx_connection_id FROM sip_accounts WHERE user_id = $1",
        [req.user.id]
      )
    ]);
    const connectionId = sip.rows[0] && sip.rows[0].telnyx_connection_id;
    if ((connectionId || numbers.rows.some((number) => number.telnyx_phone_number_id)) && !TELNYX_API_KEY) {
      throw new TelnyxApiError(503, "Telnyx is unavailable for account cleanup. Please retry later.");
    }
    for (const number of numbers.rows) {
      if (number.telnyx_phone_number_id && number.telnyx_connection_id) {
        await updatePhoneNumberConnection(number.telnyx_phone_number_id, null);
      }
    }
    if (connectionId) await deleteCredentialConnection(connectionId);

    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    await client.query(
      `UPDATE phone_numbers
       SET user_id = NULL,
           active = CASE WHEN number_type = 'FREE_ASSIGNED' THEN true ELSE false END,
           number_type = CASE WHEN number_type = 'FREE_ASSIGNED' THEN 'FREE_POOL' ELSE number_type END,
           telnyx_connection_id = NULL
       WHERE user_id = $1`,
      [req.user.id]
    );
    await client.query("DELETE FROM users WHERE id = $1", [req.user.id]);
    await client.query("COMMIT");
    transactionStarted = false;
    return res.status(204).end();
  } catch (error) {
    if (client && transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    if (client) client.release();
  }
});

app.post("/api/rewards/ad-token", authenticate, async (req, res, next) => {
  try {
    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    await pool.query(
      "INSERT INTO ad_reward_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '10 minutes')",
      [tokenHash, req.user.id]
    );
    return res.json({ customData: token, rewardCredits: REWARD_CREDITS });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/rewards/staging-fallback", authenticate, async (req, res, next) => {
  if (!STAGING_AD_REWARD_FALLBACK_ENABLED) {
    return res.status(404).json({ error: "Staging ad fallback is not enabled." });
  }

  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("BEGIN");
    transactionStarted = true;
    const user = await client.query(
      "SELECT credits FROM users WHERE id = $1 FOR UPDATE",
      [req.user.id]
    );
    if (user.rowCount === 0) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(404).json({ error: "User not found." });
    }

    const transactionId = `staging-ad-fallback:${req.user.id}`;
    const reward = await client.query(
      `INSERT INTO ad_rewards (transaction_id, user_id, credits)
       VALUES ($1, $2, $3)
       ON CONFLICT (transaction_id) DO NOTHING
       RETURNING transaction_id`,
      [transactionId, req.user.id, STAGING_AD_FALLBACK_CREDITS]
    );
    if (reward.rowCount === 0) {
      await client.query("COMMIT");
      transactionStarted = false;
      return res.json({
        granted: false,
        alreadyClaimed: true,
        credits: user.rows[0].credits
      });
    }

    const updatedUser = await client.query(
      "UPDATE users SET credits = credits + $1 WHERE id = $2 RETURNING credits",
      [STAGING_AD_FALLBACK_CREDITS, req.user.id]
    );
    if (updatedUser.rowCount === 0) throw new Error("The staging reward could not be applied.");

    await client.query("COMMIT");
    transactionStarted = false;
    return res.json({
      granted: true,
      alreadyClaimed: false,
      creditsAdded: STAGING_AD_FALLBACK_CREDITS,
      credits: updatedUser.rows[0].credits
    });
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

let admobKeysCache = { expiresAt: 0, keys: new Map() };
async function getAdMobKey(keyId) {
  if (Date.now() >= admobKeysCache.expiresAt) {
    const response = await fetch("https://gstatic.com/admob/reward/verifier-keys.json");
    if (!response.ok) throw new Error("AdMob verification keys are unavailable.");
    const payload = await response.json();
    admobKeysCache = {
      expiresAt: Date.now() + 23 * 60 * 60 * 1000,
      keys: new Map(payload.keys.map((item) => [String(item.keyId), item.pem || item.key]))
    };
  }
  return admobKeysCache.keys.get(String(keyId)) || null;
}

app.get("/api/webhooks/admob", async (req, res, next) => {
  try {
    const rawQuery = req.originalUrl.split("?")[1] || "";
    const keyId = new URLSearchParams(rawQuery).get("key_id");
    const key = keyId ? await getAdMobKey(keyId) : null;
    const verified = key ? verifyAdMobSignature(rawQuery, key) : null;
    if (!verified || !verified.transactionId || !verified.customData) {
      return res.status(400).send("Invalid reward verification.");
    }
    if (!Number.isFinite(verified.rewardAmount) || !Number.isInteger(verified.rewardAmount) || verified.rewardAmount < 1 ||
        !Number.isFinite(verified.timestamp) ||
        Math.abs(Date.now() - verified.timestamp) > 24 * 60 * 60 * 1000) {
      return res.status(400).send("Invalid reward callback.");
    }

    const tokenHash = crypto.createHash("sha256").update(verified.customData).digest("hex");
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const existing = await client.query(
        "SELECT 1 FROM ad_rewards WHERE transaction_id = $1",
        [verified.transactionId]
      );
      if (existing.rowCount > 0) {
        await client.query("COMMIT");
        return res.status(200).send("Already processed.");
      }
      const token = await client.query(
        `SELECT user_id FROM ad_reward_tokens
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
         FOR UPDATE`,
        [tokenHash]
      );
      if (token.rowCount === 0) {
        await client.query("ROLLBACK");
        return res.status(400).send("Reward token is invalid or expired.");
      }
      const userId = token.rows[0].user_id;
      await client.query(
        "INSERT INTO ad_rewards (transaction_id, user_id, credits) VALUES ($1, $2, $3)",
        [verified.transactionId, userId, REWARD_CREDITS]
      );
      await client.query(
        "UPDATE users SET credits = credits + $1 WHERE id = $2",
        [REWARD_CREDITS, userId]
      );
      await client.query("UPDATE ad_reward_tokens SET used_at = now() WHERE token_hash = $1", [tokenHash]);
      await client.query("COMMIT");
      return res.status(200).send("Reward granted.");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    return next(error);
  }
});

app.post("/api/store/verify-vip", authenticate, async (req, res, next) => {
  const purchaseToken = String(req.body.purchaseToken || "");
  const productId = String(req.body.productId || "");
  const requestedNumberId = String(req.body.numberId || "").trim() || null;
  const requestedPhoneNumber = String(req.body.phoneNumber || "").trim() || null;
  const requestedCountryCode = String(req.body.countryCode || "").trim().toUpperCase() || null;
  const requestedCityKey = String(req.body.cityKey || "ALL").trim().toUpperCase();
  if (!purchaseToken || productId !== VIP_PRODUCT_ID) {
    return res.status(400).json({ error: "Invalid VIP purchase." });
  }
  if (requestedNumberId) {
    return res.status(400).json({ error: "Choose a live US, Canadian, or Puerto Rico number from the VIP catalog." });
  }
  if (requestedPhoneNumber) {
    if (!requestedCountryCode || !SAFE_COUNTRIES.includes(requestedCountryCode)) {
      return res.status(400).json({ error: "Select a supported US, Canadian, or Puerto Rico VIP number." });
    }
    try {
      normalizePhoneNumber(requestedPhoneNumber);
      safeCitySearches(requestedCountryCode, requestedCityKey);
    } catch (error) {
      if (error instanceof TelnyxApiError || error instanceof TypeError) {
        return res.status(400).json({ error: error.message });
      }
      throw error;
    }
  } else if (requestedCountryCode) {
    return res.status(400).json({ error: "A phone number is required for the selected country." });
  }
  let credentials;
  try {
    credentials = process.env.GOOGLE_SERVICE_ACCOUNT_JSON
      ? JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_JSON)
      : null;
  } catch (_error) {
    return res.status(503).json({ error: "Google Play verification is not configured." });
  }
  if (!credentials) return res.status(503).json({ error: "Google Play verification is not configured." });

  try {
    const auth = new google.auth.GoogleAuth({
      credentials,
      scopes: ["https://www.googleapis.com/auth/androidpublisher"]
    });
    const publisher = google.androidpublisher({ version: "v3", auth });
    const purchase = await publisher.purchases.products.get({
      packageName: PLAY_PACKAGE_NAME,
      productId,
      token: purchaseToken
    });
    if (purchase.data.purchaseState !== 0) {
      return res.status(402).json({ error: "The Play purchase has not completed." });
    }

    const tokenHash = crypto.createHash("sha256").update(purchaseToken).digest("hex");
    const saved = await pool.query(
      `INSERT INTO vip_purchases
       (purchase_token_hash, user_id, product_id, requested_number_id,
        requested_phone_number, requested_country_code, requested_city_key, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending_provision')
       ON CONFLICT (purchase_token_hash) DO UPDATE
       SET requested_number_id = COALESCE(EXCLUDED.requested_number_id, vip_purchases.requested_number_id),
           requested_phone_number = COALESCE(EXCLUDED.requested_phone_number, vip_purchases.requested_phone_number),
           requested_country_code = COALESCE(EXCLUDED.requested_country_code, vip_purchases.requested_country_code),
           requested_city_key = COALESCE(EXCLUDED.requested_city_key, vip_purchases.requested_city_key)
       WHERE vip_purchases.user_id = EXCLUDED.user_id
         AND vip_purchases.product_id = EXCLUDED.product_id
         AND vip_purchases.status = 'pending_provision'`,
      [
        tokenHash,
        req.user.id,
        productId,
        requestedNumberId,
        requestedPhoneNumber,
        requestedCountryCode,
        requestedCityKey
      ]
    );
    if (saved.rowCount === 0) {
      const existing = await pool.query(
        "SELECT user_id, product_id FROM vip_purchases WHERE purchase_token_hash = $1",
        [tokenHash]
      );
      if (existing.rowCount === 0) {
        throw new Error("The verified VIP purchase could not be saved.");
      }
      if (existing.rows[0].user_id !== req.user.id || existing.rows[0].product_id !== productId) {
        return res.status(409).json({ error: "This Play purchase has already been applied to another account." });
      }
    }

    const purchaseTimeMillis = Number(purchase.data.purchaseTimeMillis);
    const purchasedAt = Number.isFinite(purchaseTimeMillis) && purchaseTimeMillis > 0
      ? new Date(purchaseTimeMillis)
      : new Date();
    await pool.query(
      `INSERT INTO vip_purchase_audit_logs
       (id, purchase_token_hash, user_id, email, ip_address, purchased_number,
        google_play_order_id, purchased_at)
       VALUES ($1, $2, $3, $4, $5, NULL, $6, $7)
       ON CONFLICT (purchase_token_hash) DO NOTHING`,
      [
        crypto.randomUUID(),
        tokenHash,
        req.user.id,
        req.user.email,
        req.ip,
        purchase.data.orderId ? String(purchase.data.orderId) : null,
        purchasedAt
      ]
    );

    try {
      const result = await fulfillVipPurchase({
        tokenHash,
        userId: req.user.id,
        productId,
        requestedNumberId,
        requestedPhoneNumber,
        requestedCountryCode,
        requestedCityKey
      });
      if (result.status === "pending_provision") {
        return res.status(202).json({
          verified: true,
          status: "pending_provision",
          message: "Your purchase is verified. Number provisioning will be retried automatically."
        });
      }
      if (result.status === "expired") {
        return res.status(410).json({
          verified: true,
          status: "expired",
          message: "The 30-day validity period for this VIP purchase has ended."
        });
      }
      return res.json({
        verified: true,
        status: "active",
        numberId: result.number.id,
        number: result.number,
        sipConfig: result.sipConfig
      });
    } catch (error) {
      if (!(error instanceof TelnyxApiError)) throw error;
      console.error(
        `Telnyx VIP provisioning failed for purchase ${tokenHash.slice(0, 12)} ` +
        `(status ${error.status}): ${error.message}`
      );
      return res.status(202).json({
        verified: true,
        status: "pending_provision",
        message: "Your purchase is verified. Number provisioning will be retried automatically."
      });
    }
  } catch (error) {
    return next(error);
  }
});

app.post("/api/vip/restore", authenticate, async (req, res, next) => {
  const purchaseTokens = req.body?.purchaseTokens;
  if (!Array.isArray(purchaseTokens) || purchaseTokens.length > 20 ||
      purchaseTokens.some((token) => typeof token !== "string" ||
        token.trim().length === 0 || token.length > 8192)) {
    return res.status(400).json({
      error: "purchaseTokens must be an array of up to 20 valid Google Play purchase tokens."
    });
  }

  const tokenHashes = [...new Set(purchaseTokens.map((token) =>
    crypto.createHash("sha256").update(token).digest("hex")
  ))];
  const client = await pool.connect();
  let transactionStarted = false;
  try {
    await client.query("BEGIN");
    transactionStarted = true;

    const purchases = tokenHashes.length > 0
      ? await client.query(
          `SELECT vp.purchase_token_hash, vp.user_id AS previous_user_id, vp.number_id,
                  p.id, p.phone_number, p.country, p.city, p.dialing_code, p.flag,
                  p.vip_expires_at, e.monthly_talktime_seconds,
                  e.talktime_remaining_seconds, e.unlimited_otps,
                  e.period_started_at, e.period_ends_at
           FROM vip_purchases vp
           JOIN phone_numbers p ON p.id = vp.number_id AND p.user_id = vp.user_id
           LEFT JOIN vip_entitlements e ON e.user_id = vp.user_id AND e.number_id = p.id
           WHERE vp.purchase_token_hash = ANY($1::text[])
             AND vp.product_id = $2 AND vp.status = 'active'
             AND p.active AND p.number_type = 'VIP_PRIVATE'
             AND (p.vip_expires_at IS NULL OR p.vip_expires_at > now())
           ORDER BY p.vip_expires_at DESC NULLS FIRST, vp.created_at DESC
           FOR UPDATE OF vp, p`,
          [tokenHashes, VIP_PRODUCT_ID]
        )
      : { rows: [] };
    const purchasesToRestore = purchases.rows;
    const numberIds = [...new Set(purchasesToRestore.map((purchase) => purchase.id))];

    if (purchasesToRestore.length > 0) {
      await client.query(
        `UPDATE vip_purchases
         SET user_id = $1
         WHERE purchase_token_hash = ANY($2::text[])`,
        [req.user.id, purchasesToRestore.map((purchase) => purchase.purchase_token_hash)]
      );
      await client.query(
        "UPDATE phone_numbers SET user_id = $1 WHERE id = ANY($2::text[])",
        [req.user.id, numberIds]
      );
      await client.query(
        "UPDATE sms_messages SET user_id = $1 WHERE number_id = ANY($2::text[])",
        [req.user.id, numberIds]
      );
      await client.query(
        "DELETE FROM vip_entitlements WHERE number_id = ANY($1::text[]) AND user_id <> $2",
        [numberIds, req.user.id]
      );

      const currentEntitlement = await client.query(
        `SELECT number_id, monthly_talktime_seconds, talktime_remaining_seconds,
                unlimited_otps, period_started_at, period_ends_at
         FROM vip_entitlements
         WHERE user_id = $1 AND period_ends_at > now()
         FOR UPDATE`,
        [req.user.id]
      );
      const currentEntitlementIsRestored =
        currentEntitlement.rowCount > 0 &&
        numberIds.includes(currentEntitlement.rows[0].number_id);
      const restoreEntitlement = !currentEntitlementIsRestored
        ? purchasesToRestore.find((purchase) => purchase.period_ends_at) || purchasesToRestore[0]
        : null;
      if (restoreEntitlement) {
        await client.query(
          `INSERT INTO vip_entitlements
           (user_id, number_id, monthly_talktime_seconds, talktime_remaining_seconds,
            unlimited_otps, period_started_at, period_ends_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (user_id) DO UPDATE
           SET number_id = EXCLUDED.number_id,
               monthly_talktime_seconds = EXCLUDED.monthly_talktime_seconds,
               talktime_remaining_seconds = EXCLUDED.talktime_remaining_seconds,
               unlimited_otps = EXCLUDED.unlimited_otps,
               period_started_at = EXCLUDED.period_started_at,
               period_ends_at = EXCLUDED.period_ends_at`,
          [
            req.user.id,
            restoreEntitlement.id,
            restoreEntitlement.monthly_talktime_seconds ?? MONTHLY_CALL_LIMIT_SECONDS,
            restoreEntitlement.talktime_remaining_seconds ?? MONTHLY_CALL_LIMIT_SECONDS,
            restoreEntitlement.unlimited_otps ?? true,
            restoreEntitlement.period_started_at || new Date(),
            restoreEntitlement.period_ends_at || restoreEntitlement.vip_expires_at ||
              new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
          ]
        );
      }
    }

    const [activeNumbers, entitlement] = await Promise.all([
      client.query(
        `SELECT id, phone_number, country, city, dialing_code, flag, vip_expires_at
         FROM phone_numbers
         WHERE user_id = $1 AND active AND number_type = 'VIP_PRIVATE'
           AND (vip_expires_at IS NULL OR vip_expires_at > now())
         ORDER BY created_at, id`,
        [req.user.id]
      ),
      client.query(
        `SELECT number_id, monthly_talktime_seconds, talktime_remaining_seconds,
                unlimited_otps, period_ends_at
         FROM vip_entitlements
         WHERE user_id = $1`,
        [req.user.id]
      )
    ]);

    await client.query("COMMIT");
    transactionStarted = false;
    const currentEntitlement = entitlement.rows[0] || null;
    return res.json({
      restoredCount: purchasesToRestore.length,
      numbers: activeNumbers.rows.map(vipNumberResponse),
      entitlement: {
        active: Boolean(currentEntitlement && new Date(currentEntitlement.period_ends_at).getTime() > Date.now()),
        numberId: currentEntitlement?.number_id || null,
        monthlyTalktimeSeconds: currentEntitlement?.monthly_talktime_seconds || 0,
        talktimeRemainingSeconds: currentEntitlement?.talktime_remaining_seconds || 0,
        unlimitedOtps: Boolean(currentEntitlement?.unlimited_otps),
        periodEndsAt: currentEntitlement?.period_ends_at || null
      }
    });
  } catch (error) {
    if (transactionStarted) await client.query("ROLLBACK");
    return next(error);
  } finally {
    client.release();
  }
});

app.post("/api/webhook/sms", async (req, res, next) => {
  try {
    if (!TELNYX_PUBLIC_KEY) {
      return res.status(503).json({ error: "Telnyx webhook verification is not configured." });
    }
    const signature = req.get("telnyx-signature-ed25519");
    const timestamp = req.get("telnyx-timestamp");
    if (!req.rawBody || !verifyTelnyxSignature({
      rawBody: req.rawBody,
      signature,
      timestamp,
      publicKey: TELNYX_PUBLIC_KEY
    })) {
      return res.status(401).json({ error: "Invalid Telnyx webhook signature." });
    }
    if (req.body?.data?.event_type !== "message.received") {
      return res.status(200).json({ status: "ignored" });
    }
    const message = parseInboundSms(req.body);
    if (!message) return res.status(400).json({ error: "Required Telnyx message fields are missing." });
    const providerMessageId = `telnyx:${message.messageId}`;

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const eventInsert = await client.query(
        "INSERT INTO processed_sms (provider_message_id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING provider_message_id",
        [providerMessageId]
      );
      if (eventInsert.rowCount === 0) {
        await client.query("COMMIT");
        return res.status(200).json({ status: "duplicate" });
      }
      const number = await client.query(
        "SELECT id, user_id FROM phone_numbers WHERE phone_number = $1 AND active AND user_id IS NOT NULL AND (vip_expires_at IS NULL OR vip_expires_at > now()) FOR SHARE",
        [message.to]
      );
      if (number.rowCount === 0) {
        await client.query("COMMIT");
        return res.status(202).json({ status: "unassigned number; message discarded" });
      }
      const owner = number.rows[0];
      const body = encryptedFields(message.text);
      const code = encryptedFields(extractOtp(message.text));
      await client.query(
        `INSERT INTO sms_messages
         (id, user_id, number_id, sender, body_ciphertext, body_iv, body_tag,
          code_ciphertext, code_iv, code_tag)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [
          providerMessageId,
          owner.user_id,
          owner.id,
          message.from.slice(0, 32),
          body[0], body[1], body[2],
          code[0], code[1], code[2]
        ]
      );
      await client.query("COMMIT");
      return res.status(200).json({ status: "accepted" });
    } catch (error) {
      await client.query("ROLLBACK");
      if (error.code === "23505") return res.status(200).json({ status: "duplicate" });
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    if (error instanceof TypeError) return res.status(400).json({ error: error.message });
    return next(error);
  }
});

const errorHandler = (error, _req, res, _next) => {
  if (process.env.NODE_ENV !== "test") console.error(error.message);
  if (error instanceof TelnyxApiError) {
    const status = error.status === 503 ? 503 : 502;
    return res.status(status).json({ error: error.message });
  }
  return res.status(500).json({ error: "The server could not complete the request." });
};
app.use(errorHandler);

async function retryPendingVipPurchases() {
  const pending = await pool.query(
    `SELECT purchase_token_hash, user_id, product_id, requested_number_id,
            requested_phone_number, requested_country_code, requested_city_key
     FROM vip_purchases
     WHERE status = 'pending_provision'
     ORDER BY created_at
     LIMIT 10`
  );
  for (const purchase of pending.rows) {
    try {
      await fulfillVipPurchase({
        tokenHash: purchase.purchase_token_hash,
        userId: purchase.user_id,
        productId: purchase.product_id,
        requestedNumberId: purchase.requested_number_id,
        requestedPhoneNumber: purchase.requested_phone_number,
        requestedCountryCode: purchase.requested_country_code,
        requestedCityKey: purchase.requested_city_key
      });
    } catch (error) {
      console.error(
        `VIP purchase retry failed for ${purchase.purchase_token_hash.slice(0, 12)}: ${error.message}`
      );
    }
  }
}

async function start() {
  await pool.query(schema);
  await pool.query(
    `UPDATE phone_numbers
     SET number_type = 'VIP_PRIVATE', is_vip = true, tier = 'vip', product_id = $1
     WHERE user_id IS NULL AND active AND number_type = 'FREE_POOL'
       AND telnyx_phone_number_id IS NOT NULL`,
    [VIP_PRODUCT_ID]
  );
  await pool.query(
    `UPDATE phone_numbers
     SET is_vip = true, tier = 'vip', product_id = $1
     WHERE number_type = 'VIP_PRIVATE'`,
    [VIP_PRODUCT_ID]
  );
  await pool.query(
    `INSERT INTO vip_entitlements
     (user_id, number_id, monthly_talktime_seconds, talktime_remaining_seconds,
      unlimited_otps, period_started_at, period_ends_at)
     SELECT user_id, id, $1, $1, true, now(),
            COALESCE(vip_expires_at, now() + interval '30 days')
     FROM phone_numbers
     WHERE user_id IS NOT NULL AND active AND number_type = 'VIP_PRIVATE'
       AND (vip_expires_at IS NULL OR vip_expires_at > now())
     ON CONFLICT (user_id) DO NOTHING`,
    [MONTHLY_CALL_LIMIT_SECONDS]
  );
  await pool.query(
    `UPDATE vip_entitlements
     SET monthly_talktime_seconds = $1,
         talktime_remaining_seconds = LEAST(talktime_remaining_seconds, $1)
     WHERE monthly_talktime_seconds <> $1 OR talktime_remaining_seconds > $1`,
    [MONTHLY_CALL_LIMIT_SECONDS]
  );
  await pool.query("DELETE FROM sms_messages WHERE created_at < now() - interval '24 hours'");
  await pool.query("DELETE FROM webhook_nonces WHERE received_at < now() - interval '24 hours'");
  await pool.query("DELETE FROM phone_auth_challenges WHERE expires_at < now()");
  await pool.query("DELETE FROM ad_reward_tokens WHERE expires_at < now() OR used_at < now() - interval '24 hours'");
  await pool.query(
    `UPDATE phone_numbers SET active = false
     WHERE number_type = 'VIP_PRIVATE' AND user_id IS NOT NULL
       AND active AND vip_expires_at <= now()`
  );
  const cleanup = setInterval(async () => {
    try {
      await pool.query("DELETE FROM sms_messages WHERE created_at < now() - interval '24 hours'");
      await pool.query("DELETE FROM webhook_nonces WHERE received_at < now() - interval '24 hours'");
      await pool.query("DELETE FROM phone_auth_challenges WHERE expires_at < now()");
      await pool.query("DELETE FROM ad_reward_tokens WHERE expires_at < now() OR used_at < now() - interval '24 hours'");
      await pool.query(
        `UPDATE phone_numbers SET active = false
         WHERE number_type = 'VIP_PRIVATE' AND user_id IS NOT NULL
           AND active AND vip_expires_at <= now()`
      );
    } catch (error) {
      console.error(`Cleanup failed: ${error.message}`);
    }
  }, 60 * 60 * 1000);
  cleanup.unref();
  const server = app.listen(PORT, "0.0.0.0", () => {
    console.log(`VirtualSIM backend listening on ${PORT}`);
  });
  let retryingVipPurchases = false;
  const runVipProvisionRetries = async () => {
    if (retryingVipPurchases) return;
    retryingVipPurchases = true;
    try {
      await retryPendingVipPurchases();
    } catch (error) {
      console.error(`VIP purchase retry scan failed: ${error.message}`);
    } finally {
      retryingVipPurchases = false;
    }
  };
  const vipRetryTimer = setInterval(runVipProvisionRetries, 5 * 60 * 1000);
  vipRetryTimer.unref();
  setImmediate(runVipProvisionRetries);
  server.on("close", () => clearInterval(vipRetryTimer));
  if (TELNYX_API_KEY) {
    let syncing = false;
    const runTelnyxSync = async () => {
      if (syncing) return;
      syncing = true;
      try {
        await syncTelnyxInventory();
      } catch (error) {
        console.error(`Telnyx inventory sync failed: ${error.message}`);
      } finally {
        syncing = false;
      }
    };
    const syncTimer = setInterval(runTelnyxSync, TELNYX_SYNC_INTERVAL_MS);
    syncTimer.unref();
    setImmediate(runTelnyxSync);
    server.on("close", () => clearInterval(syncTimer));
  } else {
    console.warn("Telnyx inventory sync is disabled because TELNYX_API_KEY is not configured.");
  }
  return server;
}

if (require.main === module) {
  start().catch((error) => {
    console.error(`Backend startup failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { app, start, syncTelnyxInventory };

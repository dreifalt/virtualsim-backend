"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");
const { Pool } = require("pg");

process.env.DATABASE_URL = "postgres://127.0.0.1:1/virtualsim-test";
process.env.JWT_SECRET = crypto.randomBytes(48).toString("base64url");
process.env.ADMIN_API_KEY = crypto.randomBytes(48).toString("base64url");
process.env.DATA_ENCRYPTION_KEY = crypto.randomBytes(32).toString("base64");

const { app } = require("./server");

test("admin reset requires the admin key and explicit confirmation", async () => {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const url = `http://127.0.0.1:${server.address().port}/admin/reset-users`;

  try {
    const unauthorized = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ confirm: true })
    });
    assert.equal(unauthorized.status, 401);

    const unconfirmed = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-admin-key": process.env.ADMIN_API_KEY
      },
      body: JSON.stringify({ confirm: false })
    });
    assert.equal(unconfirmed.status, 400);
    assert.deepEqual(await unconfirmed.json(), {
      error: "Set confirm to true to reset all users and number assignments."
    });
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
});

test("expired VIP release requires the cron secret and releases Telnyx numbers", async () => {
  const originalCronSecret = process.env.CRON_SECRET;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const originalPoolQuery = Pool.prototype.query;
  const originalFetch = global.fetch;
  process.env.CRON_SECRET = "test-cron-secret";
  process.env.TELNYX_API_KEY = "test-api-key";
  const telnyxRequests = [];
  Pool.prototype.query = async function (query) {
    if (query.includes("SELECT p.id, p.user_id, p.phone_number")) {
      return {
        rows: [{ id: "number-row-id", user_id: "user-id", phone_number: "+15551234567" }],
        rowCount: 1
      };
    }
    if (query.includes("WITH expired_number AS")) {
      return {
        rows: [{ updated_numbers: 1, updated_entitlements: 1 }],
        rowCount: 1
      };
    }
    throw new Error("Unexpected database query.");
  };
  global.fetch = async (url, options) => {
    const requestUrl = new URL(String(url));
    if (requestUrl.pathname === "/api/cron/release-expired-vip") {
      return originalFetch(url, options);
    }
    telnyxRequests.push({ url: requestUrl, options });
    if (options.method === "DELETE") return new Response(null, { status: 204 });
    return new Response(JSON.stringify({
      data: [{ id: "telnyx-id", phone_number: "+15551234567" }]
    }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  };

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const url = `http://127.0.0.1:${server.address().port}/api/cron/release-expired-vip`;
  try {
    const unauthorized = await fetch(url, {
      method: "POST",
      headers: { "x-cron-secret": "wrong-secret" }
    });
    assert.equal(unauthorized.status, 401);
    assert.equal(telnyxRequests.length, 0);

    const response = await fetch(url, {
      method: "POST",
      headers: { "x-cron-secret": process.env.CRON_SECRET }
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { releasedCount: 1, errors: [] });
    assert.equal(telnyxRequests.length, 2);
    assert.equal(telnyxRequests[0].url.pathname, "/v2/phone_numbers");
    assert.equal(
      telnyxRequests[0].url.searchParams.get("filter[phone_number]"),
      "+15551234567"
    );
    assert.equal(telnyxRequests[1].url.pathname, "/v2/phone_numbers/telnyx-id");
    assert.equal(telnyxRequests[1].options.method, "DELETE");
    assert.equal(telnyxRequests[0].options.headers.Authorization, "Bearer test-api-key");
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    Pool.prototype.query = originalPoolQuery;
    global.fetch = originalFetch;
    if (originalCronSecret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = originalCronSecret;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("guest auth resumes a UUID-backed account and issues an authenticated token", async () => {
  const originalPoolQuery = Pool.prototype.query;
  const usersByDevice = new Map();
  Pool.prototype.query = async function (query, params) {
    if (query.includes("INSERT INTO users (id, email, password_hash, device_id)")) {
      const [id, , , deviceId] = params;
      if (!usersByDevice.has(deviceId)) {
        usersByDevice.set(deviceId, {
          id,
          email: null,
          phone_number: null,
          credits: 0,
          token_version: 0,
          two_factor_enabled: false
        });
      }
      return { rows: [usersByDevice.get(deviceId)], rowCount: 1 };
    }
    if (query.includes("AS has_vip")) {
      return { rows: [{ has_vip: false }], rowCount: 1 };
    }
    if (query.includes("FROM users WHERE id = $1")) {
      const user = [...usersByDevice.values()].find((candidate) => candidate.id === params[0]);
      return { rows: user ? [user] : [], rowCount: user ? 1 : 0 };
    }
    throw new Error("Unexpected database query.");
  };

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const url = `http://127.0.0.1:${server.address().port}/api/auth/guest`;
  const deviceId = "a22ab35c-66d1-4f2c-9c46-8e232e6f9265";
  try {
    const invalid = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_id: "not-a-uuid" })
    });
    assert.equal(invalid.status, 400);

    const first = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_id: deviceId })
    });
    const firstBody = await first.json();
    assert.equal(first.status, 200);
    assert.equal(firstBody.profile.email, null);
    assert.ok(firstBody.token);

    const second = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_id: deviceId })
    });
    const secondBody = await second.json();
    assert.equal(secondBody.profile.id, firstBody.profile.id);

    const authenticated = await fetch(
      `${url.replace("/api/auth/guest", "/api/auth/2fa/status")}`,
      { headers: { authorization: `Bearer ${firstBody.token}` } }
    );
    assert.equal(authenticated.status, 200);
    assert.deepEqual(await authenticated.json(), { twoFactorEnabled: false });
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    Pool.prototype.query = originalPoolQuery;
  }
});

test("VIP restore reassigns active purchase ownership and returns restored numbers", async () => {
  const originalPoolQuery = Pool.prototype.query;
  const originalPoolConnect = Pool.prototype.connect;
  let guestUser;
  let restoredEntitlement = null;
  const purchaseToken = "stored-google-play-purchase-token";
  const purchaseHash = crypto.createHash("sha256").update(purchaseToken).digest("hex");
  const ownershipUpdates = [];
  const activeNumber = {
    id: "restored-number-id",
    phone_number: "+15551234567",
    country: "United States",
    city: "Seattle",
    dialing_code: "+1",
    flag: "🇺🇸",
    vip_expires_at: new Date(Date.now() + 10 * 24 * 60 * 60 * 1000)
  };

  Pool.prototype.query = async function (query, params) {
    if (query.includes("INSERT INTO users (id, email, password_hash, device_id)")) {
      guestUser = {
        id: params[0],
        email: null,
        phone_number: null,
        credits: 0,
        token_version: 0,
        two_factor_enabled: false
      };
      return { rows: [guestUser], rowCount: 1 };
    }
    if (query.includes("AS has_vip")) return { rows: [{ has_vip: false }], rowCount: 1 };
    if (query.includes("FROM users WHERE id = $1")) {
      return { rows: guestUser && guestUser.id === params[0] ? [guestUser] : [], rowCount: 1 };
    }
    throw new Error("Unexpected database query.");
  };

  const client = {
    async query(query, params = []) {
      if (query === "BEGIN" || query === "COMMIT" || query === "ROLLBACK") {
        return { rows: [], rowCount: 0 };
      }
      if (query.includes("SELECT vp.purchase_token_hash")) {
        assert.deepEqual(params[0], [purchaseHash]);
        return {
          rows: [{
            purchase_token_hash: purchaseHash,
            previous_user_id: "previous-user",
            number_id: activeNumber.id,
            ...activeNumber,
            monthly_talktime_seconds: 1500,
            talktime_remaining_seconds: 900,
            unlimited_otps: true,
            period_started_at: new Date(Date.now() - 20 * 24 * 60 * 60 * 1000),
            period_ends_at: activeNumber.vip_expires_at
          }],
          rowCount: 1
        };
      }
      if (query.includes("UPDATE vip_purchases")) {
        assert.equal(params[0], guestUser.id);
        assert.deepEqual(params[1], [purchaseHash]);
        ownershipUpdates.push("vip_purchases");
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("UPDATE phone_numbers SET user_id")) {
        assert.equal(params[0], guestUser.id);
        assert.deepEqual(params[1], [activeNumber.id]);
        ownershipUpdates.push("phone_numbers");
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("UPDATE sms_messages SET user_id")) {
        assert.equal(params[0], guestUser.id);
        assert.deepEqual(params[1], [activeNumber.id]);
        ownershipUpdates.push("sms_messages");
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("SELECT number_id, monthly_talktime_seconds") &&
          query.includes("period_ends_at > now()")) {
        return { rows: [], rowCount: 0 };
      }
      if (query.includes("INSERT INTO vip_entitlements")) {
        restoredEntitlement = {
          number_id: params[1],
          monthly_talktime_seconds: params[2],
          talktime_remaining_seconds: params[3],
          unlimited_otps: params[4],
          period_ends_at: params[6]
        };
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("SELECT id, phone_number, country, city, dialing_code, flag")) {
        return { rows: [activeNumber], rowCount: 1 };
      }
      if (query.includes("SELECT number_id, monthly_talktime_seconds")) {
        return { rows: restoredEntitlement ? [restoredEntitlement] : [], rowCount: restoredEntitlement ? 1 : 0 };
      }
      return { rows: [], rowCount: 1 };
    },
    release() {}
  };
  Pool.prototype.connect = async () => client;

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const guestResponse = await fetch(`${baseUrl}/api/auth/guest`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_id: "a22ab35c-66d1-4f2c-9c46-8e232e6f9265" })
    });
    const guest = await guestResponse.json();
    const response = await fetch(`${baseUrl}/api/vip/restore`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${guest.token}`
      },
      body: JSON.stringify({ purchaseTokens: [purchaseToken] })
    });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      restoredCount: 1,
      numbers: [{
        id: activeNumber.id,
        phoneNumber: activeNumber.phone_number,
        country: activeNumber.country,
        city: activeNumber.city,
        dialingCode: activeNumber.dialing_code,
        flag: activeNumber.flag,
        validUntil: activeNumber.vip_expires_at.toISOString()
      }],
      entitlement: {
        active: true,
        numberId: activeNumber.id,
        monthlyTalktimeSeconds: 1500,
        talktimeRemainingSeconds: 900,
        unlimitedOtps: true,
        periodEndsAt: activeNumber.vip_expires_at.toISOString()
      }
    });
    assert.deepEqual(ownershipUpdates, ["vip_purchases", "phone_numbers", "sms_messages"]);
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
    Pool.prototype.query = originalPoolQuery;
    Pool.prototype.connect = originalPoolConnect;
  }
});

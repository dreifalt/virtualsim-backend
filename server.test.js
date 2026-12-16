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

"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

process.env.DATABASE_URL = "postgres://127.0.0.1:1/virtualsim-staging-test";
process.env.JWT_SECRET = crypto.randomBytes(48).toString("base64url");
process.env.ADMIN_API_KEY = crypto.randomBytes(48).toString("base64url");
process.env.DATA_ENCRYPTION_KEY = crypto.randomBytes(32).toString("base64");
process.env.NODE_ENV = "staging";
process.env.STAGING_SHARED_FREE_NUMBERS = "true";
process.env.STAGING_AD_REWARD_FALLBACK = "true";
process.env.VIP_CATALOG_SEARCH_TIMEOUT_MS = "50";

let credits = 0;
let fallbackGranted = false;
let hasActiveVip = false;
let vipCatalogRows = [];
let remainingCallSeconds = 1500;
const vipCallSessions = new Map();
Pool.prototype.query = async function (query) {
  if (query.includes("SELECT id, email, phone_number, credits, token_version, two_factor_enabled FROM users")) {
    return {
      rows: [{
        id: "staging-user",
        email: "tester@example.invalid",
        phone_number: null,
        credits,
        token_version: 0,
        two_factor_enabled: false
      }],
      rowCount: 1
    };
  }
  if (query.includes("AS has_vip")) {
    return { rows: [{ has_vip: hasActiveVip }], rowCount: 1 };
  }
  if (query.includes("FROM phone_numbers")) {
    const rows = query.includes("SELECT id, country, city, dialing_code, phone_number, flag")
      ? vipCatalogRows
      : [];
    return { rows, rowCount: rows.length };
  }
  if (query.includes("FROM sms_messages")) return { rows: [], rowCount: 0 };
  throw new Error(`Unexpected staging test query: ${query}`);
};
Pool.prototype.connect = async function () {
  return {
    async query(query, parameters = []) {
      if (query === "BEGIN" || query === "COMMIT" || query === "ROLLBACK") {
        return { rows: [], rowCount: 0 };
      }
      if (query.includes("SELECT credits FROM users WHERE id = $1 FOR UPDATE")) {
        return { rows: [{ credits }], rowCount: 1 };
      }
      if (query.includes("INSERT INTO ad_rewards")) {
        if (fallbackGranted) return { rows: [], rowCount: 0 };
        fallbackGranted = true;
        return { rows: [{ transaction_id: parameters[0] }], rowCount: 1 };
      }
      if (query.includes("UPDATE users SET credits = credits + $1")) {
        credits += parameters[0];
        return { rows: [{ credits }], rowCount: 1 };
      }
      if (query.includes("SELECT id, remaining_call_seconds") && query.includes("FROM phone_numbers")) {
        return hasActiveVip
          ? { rows: [{ id: "vip-number-id", remaining_call_seconds: remainingCallSeconds }], rowCount: 1 }
          : { rows: [], rowCount: 0 };
      }
      if (query.includes("UPDATE phone_numbers") && query.includes("remaining_call_seconds = remaining_call_seconds - $1")) {
        remainingCallSeconds -= parameters[0];
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("INSERT INTO vip_call_sessions")) {
        vipCallSessions.set(parameters[0], {
          number_id: parameters[2],
          reserved_seconds: parameters[4],
          used_seconds: 0,
          status: "reserved",
          started_at: new Date(Date.now() - 2_000)
        });
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("SELECT number_id, reserved_seconds, used_seconds, status, started_at")) {
        const session = vipCallSessions.get(parameters[0]);
        return session
          ? { rows: [session], rowCount: 1 }
          : { rows: [], rowCount: 0 };
      }
      if (query.includes("UPDATE vip_call_sessions")) {
        const session = vipCallSessions.get(parameters[1]);
        session.status = "completed";
        session.used_seconds = parameters[0];
        return { rows: [], rowCount: 1 };
      }
      if (query.includes("UPDATE phone_numbers") && query.includes("LEAST(monthly_call_limit_seconds")) {
        remainingCallSeconds += parameters[0];
        return { rows: [], rowCount: 1 };
      }
      throw new Error(`Unexpected staging test transaction query: ${query}`);
    },
    release() {}
  };
};

const { app } = require("./server");
const adminKey = process.env.ADMIN_API_KEY;
const authToken = jwt.sign(
  { sub: "staging-user", ver: 0 },
  process.env.JWT_SECRET,
  { expiresIn: "12h", issuer: "virtualsim-master" }
);

async function withServer(action) {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    await action(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
}

test("staging mode does not list or claim free numbers", async () => {
  await withServer(async (baseUrl) => {
    const headers = { authorization: `Bearer ${authToken}` };
    const numbersResponse = await fetch(`${baseUrl}/api/numbers`, { headers });
    const numbers = (await numbersResponse.json()).numbers;
    assert.equal(numbersResponse.status, 200);
    assert.deepEqual(numbers, []);

    const claimResponse = await fetch(`${baseUrl}/api/numbers/claim-free`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: "{}"
    });
    assert.equal(claimResponse.status, 410);
    assert.match((await claimResponse.json()).error, /Google Play/);

    const directPurchaseResponse = await fetch(`${baseUrl}/api/vip/purchase`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ numberId: "number-id" })
    });
    assert.equal(directPurchaseResponse.status, 410);

    const lockedInbox = await fetch(`${baseUrl}/api/messages`, { headers });
    assert.equal(lockedInbox.status, 403);

    hasActiveVip = true;
    const messagesResponse = await fetch(`${baseUrl}/api/messages`, { headers });
    const messages = (await messagesResponse.json()).messages;
    assert.equal(messagesResponse.status, 200);
    assert.equal(messages[0].service, "STAGING SYNTHETIC TEST");
    assert.equal(messages[0].code, "246810");
    assert.match(messages[0].message, /not from Telnyx/);
    hasActiveVip = false;
  });
});

test("VIP catalog entries are bound to the Google Play product", async () => {
  vipCatalogRows = [{
    id: "catalog-number",
    country: "United States",
    city: "New York",
    dialing_code: "+1",
    phone_number: "+12125550123",
    flag: "🇺🇸"
  }];
  try {
    await withServer(async (baseUrl) => {
      const response = await fetch(`${baseUrl}/api/vip/numbers`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      assert.equal(response.status, 200);
      assert.deepEqual((await response.json()).numbers, [{
        id: "catalog-number",
        country: "United States",
        city: "New York",
        dialingCode: "+1",
        number: "+12125550123",
        flag: "🇺🇸",
        is_vip: true,
        tier: "vip",
        productId: "virtualsim_vip_number"
      }]);
    });
  } finally {
    vipCatalogRows = [];
  }
});

test("live VIP catalog is restricted to safe countries and affordable city numbers", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let numberCounter = 0;
  const telnyxRequests = [];
  global.fetch = async (url, options = {}) => {
    const requestUrl = new URL(String(url));
    telnyxRequests.push({ url: requestUrl, options });
    const countryCode = requestUrl.searchParams.get("filter[country_code]");
    const administrativeArea = requestUrl.searchParams.get("filter[administrative_area]");
    const city = ({ US: "Dallas", CA: "Toronto" }[countryCode] || "");
    const limit = Number(requestUrl.searchParams.get("filter[limit]"));
    const records = [];
    for (let index = 0; index < limit; index += 1) {
      numberCounter += 1;
      const number = `+1${String(2025550000 + numberCounter).padStart(10, "0")}`;
      const record = {
        phone_number: number,
        locality: city,
        region_information: [
          { region_type: "locality", region_name: city },
          { region_type: "administrative_area", region_name: administrativeArea || ({ US: "TX", CA: "ON" }[countryCode] || "") }
        ],
      };
      if (index !== 2) {
        record.cost_information = {
          ...(index !== 1 ? { monthly_cost: index === 8 ? "1.01" : "0.99" } : { monthly_cost: null }),
          ...(index !== 1 ? { upfront_cost: index === 9 ? "1.01" : "0.50" } : { upfront_cost: null })
        };
      }
      records.push(record);
    }
    return new Response(JSON.stringify({
      data: records
    }), { status: 200, headers: { "content-type": "application/json" } });
  };

  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      const numbers = (await response.json()).numbers;
      assert.equal(response.status, 200);
      assert.ok(numbers.length >= 20);
      assert.equal(numbers.length, 26);
      assert.ok(numbers.every((number) => ["US", "CA"].includes(number.countryCode)));
      assert.ok(numbers.every((number) =>
        number.is_vip &&
        number.tier === "vip" &&
        number.productId === "virtualsim_vip_number" &&
        number.number === number.phoneNumber &&
        number.phone_number === number.phoneNumber &&
        number.country_code === number.countryCode &&
        number.city &&
        number.state &&
        number.flag
      ));
      assert.deepEqual(telnyxRequests.map((request) =>
        request.url.searchParams.get("filter[country_code]")
      ), ["US", "CA"]);
      assert.ok(telnyxRequests.every((request) =>
        request.url.searchParams.get("filter[limit]") ===
          (request.url.searchParams.get("filter[country_code]") === "US" ? "20" : "10") &&
        request.url.searchParams.get("filter[phone_number_type]") === null &&
        request.url.searchParams.get("filter[locality]") === null &&
        request.url.searchParams.get("filter[administrative_area]") === null &&
        request.url.searchParams.getAll("filter[features][]").length === 0 &&
        request.options.headers.Authorization === "Bearer test-api-key"
      ));

      const cityResponse = await originalFetch(`${baseUrl}/api/numbers/available?city=TORONTO`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      const cityNumbers = (await cityResponse.json()).numbers;
      assert.equal(cityResponse.status, 200);
      assert.ok(cityNumbers.length > 0);
      assert.ok(cityNumbers.every((number) => number.countryCode === "CA" && number.cityKey === "TORONTO"));
      assert.equal(telnyxRequests.at(-1).url.searchParams.get("filter[locality]"), null);
      assert.equal(
        telnyxRequests.at(-1).url.searchParams.get("filter[administrative_area]"),
        "ON"
      );
      assert.equal(telnyxRequests.at(-1).url.searchParams.get("filter[limit]"), "15");
      assert.equal(telnyxRequests.at(-1).url.searchParams.get("filter[phone_number_type]"), null);
      assert.equal(telnyxRequests.at(-1).url.searchParams.getAll("filter[features][]").length, 0);

      const restrictedResponse = await originalFetch(`${baseUrl}/api/numbers/available?country_code=GB`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      assert.equal(restrictedResponse.status, 400);
    });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("live VIP catalog logs empty results and returns the Android response shape", async () => {
  const originalFetch = global.fetch;
  const originalConsoleError = console.error;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const loggedErrors = [];
  process.env.TELNYX_API_KEY = "test-api-key";
  global.fetch = async () => new Response(JSON.stringify({ data: [] }), {
    status: 200,
    headers: { "content-type": "application/json" }
  });
  console.error = (...args) => loggedErrors.push(args);

  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available?country_code=PR`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), { numbers: [] });
      assert.ok(loggedErrors.some((args) => String(args[0]).includes("returned 0 numbers for US NDC 787")));
      assert.ok(loggedErrors.some((args) => String(args[0]).includes("US country-wide fallback")));
    });
  } finally {
    global.fetch = originalFetch;
    console.error = originalConsoleError;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("live VIP catalog logs Telnyx failures and returns an API error", async () => {
  const originalFetch = global.fetch;
  const originalConsoleError = console.error;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const loggedErrors = [];
  process.env.TELNYX_API_KEY = "test-api-key";
  const providerErrorBody = JSON.stringify({ errors: [{ detail: "Request rejected" }] });
  global.fetch = async () => new Response(providerErrorBody, {
    status: 400,
    headers: { "content-type": "application/json" }
  });
  console.error = (...args) => loggedErrors.push(args);

  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available?country_code=CA`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      assert.equal(response.status, 503);
      assert.deepEqual(await response.json(), { numbers: [] });
      assert.ok(loggedErrors.some((args) =>
        String(args[0]).includes("HTTP 400") &&
        String(args[0]).includes(providerErrorBody)
      ));
    });
  } finally {
    global.fetch = originalFetch;
    console.error = originalConsoleError;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("live VIP catalog returns the 60-second cache without calling Telnyx again", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let numberCounter = 0;
  let requestCount = 0;
  global.fetch = async () => {
    requestCount += 1;
    numberCounter += 1;
    return new Response(JSON.stringify({
      data: [{
        phone_number: `+121255501${String(numberCounter).padStart(2, "0")}`,
        locality: "New York",
        region: "NY",
        cost_information: null
      }]
    }), { status: 200, headers: { "content-type": "application/json" } });
  };

  try {
    await withServer(async (baseUrl) => {
      const url = `${baseUrl}/api/numbers/available?country_code=US`;
      const headers = { authorization: `Bearer ${authToken}` };
      const initialResponse = await originalFetch(url, { headers });
      const initialBody = await initialResponse.json();
      assert.equal(initialResponse.status, 200);
      assert.equal(initialResponse.headers.get("x-vip-catalog-source"), "live");
      assert.equal(initialBody.numbers.length, 1);

      const cachedResponse = await originalFetch(url, { headers });
      assert.equal(cachedResponse.status, 200);
      assert.equal(cachedResponse.headers.get("x-vip-catalog-source"), "cache");
      assert.deepEqual((await cachedResponse.json()).numbers, initialBody.numbers);
      assert.equal(requestCount, 1);
    });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("live VIP catalog handles slow Telnyx responses with a structured fallback", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  global.fetch = async (url) => {
    const requestUrl = new URL(String(url));
    if (!requestUrl.searchParams.has("filter[administrative_area]")) {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    return new Response(JSON.stringify({ data: [] }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  };
  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available?city=SEATTLE`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      assert.equal(response.status, 503);
      assert.deepEqual(await response.json(), { numbers: [] });
    });
    await new Promise((resolve) => setTimeout(resolve, 250));
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("city searches fall back to a broad country query after Telnyx 10014", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const originalConsoleError = console.error;
  const requests = [];
  const loggedErrors = [];
  let requestCount = 0;
  process.env.TELNYX_API_KEY = "test-api-key";
  console.error = (...args) => loggedErrors.push(args);
  global.fetch = async (url, options) => {
    const requestUrl = new URL(String(url));
    requests.push({ requestUrl, options });
    requestCount += 1;
    if (requestUrl.searchParams.has("filter[administrative_area]") || requestCount > 2) {
      return new Response(JSON.stringify({
        errors: [{ code: "10014", detail: "No numbers found for the given filters." }]
      }), { status: 422, headers: { "content-type": "application/json" } });
    }
    return new Response(JSON.stringify({
      data: [{
        phone_number: "+12125550123",
        locality: "New York",
        region_information: [{ region_type: "administrative_area", region_name: "NY" }],
        cost_information: null
      }]
    }), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available?city=NEW_YORK`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      const numbers = (await response.json()).numbers;
      assert.equal(response.status, 200);
      assert.equal(numbers.length, 1);
      assert.equal(numbers[0].phoneNumber, "+12125550123");
      assert.equal(numbers[0].city, "New York");
      assert.equal(requests.length, 2);
      assert.equal(requests[0].requestUrl.searchParams.get("filter[country_code]"), "US");
      assert.equal(requests[0].requestUrl.searchParams.get("filter[administrative_area]"), "NY");
      assert.equal(requests[0].requestUrl.searchParams.get("filter[limit]"), "15");
      assert.equal(requests[1].requestUrl.searchParams.get("filter[country_code]"), "US");
      assert.equal(requests[1].requestUrl.searchParams.get("filter[administrative_area]"), null);
      assert.equal(requests[1].requestUrl.searchParams.get("filter[limit]"), "20");
      assert.ok(requests.every(({ requestUrl, options }) =>
        requestUrl.searchParams.get("filter[phone_number_type]") === null &&
        requestUrl.searchParams.getAll("filter[features][]").length === 0 &&
        options.headers.Authorization === "Bearer test-api-key"
      ));
      assert.ok(loggedErrors.some((args) =>
        String(args[0]).includes("HTTP 422") &&
        String(args[0]).includes("10014")
      ));

      const emptyFallbackResponse = await originalFetch(
        `${baseUrl}/api/numbers/available?city=MIAMI`,
        { headers: { authorization: `Bearer ${authToken}` } }
      );
      assert.equal(emptyFallbackResponse.status, 200);
      assert.deepEqual(await emptyFallbackResponse.json(), { numbers: [] });
      assert.equal(requests.length, 4);
      assert.equal(requests[3].requestUrl.searchParams.get("filter[country_code]"), "US");
      assert.equal(requests[3].requestUrl.searchParams.get("filter[limit]"), "20");
      assert.equal(requests[3].requestUrl.searchParams.get("filter[administrative_area]"), null);
    });
  } finally {
    global.fetch = originalFetch;
    console.error = originalConsoleError;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Puerto Rico uses US NDC 787 and falls back to broad US search", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const requests = [];
  let activeRequests = 0;
  let maxActiveRequests = 0;
  process.env.TELNYX_API_KEY = "test-api-key";
  global.fetch = async (url, options) => {
    const requestUrl = new URL(String(url));
    requests.push({ requestUrl, options });
    activeRequests += 1;
    maxActiveRequests = Math.max(maxActiveRequests, activeRequests);
    await new Promise((resolve) => setTimeout(resolve, 5));
    activeRequests -= 1;
    if (requestUrl.searchParams.get("filter[national_destination_code]") === "787") {
      return new Response(JSON.stringify({ data: [] }), {
        status: 200,
        headers: { "content-type": "application/json" }
      });
    }
    return new Response(JSON.stringify({
      data: [{
        phone_number: "+19395550123",
        locality: "San Juan",
        region_information: [{ region_type: "administrative_area", region_name: "PR" }],
        cost_information: null
      }]
    }), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    await withServer(async (baseUrl) => {
      const response = await originalFetch(`${baseUrl}/api/numbers/available?city=PUERTO_RICO`, {
        headers: { authorization: `Bearer ${authToken}` }
      });
      const numbers = (await response.json()).numbers;
      assert.equal(response.status, 200);
      assert.equal(numbers.length, 1);
      assert.equal(numbers[0].country, "United States");
      assert.equal(numbers[0].countryCode, "US");
      assert.equal(numbers[0].flag, "🇺🇸");
      assert.deepEqual(requests.map(({ requestUrl }) =>
        requestUrl.searchParams.get("filter[national_destination_code]")
      ), ["787", null]);
      assert.deepEqual(requests.map(({ requestUrl }) =>
        requestUrl.searchParams.get("filter[limit]")
      ), ["10", "15"]);
      assert.ok(requests.every(({ requestUrl, options }) =>
        requestUrl.searchParams.get("filter[country_code]") === "US" &&
        requestUrl.searchParams.get("filter[phone_number_type]") === null &&
        requestUrl.searchParams.getAll("filter[features][]").length === 0 &&
        requestUrl.searchParams.get("filter[locality]") === null &&
        requestUrl.searchParams.get("filter[administrative_area]") === null &&
        options.headers.Authorization === "Bearer test-api-key"
      ));
      assert.equal(maxActiveRequests, 1);
    });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("VIP calls reserve the monthly allowance and reject premium prefixes", async () => {
  hasActiveVip = true;
  remainingCallSeconds = 1500;
  vipCallSessions.clear();
  await withServer(async (baseUrl) => {
    const headers = {
      authorization: `Bearer ${authToken}`,
      "content-type": "application/json"
    };
    const blocked = await fetch(`${baseUrl}/api/voip/call-authorize`, {
      method: "POST",
      headers,
      body: JSON.stringify({ destination: "+19005550123" })
    });
    assert.equal(blocked.status, 403);
    assert.equal(remainingCallSeconds, 1500);

    const authorized = await fetch(`${baseUrl}/api/voip/call-authorize`, {
      method: "POST",
      headers,
      body: JSON.stringify({ destination: "+12125550123" })
    });
    const authorization = await authorized.json();
    assert.equal(authorized.status, 200);
    assert.equal(authorization.maxSeconds, 1500);
    assert.equal(remainingCallSeconds, 0);

    const secondCall = await fetch(`${baseUrl}/api/voip/call-authorize`, {
      method: "POST",
      headers,
      body: JSON.stringify({ destination: "+14165550123" })
    });
    assert.equal(secondCall.status, 429);

    const completed = await fetch(`${baseUrl}/api/voip/call-complete`, {
      method: "POST",
      headers,
      body: JSON.stringify({ sessionId: authorization.sessionId })
    });
    const completion = await completed.json();
    assert.equal(completed.status, 200);
    assert.equal(completion.completed, true);
    assert.equal(completion.usedSeconds, 2);
    assert.equal(remainingCallSeconds, 1498);
  });
  hasActiveVip = false;
});

test("staging ad fallback grants 10 credits once per account", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/rewards/staging-fallback`, {
      method: "POST",
      headers: { authorization: `Bearer ${authToken}`, "content-type": "application/json" },
      body: "{}"
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      granted: true,
      alreadyClaimed: false,
      creditsAdded: 10,
      credits: 10
    });

    const secondResponse = await fetch(`${baseUrl}/api/rewards/staging-fallback`, {
      method: "POST",
      headers: { authorization: `Bearer ${authToken}`, "content-type": "application/json" },
      body: "{}"
    });
    assert.equal(secondResponse.status, 200);
    assert.deepEqual(await secondResponse.json(), {
      granted: false,
      alreadyClaimed: true,
      credits: 10
    });
  });
});

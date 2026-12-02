"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const {
  createCredentialConnection,
  deleteCredentialConnection,
  isSipProvisioningConfigured,
  orderPhoneNumber,
  searchAvailablePhoneNumbers,
  sendSms,
  telnyxRequest,
  updatePhoneNumberConnection
} = require("./telnyx");

test("Telnyx VIP search uses one location filter and maps real candidates", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let requestUrl;
  let requestOptions;
  global.fetch = async (url, options) => {
    requestUrl = new URL(String(url));
    requestOptions = options;
    return new Response(JSON.stringify({
      data: [{
        phone_number: "+442079460123",
        region_information: [
          { region_type: "locality", region_name: "London" },
          { region_type: "administrative_area", region_name: "Greater London" }
        ],
        cost_information: { monthly_cost: "0.75", upfront_cost: "0.50" }
      }]
    }), { status: 200, headers: { "content-type": "application/json" } });
  };

  try {
    const numbers = await searchAvailablePhoneNumbers("GB", {
      administrativeArea: "Greater London"
    });
    assert.equal(requestUrl.pathname, "/v2/available_phone_numbers");
    assert.equal(requestUrl.searchParams.get("filter[country_code]"), "GB");
    assert.equal(requestUrl.searchParams.get("filter[limit]"), "15");
    assert.equal(requestUrl.searchParams.get("filter[phone_number_type]"), "local");
    assert.equal(requestOptions.headers.Authorization, "Bearer test-api-key");
    assert.equal(requestUrl.searchParams.get("filter[locality]"), null);
    assert.equal(requestUrl.searchParams.get("filter[administrative_area]"), "Greater London");
    assert.deepEqual(requestUrl.searchParams.getAll("filter[features][]"), ["voice", "sms"]);
    assert.deepEqual(numbers, [{
      id: "+442079460123",
      phoneNumber: "+442079460123",
      country: "United Kingdom",
      countryCode: "GB",
      locality: "London",
      region: "Greater London",
      city: "London",
      dialingCode: "+44",
      flag: "🇬🇧",
      numberType: "VIP_PRIVATE",
      monthlyCost: "0.75",
      upfrontCost: "0.50"
    }]);
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Telnyx Puerto Rico search uses the US national destination code filter", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let requestUrl;
  global.fetch = async (url) => {
    requestUrl = new URL(String(url));
    return new Response(JSON.stringify({ data: [] }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  };
  try {
    await searchAvailablePhoneNumbers("US", {
      nationalDestinationCode: "787"
    });
    assert.equal(requestUrl.searchParams.get("filter[country_code]"), "US");
    assert.equal(requestUrl.searchParams.get("filter[national_destination_code]"), "787");
    assert.equal(requestUrl.searchParams.get("filter[administrative_area]"), null);
    assert.equal(requestUrl.searchParams.get("filter[locality]"), null);
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
  await assert.rejects(
    searchAvailablePhoneNumbers("US", { locality: "New York", administrativeArea: "NY" }),
    /cannot combine locality and administrative area/
  );
});

test("available-number searches preserve Telnyx error status and body without retrying rate limits", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let requestCount = 0;
  const responseBody = JSON.stringify({ errors: [{ code: "rate_limited", detail: "Try later" }] });
  global.fetch = async () => {
    requestCount += 1;
    return new Response(responseBody, { status: 429 });
  };
  try {
    await assert.rejects(
      searchAvailablePhoneNumbers("US"),
      (error) => error.status === 429 && error.responseBody === responseBody
    );
    assert.equal(requestCount, 1);
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Telnyx VIP orders use the exact selected number and the user's SIP connection", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  let requestBody;
  global.fetch = async (url, options) => {
    assert.equal(String(url), "https://api.telnyx.com/v2/number_orders");
    requestBody = JSON.parse(options.body);
    return new Response(JSON.stringify({
      data: {
        phone_numbers: [{ id: "ordered-number-id", phone_number: "+442079460123" }]
      }
    }), { status: 201, headers: { "content-type": "application/json" } });
  };

  try {
    const order = await orderPhoneNumber({
      phoneNumber: "+442079460123",
      connectionId: "user-sip-connection",
      messagingProfileId: "messaging-profile"
    });
    assert.equal(order.phone_numbers[0].phone_number, "+442079460123");
    assert.deepEqual(requestBody, {
      phone_numbers: [{ phone_number: "+442079460123" }],
      connection_id: "user-sip-connection",
      messaging_profile_id: "messaging-profile"
    });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Telnyx API calls use the v2 endpoint, bearer auth, and retry transient failures", async () => {
  const originalFetch = global.fetch;
  const requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url: String(url), options });
    if (requests.length === 1) {
      return new Response("temporary", { status: 503, headers: { "retry-after": "0.001" } });
    }
    return new Response(JSON.stringify({ data: { id: "connection-id" } }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  };

  try {
    const response = await telnyxRequest("/credential_connections", {
      method: "POST",
      apiKey: "test-api-key",
      body: { user_name: "testuser" }
    });
    assert.equal(response.data.id, "connection-id");
    assert.equal(requests.length, 2);
    assert.equal(requests[0].url, "https://api.telnyx.com/v2/credential_connections");
    assert.equal(requests[1].options.headers.Authorization, "Bearer test-api-key");
    assert.equal(requests[1].options.body, JSON.stringify({ user_name: "testuser" }));
  } finally {
    global.fetch = originalFetch;
  }
});

test("Telnyx SIP provisioning requires and attaches an outbound voice profile", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const originalOutboundProfileId = process.env.TELNYX_OUTBOUND_PROFILE_ID;
  const originalVoiceProfileId = process.env.TELNYX_OUTBOUND_VOICE_PROFILE_ID;
  process.env.TELNYX_API_KEY = "test-api-key";
  delete process.env.TELNYX_OUTBOUND_PROFILE_ID;
  delete process.env.TELNYX_OUTBOUND_VOICE_PROFILE_ID;

  try {
    await assert.rejects(
      createCredentialConnection({ username: "testuser", password: "test-password", userId: "user-id" }),
      (error) => error.status === 503
    );
    assert.equal(isSipProvisioningConfigured(), false);
    delete process.env.TELNYX_API_KEY;
    assert.equal(isSipProvisioningConfigured(), false);
    process.env.TELNYX_API_KEY = "test-api-key";
    process.env.TELNYX_OUTBOUND_PROFILE_ID = "voice-profile-id";
    assert.equal(isSipProvisioningConfigured(), true);
    let requestBody;
    global.fetch = async (_url, options) => {
      requestBody = JSON.parse(options.body);
      return new Response(JSON.stringify({ data: { id: "connection-id" } }), {
        status: 201,
        headers: { "content-type": "application/json" }
      });
    };
    assert.equal(
      await createCredentialConnection({
        username: "testuser",
        password: "test-password",
        userId: "user-id"
      }),
      "connection-id"
    );
    assert.equal(requestBody.outbound.outbound_voice_profile_id, "voice-profile-id");
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
    if (originalOutboundProfileId === undefined) delete process.env.TELNYX_OUTBOUND_PROFILE_ID;
    else process.env.TELNYX_OUTBOUND_PROFILE_ID = originalOutboundProfileId;
    if (originalVoiceProfileId === undefined) delete process.env.TELNYX_OUTBOUND_VOICE_PROFILE_ID;
    else process.env.TELNYX_OUTBOUND_VOICE_PROFILE_ID = originalVoiceProfileId;
  }
});

test("Telnyx cleanup treats already-removed resources as idempotent", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  process.env.TELNYX_API_KEY = "test-api-key";
  global.fetch = async () => new Response(JSON.stringify({ errors: [{ code: "not_found" }] }), {
    status: 404,
    headers: { "content-type": "application/json" }
  });
  try {
    await deleteCredentialConnection("missing-connection");
    await updatePhoneNumberConnection("missing-number", null);
    await assert.rejects(
      updatePhoneNumberConnection("missing-number", "connection-id"),
      /Telnyx rejected/
    );
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Telnyx number updates attach the SIP connection ID", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  let request;
  process.env.TELNYX_API_KEY = "test-api-key";
  global.fetch = async (url, options) => {
    request = { url: String(url), body: JSON.parse(options.body) };
    return new Response(JSON.stringify({ data: { id: "number-id" } }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  };
  try {
    await updatePhoneNumberConnection("number-id", "connection-id");
    assert.equal(request.url, "https://api.telnyx.com/v2/phone_numbers/number-id");
    assert.deepEqual(request.body, { connection_id: "connection-id" });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
  }
});

test("Telnyx sends app sign-in SMS through the configured messaging profile", async () => {
  const originalFetch = global.fetch;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const originalMessagingProfileId = process.env.TELNYX_MESSAGING_PROFILE_ID;
  process.env.TELNYX_API_KEY = "test-api-key";
  process.env.TELNYX_MESSAGING_PROFILE_ID = "messaging-profile-id";
  let requestBody;
  global.fetch = async (_url, options) => {
    requestBody = JSON.parse(options.body);
    return new Response(JSON.stringify({ data: { id: "message-id" } }), {
      status: 202,
      headers: { "content-type": "application/json" }
    });
  };

  try {
    await sendSms({ to: "+15551234567", text: "Your sign-in code is 123456." });
    assert.deepEqual(requestBody, {
      to: "+15551234567",
      messaging_profile_id: "messaging-profile-id",
      text: "Your sign-in code is 123456."
    });
  } finally {
    global.fetch = originalFetch;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
    if (originalMessagingProfileId === undefined) delete process.env.TELNYX_MESSAGING_PROFILE_ID;
    else process.env.TELNYX_MESSAGING_PROFILE_ID = originalMessagingProfileId;
  }
});

test("Telnyx SMS rejections return a friendly message and log the provider response", async () => {
  const originalFetch = global.fetch;
  const originalConsoleError = console.error;
  const originalApiKey = process.env.TELNYX_API_KEY;
  const originalMessagingProfileId = process.env.TELNYX_MESSAGING_PROFILE_ID;
  const providerResponse = JSON.stringify({ errors: [{ detail: "Invalid destination number." }] });
  const loggedMessages = [];
  process.env.TELNYX_API_KEY = "test-api-key";
  process.env.TELNYX_MESSAGING_PROFILE_ID = "messaging-profile-id";
  global.fetch = async () => new Response(providerResponse, {
    status: 400,
    headers: { "content-type": "application/json" }
  });
  console.error = (...args) => loggedMessages.push(args.join(" "));

  try {
    await assert.rejects(
      sendSms({ to: "+15551234567", text: "Your sign-in code is 123456." }),
      (error) => error.status === 400 &&
        error.message === "Unable to send SMS to this number right now. Please try another country code or use Email & Password login."
    );
    assert.ok(loggedMessages.some((message) => message.includes(providerResponse)));
  } finally {
    global.fetch = originalFetch;
    console.error = originalConsoleError;
    if (originalApiKey === undefined) delete process.env.TELNYX_API_KEY;
    else process.env.TELNYX_API_KEY = originalApiKey;
    if (originalMessagingProfileId === undefined) delete process.env.TELNYX_MESSAGING_PROFILE_ID;
    else process.env.TELNYX_MESSAGING_PROFILE_ID = originalMessagingProfileId;
  }
});

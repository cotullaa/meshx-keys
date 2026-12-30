// Production-Hardened E2E Test Suite for MeshX Keys v2.0 + Razorpay HMAC Webhooks
process.env.RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || 'whsec_test_meshx_12345';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { server, getMasterKey, getAdminPassword } = require('../server/index.js');

async function req(base, path, opts = {}) {
  const res = await fetch(`${base}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, headers: res.headers, data };
}

server.listen(0, '127.0.0.1', async () => {
  const base = `http://127.0.0.1:${server.address().port}`;
  const authHeader = { Authorization: `Bearer ${getMasterKey()}` };
  const createdKeyIds = [];

  try {
    // 1. Health & storage engine check
    const health = await req(base, '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.storage, 'sqlite-wal');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.ok((health.headers.get('content-security-policy') || '').includes("script-src 'self'"));
    assert.ok((health.headers.get('permissions-policy') || '').includes('camera=()'));
    console.log('✓ Health check + SQLite WAL + strict CSP/security headers OK');

    // 1b. Malformed JSON rejected cleanly (400)
    const badJsonRes = await fetch(`${base}/v1/keys/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid-json'
    });
    assert.equal(badJsonRes.status, 400);
    console.log('✓ Malformed JSON rejected cleanly (400)');

    // 2. Management routes MUST block unauthenticated requests
    const unauthState = await req(base, '/api/state');
    assert.equal(unauthState.status, 401);
    const unauthCreate = await req(base, '/v1/keys/create', { method: 'POST', body: JSON.stringify({ name: 'Hack' }) });
    assert.equal(unauthCreate.status, 401);
    console.log('✓ Unauthenticated admin access blocked (401)');

    // 3. Bad password rejected; valid password issues HttpOnly session cookie
    const badLogin = await req(base, '/api/auth/login', { method: 'POST', body: JSON.stringify({ password: 'wrong' }) });
    assert.equal(badLogin.status, 401);
    const okLogin = await req(base, '/api/auth/login', { method: 'POST', body: JSON.stringify({ password: getAdminPassword() }) });
    assert.equal(okLogin.status, 200);
    const cookie = okLogin.headers.get('set-cookie');
    assert.ok(cookie && cookie.includes('HttpOnly') && cookie.includes('SameSite=Strict'));
    const cookieHeader = { Cookie: cookie.split(';')[0] };
    const authState = await req(base, '/api/state', { headers: cookieHeader });
    assert.equal(authState.status, 200);
    console.log('✓ Admin login + HttpOnly SameSite=Strict session cookie OK');

    // 4. Logout invalidates session
    await req(base, '/api/auth/logout', { method: 'POST', headers: cookieHeader });
    const afterLogout = await req(base, '/api/state', { headers: cookieHeader });
    assert.equal(afterLogout.status, 401);
    console.log('✓ Logout revokes session in SQLite OK');

    // 5. Unknown key rejected (public /v1/keys/verify)
    const bad = await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: 'mx_live_nope' }) });
    assert.equal(bad.data.valid, false);
    assert.equal(bad.data.code, 'NOT_FOUND');
    console.log('✓ Unknown key rejected (NOT_FOUND)');

    // 6. Rate limiting (persistent SQLite window)
    const rlKey = await req(base, '/v1/keys/create', {
      method: 'POST',
      headers: authHeader,
      body: JSON.stringify({ name: 'RL Test', apiId: 'api_prod_main', ownerId: 't1', remaining: 5, rateLimit: { limit: 2, windowSec: 60 } })
    });
    assert.equal(rlKey.status, 201);
    createdKeyIds.push(rlKey.data.keyId);

    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: rlKey.data.key }) })).data.valid, true);
    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: rlKey.data.key }) })).data.valid, true);
    const v3 = await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: rlKey.data.key }) });
    assert.equal(v3.data.valid, false);
    assert.equal(v3.data.code, 'RATE_LIMITED');
    console.log('✓ Persistent SQLite sliding-window rate limit OK');

    // 7. Atomic credit exhaustion + top-up + revoke + wrong API
    const crKey = await req(base, '/v1/keys/create', {
      method: 'POST',
      headers: authHeader,
      body: JSON.stringify({ name: 'Credit Test', remaining: 1, rateLimit: { limit: 20, windowSec: 60 } })
    });
    createdKeyIds.push(crKey.data.keyId);

    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: crKey.data.key }) })).data.remaining, 0);
    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: crKey.data.key }) })).data.code, 'INSUFFICIENT_CREDITS');
    await req(base, '/v1/keys/update', { method: 'POST', headers: authHeader, body: JSON.stringify({ keyId: crKey.data.keyId, addCredits: 5 }) });
    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: crKey.data.key }) })).data.remaining, 4);
    await req(base, '/v1/keys/revoke', { method: 'POST', headers: authHeader, body: JSON.stringify({ keyId: crKey.data.keyId }) });
    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: crKey.data.key }) })).data.code, 'REVOKED');
    assert.equal((await req(base, '/v1/keys/verify', { method: 'POST', body: JSON.stringify({ key: rlKey.data.key, apiId: 'api_ai_gateway' }) })).data.code, 'WRONG_API');
    console.log('✓ Atomic credits, top-up, revoke & namespace isolation OK');

    // 8. Razorpay HMAC-SHA256 webhook verification + idempotency
    const payCfg = await req(base, '/api/payments/config');
    assert.equal(payCfg.status, 200);
    assert.equal(payCfg.data.webhookConfigured, true);

    const whPayload = JSON.stringify({
      event: 'payment.captured',
      payload: { payment: { entity: { id: 'pay_e2e_test_001', order_id: 'order_e2e_001', email: 'buyer@test.dev', notes: { planId: 'starter99' } } } }
    });
    const badWh = await fetch(`${base}/api/webhooks/razorpay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-razorpay-signature': 'bad_sig' },
      body: whPayload
    });
    assert.equal(badWh.status, 401);

    const goodSig = crypto.createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET).update(whPayload).digest('hex');
    const goodWh1 = await fetch(`${base}/api/webhooks/razorpay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-razorpay-signature': goodSig },
      body: whPayload
    });
    const whData1 = await goodWh1.json();
    assert.equal(goodWh1.status, 200);
    assert.equal(whData1.duplicate, false);
    if (whData1.keyId) createdKeyIds.push(whData1.keyId);

    const goodWh2 = await fetch(`${base}/api/webhooks/razorpay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-razorpay-signature': goodSig },
      body: whPayload
    });
    const whData2 = await goodWh2.json();
    assert.equal(goodWh2.status, 200);
    assert.equal(whData2.duplicate, true);
    console.log('✓ Razorpay HMAC-SHA256 webhook & idempotency OK');

    // 9. Static homepage served
    const html = await fetch(`${base}/`).then((r) => r.text());
    assert.ok(html.includes('API infrastructure'));
    console.log('✓ Big Tech homepage served cleanly');

    console.log('\nALL 9 HARDENED + RAZORPAY E2E TESTS PASSED!');
  } finally {
    for (const id of createdKeyIds) {
      await fetch(`${base}/v1/keys/${id}`, { method: 'DELETE', headers: authHeader }).catch(() => {});
    }
    server.close();
  }
});

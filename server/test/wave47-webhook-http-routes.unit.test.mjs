import assert from 'node:assert/strict';
import {createHash, createHmac} from 'node:crypto';
import http from 'node:http';
import {after, test} from 'node:test';

// These modules snapshot the local environment at import time.
const envKeys = ['PILOT_NETWORK', 'VALUN_ENVIRONMENT', 'GITBILLS_STRIPE_WEBHOOK_SECRET', 'GITBILLS_BTCPAY_WEBHOOK_SECRET'];
const originalEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
process.env.PILOT_NETWORK = 'valun-testnet-1';
delete process.env.VALUN_ENVIRONMENT;
const {createHandler} = await import('../lib/http.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
after(() => {
  for (const [key, value] of Object.entries(originalEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

const QUOTE = 'vq_0123456789abcdef', LAUNCH = 'vl_fedcba9876543210', UNKNOWN = 'vq_eeeeeeeeeeeeeeee';
const ADMIN = 'wave47-admin-token-never-reflect', SECRET = 'wave47-provider-secret-never-reflect';
const NOW = Date.now(), MAX_HTTP_BODY = 256 * 1024;
const providers = {
  stripe: {header: 'stripe-signature', env: 'GITBILLS_STRIPE_WEBHOOK_SECRET', order: QUOTE, limit: 8192},
  btcpay: {header: 'btcpay-sig', env: 'GITBILLS_BTCPAY_WEBHOOK_SECRET', order: LAUNCH, limit: 256},
};
const clone = value => structuredClone(value);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const webhookPath = provider => `/pilot/v1/gitbills/webhooks/${provider}`;
const adminPath = (order, canonical = false) => `${canonical ? '/pilot/v1' : ''}/admin/gitbills/paid-orders${order === undefined ? '' : `/${order}/ack`}`;

function eventFor(provider, overrides = {}) {
  return provider === 'stripe' ? {
    id: 'evt_wave47_never_reflect', type: 'checkout.session.completed',
    data: {object: {payment_status: 'paid', client_reference_id: QUOTE, metadata: {}, amount_total: 100, currency: 'usd'}},
    ...overrides,
  } : {
    deliveryId: 'delivery_wave47_never_reflect', type: 'InvoiceSettled', invoiceId: 'invoice_wave47_never_reflect',
    metadata: {orderId: LAUNCH, amount_sats: 1000}, ...overrides,
  };
}
const bodyFor = (provider, event = eventFor(provider)) => Buffer.from(JSON.stringify(event));
function sign(provider, body, {secret = SECRET, timestamp = Math.floor(NOW / 1000)} = {}) {
  const hmac = createHmac('sha256', secret);
  if (provider === 'stripe') hmac.update(`${timestamp}.`);
  const digest = hmac.update(body).digest('hex');
  return provider === 'stripe' ? `t=${timestamp},v1=${digest}` : `sha256=${digest}`;
}
function queueEntry(order = QUOTE, eventId = 'queue_event_1') {
  return {event_id: eventId, order_ref: order, payment_verified: true,
    payment_rail: order.startsWith('vq_') ? 'stripe' : 'lightning', payment_verified_at: new Date(NOW).toISOString(),
    ...(order.startsWith('vq_') ? {amount_cents: 100, currency: 'usd'} : {amount_sats: 1000, invoice_id: 'invoice_queue'})};
}
function paidState(entries = [queueEntry()]) {
  return {
    gitbills_quotes: [{quote_id: QUOTE, price_usd_cents: 100, price_sats: 1000, payment_verified: true}],
    gitbills_launches: [{launch_id: LAUNCH, price_usd_cents: 100, price_sats: 1000, payment_verified: true}],
    gitbills_paid_queue: entries,
  };
}

async function withServer(run, options = {}) {
  const savedEnv = Object.fromEntries(Object.values(providers).map(({env}) => [env, process.env[env]]));
  for (const {env} of Object.values(providers)) process.env[env] = SECRET;
  for (const [key, value] of Object.entries(options.env ?? {})) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  let tail = Promise.resolve();
  const f = {saves: 0, authenticationCalls: 0, serialCalls: 0, persisted: undefined};
  const pilot = {
    s: {
      gitbills_quotes: [{quote_id: QUOTE, price_usd_cents: 100, price_sats: 1000}],
      gitbills_launches: [{launch_id: LAUNCH, price_usd_cents: 100, price_sats: 1000}],
      gitbills_paid_queue: [], gitbills_webhook_events: [], ...(options.state ?? {}),
    },
    now: () => NOW,
    serial(operation) {
      f.serialCalls++;
      const next = tail.then(operation, operation);
      tail = next.catch(() => {});
      return next;
    },
    save() {
      f.saves++;
      if (options.saveError) throw options.saveError;
      f.persisted = clone(this.s);
    },
    authenticate() { f.authenticationCalls++; throw new Error('participant authentication must not run'); },
  };
  if (options.prepare) options.prepare(pilot, f);
  const cfg = {pilotRateLimitPerMinute: 100000, pilotReadLimitPerMinute: 100000, ...(options.cfg ?? {})};
  const pilotRoutes = options.noPilotRoutes ? undefined
    : createPilotRoutes({pilot, cfg, adminTokenHash: options.noAdminTokenHash ? undefined : sha256(ADMIN)});
  const handler = createHandler({service: {}, mcp: {}, cfg, publicDir: '.', pilotRoutes});
  const server = http.createServer((req, res) => {
    if (options.remoteAddress) Object.defineProperty(req.socket, 'remoteAddress', {value: options.remoteAddress, configurable: true});
    handler(req, res);
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  f.pilot = pilot;
  f.request = ({method = 'POST', path, headers = {}, body = Buffer.alloc(0), chunks} = {}) => new Promise((resolve, reject) => {
    const requestHeaders = Array.isArray(headers) ? ['Origin', 'https://untrusted.example', ...headers]
      : {origin: 'https://untrusted.example', ...headers};
    const req = http.request({hostname: '127.0.0.1', port: server.address().port, method, path, headers: requestHeaders, agent: false}, res => {
      const received = [];
      res.on('data', chunk => received.push(chunk));
      res.on('error', reject);
      res.on('end', () => {
        const raw = Buffer.concat(received);
        let json;
        try { json = JSON.parse(raw.toString('utf8')); } catch { /* HEAD has no body. */ }
        resolve({status: res.statusCode, headers: res.headers, raw, json});
      });
    });
    req.setTimeout(5000, () => req.destroy(new Error('live HTTP test timed out')));
    req.on('error', reject);
    if (chunks) { for (const chunk of chunks) req.write(chunk); req.end(); }
    else req.end(body);
  });
  f.webhook = (provider, options = {}) => {
    const body = options.body ?? bodyFor(provider, options.event);
    const headers = options.headers ?? {[providers[provider].header]: sign(provider, body, options.signature)};
    return f.request({path: webhookPath(provider), ...options, body, headers});
  };
  f.admin = (order, options = {}) => f.request({method: order === undefined ? 'GET' : 'POST',
    path: adminPath(order, options.canonical), headers: {'x-valun-admin': ADMIN, origin: 'https://untrusted.example'}, ...options});
  try {
    await run(f);
    assert.equal(f.authenticationCalls, 0, 'webhooks and admin bypass participant authentication');
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}
function assertNoCors(response) {
  assert.deepEqual(Object.keys(response.headers).filter(header => header.startsWith('access-control-')), []);
}
function assertSmallJson(response) {
  assertNoCors(response);
  assert.ok(response.raw.byteLength <= 256, `response is ${response.raw.byteLength} bytes`);
  assert.match(response.headers['content-type'] ?? '', /application\/json/);
  assert.ok(response.json && typeof response.json === 'object');
  const text = response.raw.toString('utf8');
  for (const value of [SECRET, ADMIN, QUOTE, LAUNCH, UNKNOWN, 'evt_wave47_never_reflect', 'delivery_wave47_never_reflect', 'invoice_wave47_never_reflect'])
    assert.ok(!text.includes(value), `response reflected ${value}`);
  assert.doesNotMatch(text, /[a-f0-9]{64}/i, 'response must not reflect a digest');
}
function assertError(response, status, error, admin = false) {
  assert.equal(response.status, status);
  assertSmallJson(response);
  assert.equal(response.json.error, error);
  assert.equal(typeof response.json.message, 'string');
  assert.deepEqual(Object.keys(response.json).sort(), ['error', 'message']);
  if (admin) assertNoCors(response);
}
function assertWebhookSuccess(response, duplicate = false) {
  assert.equal(response.status, 200);
  assertSmallJson(response);
  assert.deepEqual(response.json, {ok: true, duplicate});
}
function assertAck(response) {
  assert.equal(response.status, 200);
  assert.deepEqual(response.json, {ok: true});
  assertNoCors(response);
}
async function withoutErrorLog(run) {
  const errors = [], originalError = console.error;
  console.error = (...args) => errors.push(args);
  try { await run(); assert.deepEqual(errors, [], 'exception details must not be logged'); }
  finally { console.error = originalError; }
}

for (const provider of Object.keys(providers)) {
  const {header, env, order, limit} = providers[provider];
  test(`wave47 ${provider}: valid public webhook records payment before participant bootstrap`, async () => {
    await withServer(async f => {
      assertWebhookSuccess(await f.webhook(provider));
      assert.equal(f.saves, 1);
      assert.equal(f.pilot.s.gitbills_paid_queue.length, 1);
      assert.equal(f.pilot.s.gitbills_paid_queue[0].order_ref, order);
      assert.equal(f.pilot.s.gitbills_paid_queue[0].payment_verified, true);
      assert.equal(f.pilot.s.gitbills_paid_queue[0].payment_rail, provider === 'stripe' ? 'stripe' : 'lightning');
      assert.deepEqual(f.persisted, f.pilot.s);
    });
  });
  test(`wave47 ${provider}: signature uses original JSON whitespace bytes`, async () => {
    await withServer(async f => {
      const body = Buffer.from(`\r\n  ${JSON.stringify(eventFor(provider), null, 2)}\t\r\n`);
      assertWebhookSuccess(await f.webhook(provider, {body}));
    });
  });
  test(`wave47 ${provider}: chunked request preserves a split UTF-8 sequence`, async () => {
    await withServer(async f => {
      const body = bodyFor(provider, eventFor(provider, {padding: 'caf\u00e9'}));
      const split = body.indexOf(Buffer.from('\u00e9')) + 1;
      assert.ok(split > 0);
      assertWebhookSuccess(await f.webhook(provider, {body, chunks: [body.subarray(0, split), body.subarray(split)]}));
    });
  });
  test(`wave47 ${provider}: correctly signed invalid UTF-8 reaches validation without a signature mismatch`, async () => {
    await withServer(async f => {
      const base = bodyFor(provider);
      const body = Buffer.concat([base.subarray(0, -1), Buffer.from(',"padding":"'), Buffer.from([0xff]), Buffer.from('"}')]);
      assertError(await f.webhook(provider, {body}), 400, 'invalid_field');
      assert.equal(f.saves, 0);
    });
  });
  test(`wave47 ${provider}: tampering with signed body is bad_signature`, async () => {
    await withServer(async f => {
      const body = bodyFor(provider);
      assertError(await f.webhook(provider, {body: Buffer.concat([body, Buffer.from(' ')]), headers: {[header]: sign(provider, body)}}), 401, 'bad_signature');
      assert.equal(f.saves, 0);
    });
  });
  for (const secret of [undefined, '']) {
    test(`wave47 ${provider}: ${secret === undefined ? 'absent' : 'empty'} secret fails closed`, async () => {
      await withServer(async f => {
        assertError(await f.webhook(provider), 503, 'webhook_not_configured');
        assert.equal(f.saves, 0);
      }, {env: {[env]: secret}});
    });
  }
  test(`wave47 ${provider}: absent pilot routes returns webhook_not_configured`, async () => {
    await withServer(async f => {
      assertError(await f.webhook(provider), 503, 'webhook_not_configured');
      assert.equal(f.saves, 0);
      assert.equal(f.serialCalls, 0);
    }, {noPilotRoutes: true});
  });
  test(`wave47 ${provider}: missing signature is invalid_field`, async () => {
    await withServer(async f => { assertError(await f.webhook(provider, {headers: {}}), 400, 'invalid_field'); assert.equal(f.saves, 0); });
  });
  for (const malformed of ['', 'malformed-never-reflect', provider === 'stripe' ? 't=123,v1=zz' : 'sha256=zz']) {
    test(`wave47 ${provider}: malformed signature ${JSON.stringify(malformed)} is invalid_field`, async () => {
      await withServer(async f => { assertError(await f.webhook(provider, {headers: {[header]: malformed}}), 400, 'invalid_field'); assert.equal(f.saves, 0); });
    });
  }
  test(`wave47 ${provider}: signature above header cap is invalid_field`, async () => {
    await withServer(async f => { assertError(await f.webhook(provider, {headers: {[header]: 'a'.repeat(limit + 1)}}), 400, 'invalid_field'); assert.equal(f.saves, 0); });
  });
  for (const mixedCase of [false, true]) {
    test(`wave47 ${provider}: duplicate ${mixedCase ? 'mixed-case' : 'same-case'} signature headers are invalid_field`, async () => {
      await withServer(async f => {
        const body = bodyFor(provider), signature = sign(provider, body);
        assertError(await f.webhook(provider, {body, headers: ['Host', '127.0.0.1', header, signature, mixedCase ? header.toUpperCase() : header, signature]}), 400, 'invalid_field');
        assert.equal(f.saves, 0);
      });
    });
  }
  test(`wave47 ${provider}: well-formed incorrect HMAC is bad_signature`, async () => {
    await withServer(async f => { assertError(await f.webhook(provider, {signature: {secret: 'wrong-secret-never-reflect'}}), 401, 'bad_signature'); assert.equal(f.saves, 0); });
  });
  for (const size of [65536, 65537, MAX_HTTP_BODY, MAX_HTTP_BODY + 1]) {
    test(`wave47 ${provider}: ${size}-byte body enforces helper and HTTP boundaries`, async () => {
      await withServer(async f => {
        const json = bodyFor(provider), body = Buffer.concat([json, Buffer.alloc(size - json.length, 0x20)]);
        const response = await f.webhook(provider, {body});
        if (size === 65536) assertWebhookSuccess(response);
        else assertError(response, size > MAX_HTTP_BODY ? 413 : 400, size > MAX_HTTP_BODY ? 'too_large' : 'invalid_field');
        assert.equal(f.saves, size === 65536 ? 1 : 0);
      });
    });
  }
  test(`wave47 ${provider}: chunked body beyond HTTP limit returns bounded too_large`, async () => {
    await withServer(async f => {
      const body = Buffer.alloc(MAX_HTTP_BODY + 1, 0x20);
      assertError(await f.webhook(provider, {body, chunks: [body.subarray(0, 131072), body.subarray(131072)]}), 413, 'too_large');
      assert.equal(f.saves, 0);
    });
  });
  for (const malformedBody of ['', '{"bad":"json"', 'null']) {
    test(`wave47 ${provider}: signed invalid payload ${JSON.stringify(malformedBody)} is invalid_field`, async () => {
      await withServer(async f => { assertError(await f.webhook(provider, {body: Buffer.from(malformedBody)}), 400, 'invalid_field'); assert.equal(f.saves, 0); });
    });
  }
  test(`wave47 ${provider}: unsupported event type is invalid_field`, async () => {
    await withServer(async f => { assertError(await f.webhook(provider, {event: eventFor(provider, {type: 'unsupported-never-reflect'})}), 400, 'invalid_field'); assert.equal(f.saves, 0); });
  });
  test(`wave47 ${provider}: unknown order is not_found without reflection`, async () => {
    await withServer(async f => {
      const event = eventFor(provider);
      if (provider === 'stripe') event.data.object.client_reference_id = UNKNOWN;
      else event.metadata.orderId = UNKNOWN;
      assertError(await f.webhook(provider, {event}), 404, 'not_found');
      assert.equal(f.saves, 0);
    });
  });
  test(`wave47 ${provider}: underpayment is invalid_field`, async () => {
    await withServer(async f => {
      const event = eventFor(provider);
      if (provider === 'stripe') event.data.object.amount_total = 99;
      else event.metadata.amount_sats = 999;
      assertError(await f.webhook(provider, {event}), 400, 'invalid_field');
      assert.equal(f.saves, 0);
    });
  });
  test(`wave47 ${provider}: repeated event is idempotent and saves once`, async () => {
    await withServer(async f => {
      assertWebhookSuccess(await f.webhook(provider));
      const before = clone(f.pilot.s);
      assertWebhookSuccess(await f.webhook(provider), true);
      assert.equal(f.saves, 1);
      assert.deepEqual(f.pilot.s, before);
    });
  });
  test(`wave47 ${provider}: duplicate detection survives a persisted state reload`, async () => {
    let persisted;
    await withServer(async f => {
      assertWebhookSuccess(await f.webhook(provider));
      assert.equal(f.saves, 1);
      persisted = clone(f.persisted);
    });
    await withServer(async f => {
      assertWebhookSuccess(await f.webhook(provider), true);
      assert.equal(f.saves, 0);
      assert.deepEqual(f.pilot.s, persisted);
      assert.equal(f.pilot.s.gitbills_paid_queue.length, 1);
    }, {state: clone(persisted)});
  });
  test(`wave47 ${provider}: concurrent retries persist one queue entry`, async () => {
    await withServer(async f => {
      const responses = await Promise.all(Array.from({length: 6}, () => f.webhook(provider)));
      for (const response of responses) assertWebhookSuccess(response, response.json.duplicate);
      assert.equal(responses.filter(response => !response.json.duplicate).length, 1);
      assert.equal(responses.filter(response => response.json.duplicate).length, 5);
      assert.equal(f.saves, 1);
      assert.equal(f.pilot.s.gitbills_paid_queue.length, 1);
      assert.ok(f.serialCalls >= 6);
    });
  });
  test(`wave47 ${provider}: save failure rolls back state and hides exception details`, async () => {
    await withoutErrorLog(() => withServer(async f => {
      const before = clone(f.pilot.s);
      const response = await f.webhook(provider);
      assertError(response, 500, 'internal_error');
      assert.ok(!response.raw.toString().includes('database-never-reflect'));
      assert.deepEqual(f.pilot.s, before);
      assert.equal(f.saves, 1);
    }, {saveError: new Error(`database-never-reflect ${SECRET}`)}));
  });
  test(`wave47 ${provider}: rate limit returns bounded generic error`, async () => {
    await withServer(async f => {
      assertWebhookSuccess(await f.webhook(provider));
      assertError(await f.webhook(provider), 429, 'rate_limited');
      assert.equal(f.saves, 1);
    }, {cfg: {pilotRateLimitPerMinute: 1, pilotReadLimitPerMinute: 1}});
  });
  for (const method of ['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']) {
    test(`wave47 ${provider}: ${method} is rejected with Allow POST before authentication`, async () => {
      await withServer(async f => {
        const response = await f.request({method, path: webhookPath(provider)});
        assert.equal(response.status, 405);
        assert.equal(response.headers.allow, 'POST');
        if (method === 'HEAD') { assert.equal(response.raw.length, 0); assertNoCors(response); }
        else assertError(response, 405, 'method_not_allowed');
        assert.equal(f.saves, 0);
      });
    });
  }
}
test('wave47 stripe: rotated v1 signatures are accepted within one header', async () => {
  await withServer(async f => {
    const body = bodyFor('stripe');
    const signature = `v1=${'0'.repeat(64)},${sign('stripe', body)},v1=${'f'.repeat(64)}`;
    assertWebhookSuccess(await f.webhook('stripe', {body, headers: {'stripe-signature': signature}}));
    assert.equal(f.saves, 1);
  });
});
test('wave47 stripe: duplicate timestamps within one signature header are invalid_field', async () => {
  await withServer(async f => {
    const body = bodyFor('stripe');
    const signature = `${sign('stripe', body)},t=${Math.floor(NOW / 1000)}`;
    assertError(await f.webhook('stripe', {body, headers: {'stripe-signature': signature}}), 400, 'invalid_field');
    assert.equal(f.saves, 0);
  });
});
for (const offset of [-3600, 3600]) {
  test(`wave47 stripe: ${offset < 0 ? 'stale' : 'future'} timestamp is bad_signature`, async () => {
    await withServer(async f => { assertError(await f.webhook('stripe', {signature: {timestamp: Math.floor(NOW / 1000) + offset}}), 401, 'bad_signature'); assert.equal(f.saves, 0); });
  });
}
for (const [field, value] of [['payment_status', 'unpaid'], ['currency', 'eur']]) {
  test(`wave47 stripe: invalid ${field} is invalid_field`, async () => {
    await withServer(async f => {
      const event = eventFor('stripe'); event.data.object[field] = value;
      assertError(await f.webhook('stripe', {event}), 400, 'invalid_field'); assert.equal(f.saves, 0);
    });
  });
}
test('wave47 btcpay: missing invoice identifier is invalid_field', async () => {
  await withServer(async f => {
    const event = eventFor('btcpay'); delete event.invoiceId;
    assertError(await f.webhook('btcpay', {event}), 400, 'invalid_field'); assert.equal(f.saves, 0);
  });
});
test('wave47 webhook: unexpected exception is generic and never logged', async () => {
  await withoutErrorLog(() => withServer(async f => {
    assertError(await f.webhook('stripe'), 500, 'internal_error'); assert.equal(f.saves, 0);
  }, {prepare(pilot) { pilot.serial = () => { throw new Error(`unexpected-never-reflect ${SECRET}`); }; }}));
});
test('wave47 webhook: object error code cannot coerce into the public error allowlist', async () => {
  await withoutErrorLog(() => withServer(async f => {
    assertError(await f.webhook('stripe'), 500, 'internal_error');
    assert.equal(f.saves, 0);
  }, {prepare(pilot) {
    pilot.serial = () => {
      throw {name: 'PilotError', code: {privateData: SECRET + 'x'.repeat(300), toString() { return 'invalid_field'; }}};
    };
  }}));
});
test('wave47 webhook: recognized error code cannot override the fixed status or response envelope', async () => {
  await withoutErrorLog(() => withServer(async f => {
    const response = await f.webhook('stripe');
    assertError(response, 400, 'invalid_field');
    assert.deepEqual(response.json, {error: 'invalid_field', message: 'Invalid webhook.'});
    assert.equal(f.saves, 0);
  }, {prepare(pilot) {
    pilot.serial = () => {
      throw {name: 'PilotError', code: 'invalid_field', status: 201, message: SECRET + 'x'.repeat(300), extra: {secret: SECRET}};
    };
  }}));
});
test('wave47 webhook: validation failures use one fixed generic message', async () => {
  await withServer(async f => {
    const responses = [await f.webhook('stripe', {headers: {}}), await f.webhook('stripe', {body: Buffer.from('{')}),
      await f.webhook('stripe', {event: eventFor('stripe', {type: 'private-event-never-reflect'})})];
    for (const response of responses) assertError(response, 400, 'invalid_field');
    assert.equal(new Set(responses.map(response => response.json.message)).size, 1);
  });
});

for (const canonical of [false, true]) {
  test(`wave47 admin: ${canonical ? 'canonical' : 'short'} list returns queue without CORS or mutation`, async () => {
    const entries = [queueEntry(), queueEntry(LAUNCH, 'queue_event_2')];
    await withServer(async f => {
      const before = clone(f.pilot.s), response = await f.admin(undefined, {canonical});
      assert.equal(response.status, 200); assert.deepEqual(response.json, {orders: entries}); assertNoCors(response);
      assert.deepEqual(f.pilot.s, before); assert.equal(f.saves, 0);
    }, {state: paidState(entries)});
  });
  test(`wave47 admin: ${canonical ? 'canonical' : 'short'} acknowledgment accepts empty body`, async () => {
    await withServer(async f => {
      assertAck(await f.admin(QUOTE, {canonical})); assert.deepEqual(f.pilot.s.gitbills_paid_queue, []); assert.equal(f.saves, 1);
    }, {state: paidState()});
  });
}
for (const [name, headers] of [
  ['missing admin token', {}], ['wrong admin token', {'x-valun-admin': 'wrong-admin-never-reflect'}],
  ['X-Forwarded-For', {'x-valun-admin': ADMIN, 'x-forwarded-for': '127.0.0.1'}],
  ['Fly-Client-IP', {'x-valun-admin': ADMIN, 'fly-client-ip': '127.0.0.1'}],
  ['Fly-Forwarded-Port', {'x-valun-admin': ADMIN, 'fly-forwarded-port': '443'}],
]) {
  for (const order of [undefined, QUOTE]) {
    test(`wave47 admin: ${name} denies ${order === undefined ? 'list' : 'acknowledgment'} without CORS`, async () => {
      await withServer(async f => {
        const before = clone(f.pilot.s);
        assertError(await f.admin(order, {headers: {...headers, origin: 'https://untrusted.example'}}), 404, 'not_found', true);
        assert.deepEqual(f.pilot.s, before); assert.equal(f.saves, 0);
      }, {state: paidState()});
    });
  }
}
for (const [name, options] of [['absent admin hash', {noAdminTokenHash: true}], ['nonloopback peer', {remoteAddress: '203.0.113.27'}]]) {
  for (const order of [undefined, QUOTE]) {
    test(`wave47 admin: ${name} denies ${order === undefined ? 'list' : 'acknowledgment'}`, async () => {
      await withServer(async f => { assertError(await f.admin(order), 404, 'not_found', true); assert.equal(f.saves, 0); }, {state: paidState(), ...options});
    });
  }
}
for (const remoteAddress of ['::1', '::ffff:127.0.0.1']) {
  for (const order of [undefined, QUOTE]) {
    test(`wave47 admin: loopback ${remoteAddress} permits ${order === undefined ? 'list' : 'acknowledgment'}`, async () => {
      const entries = [queueEntry()];
      await withServer(async f => {
        const response = await f.admin(order);
        if (order === undefined) {
          assert.equal(response.status, 200);
          assert.deepEqual(response.json, {orders: entries});
          assertNoCors(response);
          assert.equal(f.saves, 0);
        } else {
          assertAck(response);
          assert.deepEqual(f.pilot.s.gitbills_paid_queue, []);
          assert.equal(f.saves, 1);
        }
      }, {state: paidState(entries), remoteAddress});
    });
  }
}
for (const order of [QUOTE, LAUNCH]) {
  test(`wave47 admin: acknowledgment removes all ${order.startsWith('vq_') ? 'quote' : 'launch'} queue entries only`, async () => {
    const other = order === QUOTE ? LAUNCH : QUOTE, remaining = queueEntry(other, 'remaining_event');
    await withServer(async f => {
      const before = clone(f.pilot.s);
      assertAck(await f.admin(order, {body: Buffer.from('{}')}));
      before.gitbills_paid_queue = [remaining];
      assert.deepEqual(f.pilot.s, before, 'acknowledgment must not fulfill or activate any order');
      assert.deepEqual(f.persisted, before); assert.equal(f.saves, 1); assert.ok(f.serialCalls >= 1);
    }, {state: paidState([queueEntry(order, 'one'), remaining, queueEntry(order, 'two')])});
  });
}
test('wave47 admin: repeated acknowledgment succeeds without a second save', async () => {
  await withServer(async f => { assertAck(await f.admin(QUOTE)); assertAck(await f.admin(QUOTE)); assert.equal(f.saves, 1); }, {state: paidState()});
});
test('wave47 admin: verified order with no queue entry is an idempotent success', async () => {
  await withServer(async f => { assertAck(await f.admin(LAUNCH)); assert.equal(f.saves, 0); }, {state: paidState([])});
});
for (const order of [UNKNOWN, 'vq_bad', 'private-order-never-reflect', 'vq_0123456789abcdef%2Fextra']) {
  test(`wave47 admin: unknown or malformed acknowledgment reference ${order} is not_found`, async () => {
    await withServer(async f => { assertError(await f.admin(order), 404, 'not_found', true); assert.equal(f.saves, 0); }, {state: paidState()});
  });
}
test('wave47 admin: unpaid known order cannot be acknowledged', async () => {
  await withServer(async f => { assertError(await f.admin(QUOTE), 404, 'not_found', true); assert.equal(f.saves, 0); });
});
for (const body of ['{', '{"private-never-reflect":', '[]', 'null', 'true', '42', '"text"']) {
  test(`wave47 admin: malformed JSON or nonobject body ${JSON.stringify(body)} is bad_json`, async () => {
    await withServer(async f => { assertError(await f.admin(QUOTE, {body: Buffer.from(body)}), 400, 'bad_json', true); assert.equal(f.saves, 0); }, {state: paidState()});
  });
}
test('wave47 admin: object with nonempty fields is invalid_field', async () => {
  await withServer(async f => {
    assertError(await f.admin(QUOTE, {body: Buffer.from('{"extra":"private-never-reflect"}')}), 400, 'invalid_field', true); assert.equal(f.saves, 0);
  }, {state: paidState()});
});
test('wave47 admin: acknowledgment accepts exactly 4096 bytes', async () => {
  await withServer(async f => { assertAck(await f.admin(QUOTE, {body: Buffer.from(`{}${' '.repeat(4094)}`)})); assert.equal(f.saves, 1); }, {state: paidState()});
});
test('wave47 admin: acknowledgment above 4096 bytes is too_large without mutation', async () => {
  await withServer(async f => {
    const before = clone(f.pilot.s);
    assertError(await f.admin(QUOTE, {body: Buffer.from(`{}${' '.repeat(4095)}`)}), 413, 'too_large', true);
    assert.deepEqual(f.pilot.s, before); assert.equal(f.saves, 0);
  }, {state: paidState()});
});
test('wave47 admin: save failure restores the complete queue and permits a successful retry', async () => {
  const remaining = queueEntry(LAUNCH, 'second');
  const options = {state: paidState([queueEntry(), remaining]), saveError: new Error('simulated admin save failure')};
  // Admin routes preserve the existing shared error/logging behavior; webhook errors have a separate contract.
  const originalError = console.error;
  console.error = () => {};
  try {
    await withServer(async f => {
      const before = clone(f.pilot.s), response = await f.admin(QUOTE);
      assert.equal(response.status, 502);
      assert.deepEqual(response.json, {error: 'internal error'});
      assertNoCors(response);
      assert.deepEqual(f.pilot.s, before); assert.equal(f.saves, 1);
      delete options.saveError;
      assertAck(await f.admin(QUOTE));
      assert.deepEqual(f.pilot.s.gitbills_paid_queue, [remaining]);
      assert.equal(f.saves, 2);
    }, options);
  } finally { console.error = originalError; }
});
test('wave47 admin: concurrent acknowledgments serialize into one save', async () => {
  await withServer(async f => {
    const responses = await Promise.all(Array.from({length: 6}, () => f.admin(QUOTE)));
    for (const response of responses) assertAck(response);
    assert.deepEqual(f.pilot.s.gitbills_paid_queue, []); assert.equal(f.saves, 1); assert.ok(f.serialCalls >= 6);
  }, {state: paidState()});
});
test('wave47 webhook/admin: acknowledged payment stays deduplicated on provider retry', async () => {
  await withServer(async f => {
    assertWebhookSuccess(await f.webhook('stripe')); assertAck(await f.admin(QUOTE));
    assertWebhookSuccess(await f.webhook('stripe'), true);
    assert.deepEqual(f.pilot.s.gitbills_paid_queue, []); assert.equal(f.pilot.s.gitbills_quotes[0].payment_verified, true); assert.equal(f.saves, 2);
  });
});

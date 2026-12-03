// GitHub App onboarding and authenticated-event intake: no external dependencies,
// network calls, subprocesses, repository checkout, or evaluation of webhook text.
import {constants, createHmac, createPrivateKey, sign, timingSafeEqual} from 'node:crypto';

const MAX_DELIVERIES = 2_000;
const MAX_QUEUE = 2_000;
const DELIVERIES = 'gitbills_github_deliveries';
const INSTALLATIONS = 'gitbills_github_installations';
const QUEUE = 'gitbills_github_queue';
const INSTALL_ACTIONS = new Set(['created', 'deleted', 'suspend', 'unsuspend', 'new_permissions_accepted']);
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const invalid = message => { throw Object.assign(new TypeError(message), {code: 'invalid_field', status: 400}); };
// Comparing the whole match also rejects the trailing CR/LF allowed by JS's $ anchor.
const whole = (expression, value) => typeof value === 'string' && expression.exec(value)?.[0] === value;
const esc = value => value.replace(/[&<>"']/g, character =>
  ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[character]));

function appUrl(value, field) {
  if (typeof value !== 'string' || !value || value.length > 2_048 || value !== value.trim()
      || /[\u0000-\u0020\u007f\\#]/.test(value)) invalid(`${field} must be an absolute HTTPS URL`);
  let url;
  try { url = new URL(value); } catch { return invalid(`${field} must be an absolute HTTPS URL`); }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) || url.username || url.password)
    invalid(`${field} must use HTTPS without credentials (HTTP is allowed only on loopback)`);
  return url;
}

/**
 * callbackUrl receives the manifest-conversion code, not an OAuth token.
 * Installation events are automatic; they are not default_events.
 * https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest
 */
export function buildGitHubAppManifest(options = {}) {
  if (!plain(options)) invalid('manifest options must be an object');
  const origin = appUrl(options.origin, 'origin');
  if (origin.pathname !== '/' || origin.search || origin.href.includes('?')) invalid('origin must have no path or query');
  const appName = options.appName ?? 'GitBills';
  if (typeof appName !== 'string' || !appName.trim() || appName.length > 100
      || /[\u0000-\u001f\u007f]/.test(appName)) invalid('appName must be 1 to 100 printable characters');
  const webhook = appUrl(options.webhookUrl ?? `${origin.origin}/pilot/v1/github/webhook`, 'webhookUrl');
  const callback = appUrl(options.callbackUrl ?? `${origin.origin}/install/callback`, 'callbackUrl');
  return {
    name: appName,
    url: origin.origin,
    description: 'GitBills pull request audits and labeled issue intake.',
    public: true,
    hook_attributes: {url: webhook.href, active: true},
    redirect_url: callback.href,
    setup_url: `${origin.origin}/install`,
    request_oauth_on_install: false,
    default_permissions: {metadata: 'read', pull_requests: 'write', checks: 'write', issues: 'read'},
    default_events: ['pull_request', 'issues'],
  };
}

/** Serve at /install. The host must allow form-action https://github.com in its CSP.
 * For session-bound onboarding, supply unpredictable state and verify it at the
 * callback before exchanging the code. This renderer stores no session or secrets.
 */
export function renderGitHubAppInstallPage(options = {}) {
  const manifest = buildGitHubAppManifest(options);
  let action = 'https://github.com/settings/apps/new';
  if (options.state !== undefined) {
    if (!whole(/^[A-Za-z0-9_-]{16,128}$/, options.state))
      invalid('state must be a 16 to 128 character URL-safe token');
    action += `?state=${encodeURIComponent(options.state)}`;
  }
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action https://github.com">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Install ${esc(manifest.name)}</title>
<link rel="canonical" href="${esc(manifest.url)}/install">
</head>
<body>
<main>
<h1>Install ${esc(manifest.name)}</h1>
<p>Create your GitHub App, then choose the repositories it can access.</p>
<ul>
<li>Read repository metadata and issues.</li>
<li>Write pull request feedback and check results.</li>
</ul>
<form method="post" action="${esc(action)}">
<input type="hidden" name="manifest" value="${esc(JSON.stringify(manifest))}">
<button type="submit">Continue on GitHub</button>
</form>
</main>
</body>
</html>`;
}

/** Verify BEFORE JSON parsing or event dispatch. Malformed inputs fail closed.
 * Raw bytes (including a Uint8Array view's offset) are never decoded/reserialized.
 * https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
 */
export function verifyGitHubWebhookSignature(rawBodyBuffer, sig256Header, secret) {
  if (!(rawBodyBuffer instanceof Uint8Array) || typeof sig256Header !== 'string'
      || sig256Header.length !== 71 || !/^sha256=[0-9a-fA-F]{64}$/.test(sig256Header)) return false;
  if (!(typeof secret === 'string' && secret.length > 0)
      && !(secret instanceof Uint8Array && secret.byteLength > 0)) return false;
  const expected = createHmac('sha256', secret).update(rawBodyBuffer).digest();
  const supplied = Buffer.from(sig256Header.slice(7), 'hex');
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

/** RS256 with GitHub's recommended clock skew and a ten-minute claim lifetime.
 * https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app
 */
export function createGitHubAppJwt(options = {}) {
  if (!plain(options)) invalid('JWT options must be an object');
  const {appId, privateKeyPem, nowSec = Math.floor(Date.now() / 1000)} = options;
  const issuer = typeof appId === 'number' && Number.isSafeInteger(appId) && appId > 0 ? String(appId) : appId;
  if (!whole(/^[1-9][0-9]*$/, issuer) || issuer.length > 64)
    invalid('appId must be a positive integer or decimal string');
  if (!Number.isSafeInteger(nowSec) || nowSec < 60 || !Number.isSafeInteger(nowSec + 540))
    invalid('nowSec must be an integer timestamp in seconds');
  if (typeof privateKeyPem !== 'string' || !privateKeyPem.includes('PRIVATE KEY-----'))
    invalid('privateKeyPem must be an RSA private key of at least 2048 bits');
  let key;
  try { key = createPrivateKey(privateKeyPem); }
  catch { return invalid('privateKeyPem must be an RSA private key of at least 2048 bits'); }
  if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails?.modulusLength < 2048)
    invalid('privateKeyPem must be an RSA private key of at least 2048 bits');
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const unsigned = `${encode({alg: 'RS256', typ: 'JWT'})}.${encode({iat: nowSec - 60, exp: nowSec + 540, iss: issuer})}`;
  const signature = sign('RSA-SHA256', Buffer.from(unsigned), {key, padding: constants.RSA_PKCS1_PADDING});
  return `${unsigned}.${signature.toString('base64url')}`;
}

function positiveId(value, field) {
  if (!Number.isSafeInteger(value) || value < 1) invalid(`${field} must be a positive safe integer`);
  return value;
}

function repoName(value) {
  if (!whole(/^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/, value)
      || value.split('/').some(part => part === '.' || part === '..'))
    invalid('repository.full_name must be owner/repo');
  return value.toLowerCase();
}

function optionalArray(state, key) {
  if (state[key] === undefined) return [];
  if (!Array.isArray(state[key])) invalid(`${key} must be an array`);
  return state[key];
}

function receivedAt(pilot) {
  const now = typeof pilot.now === 'function' ? pilot.now() : Date.now();
  if (!Number.isFinite(now)) invalid('pilot clock must return a valid timestamp');
  try { return new Date(now).toISOString(); }
  catch { return invalid('pilot clock must return a valid timestamp'); }
}

// Synchronous pilot.save is the existing pilot store contract. There is no await
// between deduplication and commit. Save the receipt and work item together; restore
// exact state/property presence on failure so the same delivery can be retried.
function commit(pilot, updates) {
  const state = pilot.s;
  const previous = Object.keys(updates).map(key => [key, Object.hasOwn(state, key), state[key]]);
  try {
    Object.assign(state, updates);
    const result = pilot.save();
    if (result && typeof result.then === 'function') {
      // Contract enforcement only: a started asynchronous save cannot be canceled.
      Promise.resolve(result).catch(() => {});
      invalid('pilot.save must be synchronous');
    }
  } catch (error) {
    for (const [key, had, value] of previous) {
      if (had) state[key] = value;
      else delete state[key];
    }
    throw error;
  }
}

/**
 * Intake for already signature-verified JSON. The HTTP caller must authenticate
 * exact raw bytes first; this function is intentionally not an HTTP route.
 *
 * installation updates a local registry. opened/synchronize PRs enqueue audit_pr;
 * issues/labeled/gitbill enqueue launch_issue intent (never a funded bill).
 * Only validated identifiers and canonical URLs are retained, never body, title,
 * commands, clone URLs, or credentials. A separate trusted worker may consume the
 * queue; this module never executes work or publishes GitHub feedback itself.
 *
 * The persisted FIFO ring retains the last 2,000 successfully accepted delivery
 * IDs per pilot. Duplicates do not refresh it. Older deliveries can be accepted
 * again after eviction: this is bounded replay protection, not permanent history.
 * The work queue refuses overflow instead of dropping pending work. Saves must be
 * synchronous, with calls serialized by the host if multiple processes share a store.
 */
export function handleGitHubWebhookEvent(options = {}) {
  if (!plain(options)) invalid('webhook options must be an object');
  const {eventName, deliveryId, payload, pilot} = options;
  if (!pilot || !plain(pilot.s) || typeof pilot.save !== 'function') invalid('pilot must provide state and synchronous save');
  if (!whole(/^[a-z_]{1,64}$/, eventName)) invalid('eventName must be a GitHub event name');
  if (!whole(/^[A-Za-z0-9_-]{1,128}$/, deliveryId)) invalid('deliveryId must be a non-empty delivery identifier');
  if (!plain(payload)) invalid('payload must be a JSON object');
  const previousDeliveries = optionalArray(pilot.s, DELIVERIES);
  if (previousDeliveries.includes(deliveryId)) return {duplicate: true, handled: false};
  const ignored = reason => ({duplicate: false, handled: false, reason});
  const action = payload.action;
  if (!['installation', 'pull_request', 'issues'].includes(eventName)) return ignored('unsupported_event');
  if ((eventName === 'installation' && !INSTALL_ACTIONS.has(action))
      || (eventName === 'pull_request' && !['opened', 'synchronize'].includes(action))
      || (eventName === 'issues' && action !== 'labeled')) return ignored('unsupported_action');
  if (eventName === 'issues' && (!plain(payload.label) || payload.label.name !== 'gitbill'))
    return ignored('label_not_gitbill');
  if (eventName === 'issues' && plain(payload.issue) && Object.hasOwn(payload.issue, 'pull_request'))
    return ignored('pull_request_issue');
  if (!plain(payload.installation)) invalid('installation must be an object');
  const installationId = positiveId(payload.installation.id, 'installation.id');
  // This array is the durable FIFO ring, matching the pilot's other webhook receipts.
  const deliveries = [...previousDeliveries.slice(-(MAX_DELIVERIES - 1)), deliveryId];

  if (eventName === 'installation') {
    const installations = optionalArray(pilot.s, INSTALLATIONS);
    const previous = installations.find(item => item.installation_id === installationId);
    const account = payload.installation.account;
    if (account !== undefined && (!plain(account) || !whole(/^[A-Za-z0-9-]{1,39}$/, account.login)))
      invalid('installation.account.login must be a GitHub account name');
    const selection = payload.installation.repository_selection;
    if (selection !== undefined && !['all', 'selected'].includes(selection))
      invalid('installation.repository_selection must be all or selected');
    const remaining = installations.filter(item => item.installation_id !== installationId);
    const updatedAt = receivedAt(pilot);
    if (action !== 'deleted') remaining.push({
      installation_id: installationId,
      account: account?.login ?? previous?.account ?? null,
      repository_selection: selection ?? previous?.repository_selection ?? null,
      status: action === 'suspend' ? 'suspended'
        : action === 'new_permissions_accepted' ? previous?.status ?? 'active' : 'active',
      updated_at: updatedAt,
    });
    commit(pilot, {[DELIVERIES]: deliveries, [INSTALLATIONS]: remaining});
    return {duplicate: false, handled: true, event: eventName, action, installation_id: installationId};
  }

  if (!plain(payload.repository)) invalid('repository must be an object');
  const repo = repoName(payload.repository.full_name);
  let reference;
  if (eventName === 'pull_request') {
    const pr = payload.pull_request;
    if (!plain(pr) || !plain(pr.head)) invalid('pull_request must include a head');
    const number = positiveId(pr.number, 'pull_request.number');
    if (payload.number !== undefined && payload.number !== number) invalid('pull request numbers disagree');
    if (typeof pr.head.sha !== 'string' || pr.head.sha.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(pr.head.sha))
      invalid('pull_request.head.sha must be a 40-character commit SHA');
    reference = {kind: 'audit_pr', repo, pull_number: number, head_sha: pr.head.sha.toLowerCase(),
      pr_url: `https://github.com/${repo}/pull/${number}`};
  } else {
    if (!plain(payload.issue)) invalid('issue must be an object');
    const number = positiveId(payload.issue.number, 'issue.number');
    reference = {kind: 'launch_issue', repo, issue_number: number, issue_url: `https://github.com/${repo}/issues/${number}`};
  }
  const queue = optionalArray(pilot.s, QUEUE);
  if (queue.length >= MAX_QUEUE)
    throw Object.assign(new Error('GitHub webhook work queue is full'), {code: 'queue_full', status: 503});
  const queued = {delivery_id: deliveryId, event: eventName, action, installation_id: installationId,
    ...reference, received_at: receivedAt(pilot)};
  commit(pilot, {[DELIVERIES]: deliveries, [QUEUE]: [...queue, queued]});
  return {duplicate: false, handled: true, queued: {...queued}};
}

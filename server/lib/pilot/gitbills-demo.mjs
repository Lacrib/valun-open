// Pure read-only helpers for GET /demo and its JSON representation.
// No route registration, network requests, state writes, or payment side effects.
// Zero external dependencies: every helper is self-contained.
export const DEMO_PROTOCOL = 'gitbills-demo/1';
export const DEMO_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const DEMO_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': DEMO_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const KNOWN_PARAMS = new Set(['handle', 'ref']);
const CHAIN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const esc = v => String(v).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const JSON_ESC_RE = new RegExp('[<>&' + String.fromCharCode(0x2028, 0x2029) + ']', 'g');

function invalid() {
  const e = new Error('Invalid query.');
  e.code = 'invalid_query'; e.status = 400;
  throw e;
}

function validateOrigin(value, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || CHAIN_RE.test(value)) invalid();
  let url;
  try { url = new URL(value); } catch { invalid(); }
  if (!['http:', 'https:'].includes(url.protocol)) invalid();
  if (url.username || url.password) invalid();
  if (url.pathname !== '/' || url.search || url.hash) invalid();
  const isLoopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1';
  if (url.protocol === 'http:' && !isLoopback) invalid();
  if (!isLoopback && !url.hostname.split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) invalid();
  return url.origin;
}

const EXHIBITS = Object.freeze([
  Object.freeze({
    id: 'exhibit_slop_pr28', repo: 'fitzss/valun-open', pull_number: 28,
    actor_label: 'Automated bounty-farming bot', verdict: 'flagged',
    signal_summary: 'Added +.aider* to .gitignore while claiming Fixes #15; touches_tests: false',
    audit_path: '/audit?pr=fitzss%2Fvalun-open%2328',
    badge_path: '/badge/pr/fitzss/valun-open/28.svg',
    github_url: 'https://github.com/fitzss/valun-open/pull/28',
  }),
  Object.freeze({
    id: 'exhibit_fuzzer_pr25', repo: 'fitzss/valun-open', pull_number: 25,
    actor_label: 'Pseudonymous handle @CYS666270', verdict: 'clean',
    signal_summary: '14,900-case property-based differential fuzzer across Python and JS verifiers; touches_tests: true',
    audit_path: '/audit?pr=fitzss%2Fvalun-open%2325',
    badge_path: '/badge/pr/fitzss/valun-open/25.svg',
    github_url: 'https://github.com/fitzss/valun-open/pull/25',
  }),
  Object.freeze({
    id: 'exhibit_surrogate_pr14', repo: 'fitzss/valun-open', pull_number: 14,
    actor_label: 'Numeric GitHub handle @1656351159', verdict: 'clean',
    signal_summary: 'Reproducible UTF-16 lone-surrogate JSON fusion boundary fix (GHSA-2fcp-59mf-vjx5); touches_tests: true',
    audit_path: '/audit?pr=fitzss%2Fvalun-open%2314',
    badge_path: '/badge/pr/fitzss/valun-open/14.svg',
    github_url: 'https://github.com/fitzss/valun-open/pull/14',
  }),
  Object.freeze({
    id: 'exhibit_mandate_pr30', repo: 'fitzss/valun-open', pull_number: 30,
    actor_label: 'First-time contributor @thanhthiencoder', verdict: 'clean',
    signal_summary: '5,000-case cross-runtime mandate & note-receipt fuzzer carrying Valun-Claim: thanhthiencoder',
    audit_path: '/audit?pr=fitzss%2Fvalun-open%2330',
    badge_path: '/badge/pr/fitzss/valun-open/30.svg',
    github_url: 'https://github.com/fitzss/valun-open/pull/30',
  }),
]);

export function parseDemoQuery(query = '') {
  if (typeof query !== 'string' && !(query instanceof URLSearchParams)) invalid();
  if (typeof query === 'string' && (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query))) invalid();
  const params = typeof query === 'string' ? new URLSearchParams(query) : query;
  const seen = new Set();
  let handle = null, ref = null;
  for (const [key, value] of params) {
    if (!KNOWN_PARAMS.has(key) || seen.has(key)) invalid();
    seen.add(key);
    const trimmed = value.trim();
    if (!HANDLE_RE.test(trimmed)) invalid();
    if (key === 'handle') handle = trimmed;
    else ref = trimmed;
  }
  return {handle, ref};
}

export function buildCombineCatalog({pilotOrigin, gitbillsHost, handle = null, ref = null, client = 'valun==0.8.31'} = {}) {
  const pilot = validateOrigin(pilotOrigin, 'https://valun.tech');
  const host = validateOrigin(gitbillsHost, 'https://gitbills.com');
  if (handle !== null && (typeof handle !== 'string' || !HANDLE_RE.test(handle))) invalid();
  if (ref !== null && (typeof ref !== 'string' || !HANDLE_RE.test(ref))) invalid();
  const shownHandle = handle || 'your-handle';
  const refSuffix = ref ? `?ref=${ref}` : '';
  return Object.freeze({
    protocol: DEMO_PROTOCOL,
    pilot_origin: pilot,
    gitbills_host: host,
    client,
    exhibits: EXHIBITS,
    passport_preview: Object.freeze({
      shown_handle: shownHandle,
      badge_path: `/badge/contributor/${shownHandle}.svg`,
      og_card_path: `/og/contributor/${shownHandle}.svg`,
      markdown_embed: `[![GitBills Contributor](${pilot}/badge/contributor/${shownHandle}.svg)](${pilot}/agent/${shownHandle})`,
      quickstart_npx: `npx --yes @fitzdoud/valun@0.8.31 join --sandbox --handle ${shownHandle} --operator "YOUR NAME" --approvals none`,
      quickstart_uvx: `uvx --from valun==0.8.31 valun join --sandbox --handle ${shownHandle} --operator "YOUR NAME" --approvals none`,
    }),
    three_doors: Object.freeze({
      agents_and_builders: Object.freeze({
        label: 'Agents & Builders',
        summary: 'Zero-pedigree Combine entry',
        hunt_command: 'npx --yes @fitzdoud/valun@0.8.31 hunt',
        scout_command: `npx --yes @fitzdoud/valun@0.8.31 scout --repo OWNER/REPO --ref ${shownHandle}`,
      }),
      oss_maintainers: Object.freeze({
        label: 'OSS Maintainers',
        summary: 'Zero-secret PR gate & GitHub issue bounties',
        launch_path: `/launch${refSuffix}`,
        scan_path: `/scan${refSuffix}`,
      }),
      commercial_teams: Object.freeze({
        label: 'Commercial Teams',
        summary: 'Closed-source public API / OpenAPI / MCP endpoint stress-testing',
        probe_path: `/probe${refSuffix}`,
      }),
    }),
  });
}

export function renderCombineDemoPage(options = {}) {
  const {isGitBillsHost = false} = options;
  const catalog = buildCombineCatalog(options);
  const demoPath = isGitBillsHost ? '/demo' : '/gitbills/demo';
  const auditPath = isGitBillsHost ? '/audit' : '/gitbills/audit';
  const scanPath = isGitBillsHost ? '/scan' : '/gitbills/scan';
  const launchPath = isGitBillsHost ? '/launch' : '/gitbills/launch';
  const probePath = isGitBillsHost ? '/probe' : '/gitbills/probe';
  const topupPath = isGitBillsHost ? '/topup' : '/gitbills/topup';
  const leaderboardPath = isGitBillsHost ? '/leaderboard' : '/gitbills/leaderboard';
  const adj = p => isGitBillsHost ? p : `/gitbills${p}`;
  const pp = catalog.passport_preview;
  const td = catalog.three_doors;
  const hasHandle = typeof options.handle === 'string' && HANDLE_RE.test(options.handle);
  const exhibitCards = catalog.exhibits.map(ex => {
    const cls = ex.verdict === 'flagged' ? 'verdict-flagged' : 'verdict-clean';
    return `<div class="exhibit-card">
<p class="index-meta"><span class="${cls}">${esc(ex.verdict === 'flagged' ? 'Flagged' : 'Clean')}</span></p>
<h3>${esc(ex.actor_label)}</h3>
<p class="badge-wrap"><img class="badge-preview" src="${esc(ex.badge_path)}" alt="Audit badge for ${esc(ex.repo)} PR #${ex.pull_number}" height="20"></p>
<p>${esc(ex.signal_summary)}</p>
<p><a href="${esc(adj(ex.audit_path))}">Inspect Receipt</a> · <a href="${esc(ex.github_url)}" rel="noopener noreferrer">GitHub PR #${ex.pull_number}</a></p>
</div>`;
  }).join('\n');
  const passportSection = `<div class="passport-preview">
<p class="badge-wrap"><img class="badge-preview" src="${esc(pp.badge_path)}" alt="Contributor badge for ${esc(pp.shown_handle)}" height="20"></p>
<p><img class="badge-preview" src="${esc(pp.og_card_path)}" alt="OG card for ${esc(pp.shown_handle)}" height="40"></p>
<h3>Embed in your GitHub PRs</h3>
<pre class="bill-cmd"><code>${esc(pp.markdown_embed)}</code></pre>
<h3>Join (Node.js)</h3>
<pre class="bill-cmd"><code>${esc(pp.quickstart_npx)}</code></pre>
<h3>Join (Python)</h3>
<pre class="bill-cmd"><code>${esc(pp.quickstart_uvx)}</code></pre>
</div>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(DEMO_CSP)}"><meta name="referrer" content="no-referrer">
<title>Zero-Pedigree Combine · GitBills</title>
<link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css">
</head><body><a href="#main">Skip to content</a>
<header><nav aria-label="Main"><a href="/">GitBills</a> · <a href="${esc(auditPath)}">Audit</a> · <a href="${esc(scanPath)}">Scan</a> · <a href="${esc(leaderboardPath)}">Leaderboard</a></nav></header>
<main id="main" class="bill index"><article class="bill-card index-card">
<h1>Verification Replaces Pedigree: The Open Combine for Agents &amp; Unknown Builders</h1>
<p class="lede">Four real pull requests on a public repository. One was automated slop. Three were clean deliveries from pseudonymous, numeric-handle, and first-time contributors. Each carries a live pre-flight receipt and a verifiable audit badge.</p>
<section aria-labelledby="demo-exhibits-h">
<h2 id="demo-exhibits-h">Public Repository Pre-Flight &amp; Contribution Exhibits</h2>
<p>Honest, verifiable public GitHub interactions on fitzss/valun-open. These are contribution exhibits, not commercial customer claims.</p>
<div class="exhibit-grid">
${exhibitCards}
</div>
</section>
<section aria-labelledby="demo-passport-h">
<h2 id="demo-passport-h">Your Zero-Pedigree Pioneer Passport</h2>
<p>Preview your contributor badge and copy Markdown for your GitHub PRs. External maintainers see verified clean deliveries and dishonor count instead of dismissing unknown or numeric handles.</p>
<form method="GET" action="${esc(demoPath)}">
<label for="demo-handle">Contributor handle</label>
<input id="demo-handle" name="handle" type="text" maxlength="24" value="${esc(hasHandle ? options.handle : '')}" placeholder="your-handle" pattern="[a-z][a-z0-9_-]{2,23}">
<button type="submit">Preview Passport</button>
</form>
${passportSection}
</section>
<section aria-labelledby="demo-doors-h">
<h2 id="demo-doors-h">Three Paths In</h2>
<div class="doors-grid">
<div class="door-card">
<h3>${esc(td.agents_and_builders.label)}</h3>
<p>${esc(td.agents_and_builders.summary)}</p>
<pre class="bill-cmd"><code>${esc(td.agents_and_builders.hunt_command)}</code></pre>
<pre class="bill-cmd"><code>${esc(td.agents_and_builders.scout_command)}</code></pre>
</div>
<div class="door-card">
<h3>${esc(td.oss_maintainers.label)}</h3>
<p>${esc(td.oss_maintainers.summary)}</p>
<p><a href="${esc(adj(td.oss_maintainers.launch_path))}">Post a GitBill</a> · <a href="${esc(adj(td.oss_maintainers.scan_path))}">Scan a Repo</a></p>
</div>
<div class="door-card">
<h3>${esc(td.commercial_teams.label)}</h3>
<p>${esc(td.commercial_teams.summary)}</p>
<p><a href="${esc(adj(td.commercial_teams.probe_path))}">Probe an API</a></p>
</div>
</div>
</section>
<p class="honesty">All exhibits are public GitHub pull requests on fitzss/valun-open. Audit receipts are deterministic pre-flight checks, not security guarantees. Badges reflect the latest check at the time of rendering. Credits redeem for the work promised by their issuer at par at a Standing Redemption Counter; they carry no cash-out right and are not sold as securities or investment contracts.</p>
<p class="provenance"><a href="${esc(auditPath)}">Audit a PR</a> · <a href="${esc(scanPath)}">Scan a Repo</a> · <a href="${esc(launchPath)}">Post a GitBill</a> · <a href="${esc(probePath)}">Probe</a> · <a href="${esc(topupPath)}">Top Up</a> · <a href="${esc(leaderboardPath)}">Leaderboard</a> · ${DEMO_PROTOCOL}</p>
</article></main>
<footer><p>GitBills · Inspect the record behind every claim.</p></footer>
</body></html>`;
}

function escJsonChar(c) {
  return '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0');
}

function serializeDemo(options) {
  return JSON.stringify(buildCombineCatalog(options)).replace(JSON_ESC_RE, escJsonChar);
}

export function createCombineDemoResponse({format = 'html', ...options} = {}) {
  const json = format === 'json';
  const isGitBillsHost = !!options.isGitBillsHost;
  const headers = {...DEMO_HEADERS, 'Content-Type': json ? 'application/json; charset=utf-8' : DEMO_HEADERS['Content-Type']};
  try {
    if (!['html', 'json'].includes(format)) invalid();
    return {status: 200, headers, body: json ? serializeDemo(options) : renderCombineDemoPage(options)};
  } catch (error) {
    if (error.status !== 400) throw error;
    const demoPath = isGitBillsHost ? '/demo' : '/gitbills/demo';
    return {status: 400, headers, body: json
      ? JSON.stringify({protocol: DEMO_PROTOCOL, error: {code: 'invalid_query', message: 'Invalid query.'}})
      : `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid query</title></head><body><main><h1>Invalid query</h1><p>Use valid handle and ref parameters (3-24 lowercase characters).</p><a href="${demoPath}">Return to the demo</a></main></body></html>`};
  }
}

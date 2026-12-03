// Wave 47: deterministic, standalone Open Graph / X cards. Only Node's built-in
// crypto is needed; rendering does not read environment, time, files or services.
import {createHash} from 'node:crypto';

export const OG_WIDTH = 1200;
export const OG_HEIGHT = 630;
export const OG_TYPE = 'image/svg+xml; charset=utf-8';
export const OG_HEADERS = Object.freeze({
  'Content-Type': OG_TYPE,
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
});

/** Strong validator for the exact response bytes; call after rendering. */
export function ogEtag(svg) {
  if (typeof svg !== 'string' && !(svg instanceof Uint8Array))
    throw new TypeError('ogEtag requires a string or UTF-8 response bytes');
  return `"${createHash('sha256').update(svg).digest('hex')}"`;
}

/** HTTP adapters must send these headers; an SVG cannot enforce HTTP headers. */
export function ogHeaders(svg) {
  return {...OG_HEADERS, ETag: ogEtag(svg)};
}

const INERT = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/gu;
const CHAIN = /nanoerg|terg|ergo|test\s*coins/gi;
const XML = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'};
const C = Object.freeze({bg: '#090b10', panel: '#11151e', border: '#27303d',
  ink: '#f2f5fa', muted: '#a4afc0', green: '#8cf2c2', amber: '#ffd18a'});
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {};

// Bound work before allocating or normalizing. Do not invoke user toString hooks.
// Redaction uses a visible separator so removing a word cannot form another one.
function clean(value) {
  const raw = typeof value === 'string' ? value.slice(0, 8192) : '';
  return raw.replace(INERT, '').replace(CHAIN, '[omitted]').replace(/\s+/gu, ' ').trim();
}
function limit(value, max = 80) {
  const points = [...clean(value)];
  return points.length <= max ? points.join('') : points.slice(0, max - 1).join('') + '…';
}
const xml = value => value.replace(/[&<>"']/g, character => XML[character]);

// Presentation numbers already have their network scale applied by the public
// views. Never guess the scale of raw amounts, or confuse missing data with zero.
function credits(value) {
  if (typeof value !== 'string' || value.length > 32) return 'Credits unknown';
  return /^(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,6})? Credits?$/.exec(value)?.[0] === value
    ? value : 'Credits unknown';
}
function integer(value) {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  if (typeof value === 'bigint') return value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER) ? String(value) : null;
  if (typeof value === 'string' && value.length <= 16 && /^(?:0|[1-9][0-9]*)$/.exec(value)?.[0] === value)
    return Number.isSafeInteger(Number(value)) ? value : null;
  return null;
}
const count = value => integer(value) ?? 'Unknown';

// Only validated repositories become scan references; no caller URL is used.
function scanPath(repo) {
  if (typeof repo !== 'string' || repo.length > 140 ||
      !/^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/.test(repo) ||
      repo.split('/').some(part => part === '.' || part === '..') || clean(repo) !== repo)
    return '/scan';
  return `/scan?repo=${repo}`;
}

// All coordinates, colors, classes and attributes are internal constants or
// bounded numbers. Untrusted content is confined to escaped text nodes.
function text(x, y, value, size = 24, fill = C.ink, max = 80, extra = '') {
  return `<text x="${x}" y="${y}" font-size="${size}" fill="${fill}"${extra}>${xml(limit(value, max))}</text>`;
}
function rect(x, y, width, height, fill = C.panel, radius = 14) {
  return `<rect x="${x}" y="${y}" width="${width}" height="${height}" rx="${radius}" fill="${fill}"/>`;
}
// Estimate font size without external font resources, then constrain the actual
// glyph run with textLength. This also bounds unusually wide Unicode ligatures.
function fitText(x, y, value, size, fill, max, width, extra = '') {
  const label = limit(value, max);
  const ems = [...label].reduce((sum, char) => sum + (!/[\x20-\x7e]/.test(char) ? 1.2
    : /[MW@%]/.test(char) ? 1 : /[ilI.,:;'!| ]/.test(char) ? 0.32 : /[A-Z0-9]/.test(char) ? 0.7 : 0.55), 0);
  const fittedSize = Math.min(size, Math.floor(width / Math.max(1, ems)));
  const fittedWidth = Math.min(width, Math.ceil(ems * fittedSize));
  return text(x, y, label, fittedSize, fill, max, extra + (label
    ? ` textLength="${fittedWidth}" lengthAdjust="spacingAndGlyphs"` : ''));
}
function heading(y, value, max = 60, size = 40) {
  return fitText(56, y, value, size, C.ink, max, 1088);
}
function panel(x, y, width, label, value, color = C.ink) {
  return rect(x, y, width, 80) + text(x + 22, y + 27, label, 14, C.muted, 46)
    + fitText(x + 22, y + 57, value, 22, color, 42, width - 44);
}
function frame(kind, title, description, body, footer) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="og-title og-desc">
<title id="og-title">${xml(limit(title, 180))}</title>
<desc id="og-desc">${xml(limit(description, 260))}</desc>
${rect(0, 0, OG_WIDTH, OG_HEIGHT, C.bg, 0)}
${rect(0, 0, OG_WIDTH, 6, C.green, 0)}
<g font-family="Arial, Helvetica, sans-serif">
${rect(56, 48, 40, 40, C.green, 10)}
${text(67, 77, 'G', 28, C.bg)}
${text(112, 78, 'GitBills', 27)}
${text(1144, 77, kind, 15, C.muted, 40, ' text-anchor="end" letter-spacing="2"')}
${rect(56, 110, 1088, 1, C.border, 0)}
${body}
${rect(56, 572, 1088, 1, C.border, 0)}
${text(56, 605, footer, 16, C.muted, 90)}
${text(1144, 605, 'gitbills.com', 16, C.green, 20, ' text-anchor="end"')}
</g>
</svg>
`;
  // This is a hard invariant even if a future layout adds more text fields.
  if (Buffer.byteLength(svg, 'utf8') >= 24 * 1024) throw new RangeError('Social card exceeds 24 KiB');
  return svg;
}

function counterStatus(value) {
  const counter = record(value);
  if (!Object.keys(counter).length) return ['Not published', C.muted];
  if (counter.state === 'active') {
    const hours = integer(counter.response_sla_hours);
    if (hours !== null && Number(hours) > 0 && Number(hours) <= 24) return ['Backed · active counter', C.green];
    if (hours !== null && Number(hours) > 24) return ['Outside 24h response window', C.amber];
    return ['Response SLA unknown', C.muted];
  }
  if (counter.bound_to_origin === true) return ['Terms retained · closed to new notes', C.amber];
  const states = {expired: 'Expired', withdrawn: 'Withdrawn', replaced: 'Replaced', closed: 'Closed', suspended: 'Suspended'};
  return [typeof counter.state === 'string' && Object.hasOwn(states, counter.state)
    ? `${states[counter.state]} · not active` : 'Backing unknown', C.muted];
}

/**
 * Public billView: repo, issue_number, title, credits_display and counter.
 * Optional signature_verified is an upstream verifier's boolean, never inferred
 * from a signature/hash being present. Rendering itself performs no verification.
 */
export function renderBillOgSvg(billView) {
  const bill = record(billView);
  const issue = integer(bill.issue_number);
  const ref = `${limit(bill.repo, 52) || 'Repository unknown'}#${issue !== null && issue !== '0' ? issue : '?'}`;
  const amount = credits(bill.credits_display);
  const [backing, backingColor] = counterStatus(bill.counter);
  const verified = bill.signature_verified === true ? 'Verified'
    : bill.signature_verified === false ? 'Unverified' : 'Verify signature';
  const body = heading(168, ref, 70, 34)
    + text(56, 263, amount, amount.length > 20 ? 42 : amount.length > 13 ? 56 : 76, C.green, 32)
    + heading(316, bill.title || 'Work worth signing for', 66, 28)
    + panel(56, 345, 532, '24h Standing Counter', backing, backingColor)
    + panel(604, 345, 540, 'secp256k1 verification', verified,
      bill.signature_verified === true ? C.green : C.muted)
    + rect(56, 443, 1088, 112)
    + text(78, 468, 'CLAIM · JOIN ONCE, THEN ADD THE TRAILER TO YOUR PR', 13, C.muted, 70)
    + text(78, 501, 'npx @fitzdoud/valun join --sandbox --handle YOUR-HANDLE --operator "YOUR NAME"',
      18, C.ink, 100, ' font-family="monospace"')
    + text(78, 533, 'Valun-Claim: YOUR-HANDLE', 18, C.green, 60, ' font-family="monospace"');
  return frame('SIGNED BOUNTY', `${ref} · ${amount}`, `${backing}. secp256k1: ${verified}.`, body,
    'Earn Credits for accepted work. Redeem for services.');
}

/**
 * buildRepoScan summary: repo, open_bills_count, open_credits_display,
 * awarded_bills_count, repo_meta.description. Optional preflight.verdict may be
 * clean, flagged or unavailable; a repository scan alone is not a passed audit.
 */
export function renderRepoOgSvg(repoScanSummary) {
  const repo = record(repoScanSummary), ref = limit(repo.repo, 60) || 'Repository unknown';
  const open = count(repo.open_bills_count), awarded = count(repo.awarded_bills_count);
  const amount = credits(repo.open_credits_display);
  const verdict = record(repo.preflight).verdict;
  const readiness = verdict === 'clean' ? 'Clean receipt' : verdict === 'flagged' ? 'Review flags'
    : verdict === 'unavailable' ? 'Unavailable' : 'Ready to run';
  const stage = integer(repo.open_bills_count) !== null && Number(repo.open_bills_count) > 0 ? 'Active bounties'
    : integer(repo.awarded_bills_count) !== null && Number(repo.awarded_bills_count) > 0 ? 'Award history recorded'
      : open === '0' && awarded === '0' ? 'Ready to adopt' : 'Bounty status unknown';
  const body = heading(177, ref, 60, 42)
    + heading(224, record(repo.repo_meta).description || 'Turn repository issues into signed bounties.', 78, 23)
    + panel(56, 264, 340, 'Open bounties', open, C.green)
    + panel(412, 264, 372, 'Offered Credits', amount, C.green)
    + panel(800, 264, 344, 'Awarded bounties', awarded)
    + rect(56, 365, 1088, 190)
    + text(80, 398, 'PRE-FLIGHT READINESS', 14, C.muted, 40)
    + text(80, 440, readiness, 32, verdict === 'flagged' ? C.amber : C.green, 40)
    + text(80, 476, verdict === 'clean' || verdict === 'flagged'
      ? 'Receipt reports diff checks; it is not a security guarantee.'
      : 'Public PR checks are available. No passed audit is implied.', 19, C.muted, 80)
    + fitText(80, 525, scanPath(repo.repo), 18, C.ink, 155, 1040, ' font-family="monospace"');
  return frame('REPOSITORY SCAN', `${ref} · ${amount}`, `${open} open bounties. Pre-flight: ${readiness}.`, body, stage);
}

/** contributorSummary / leaderboard row: no monetary totals are combined. */
export function renderContributorOgSvg(leaderRow) {
  const row = record(leaderRow), handle = limit(row.handle, 40) || 'contributor';
  const earned = credits(row.credits_earned_display), offered = credits(row.credits_offered_display);
  const awarded = count(row.bounties_awarded), honored = count(row.presentments_honored);
  const body = text(56, 164, 'PIONEER CONTRIBUTOR', 16, C.green, 40, ' letter-spacing="2"')
    + heading(231, `@${handle}`, 42, 52)
    + text(56, 274, 'A record of work, promises and services delivered.', 23, C.muted, 70)
    + panel(56, 309, 532, 'Earned', earned, C.green)
    + panel(604, 309, 540, 'Offered', offered)
    + panel(56, 407, 532, 'Awarded', awarded)
    + panel(604, 407, 540, 'Honored', honored, C.green)
    + text(56, 533, 'Earned / offered: Credits · Awarded: bounties · Honored: presentments', 20, C.muted, 85);
  return frame('PIONEER RECORD', `@${handle} · Pioneer contributor`,
    `Earned: ${earned}. Offered: ${offered}. Awarded: ${awarded}. Honored: ${honored}.`, body,
    'Recorded activity. Credits redeem for services.');
}

import {describe, it} from 'node:test';
import assert from 'node:assert/strict';
import {
  DEMO_PROTOCOL, DEMO_CSP, DEMO_HEADERS,
  parseDemoQuery, buildCombineCatalog,
  renderCombineDemoPage, createCombineDemoResponse,
} from '../lib/pilot/gitbills-demo.mjs';

const CHAIN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;

describe('gitbills-demo constants', () => {
  it('exports the protocol', () => {
    assert.equal(DEMO_PROTOCOL, 'gitbills-demo/1');
  });
  it('CSP blocks scripts and connects', () => {
    assert.ok(DEMO_CSP.includes("default-src 'none'"));
    assert.ok(DEMO_CSP.includes("script-src 'none'"));
    assert.ok(DEMO_CSP.includes("connect-src 'none'"));
  });
  it('DEMO_HEADERS is frozen', () => {
    assert.ok(Object.isFrozen(DEMO_HEADERS));
  });
  it('DEMO_HEADERS Content-Type', () => {
    assert.equal(DEMO_HEADERS['Content-Type'], 'text/html; charset=utf-8');
  });
  it('DEMO_HEADERS Content-Security-Policy matches DEMO_CSP', () => {
    assert.equal(DEMO_HEADERS['Content-Security-Policy'], DEMO_CSP);
  });
  it('DEMO_HEADERS X-Content-Type-Options', () => {
    assert.equal(DEMO_HEADERS['X-Content-Type-Options'], 'nosniff');
  });
  it('DEMO_HEADERS Referrer-Policy', () => {
    assert.equal(DEMO_HEADERS['Referrer-Policy'], 'no-referrer');
  });
  it('DEMO_HEADERS Cache-Control is public', () => {
    assert.equal(DEMO_HEADERS['Cache-Control'], 'public, max-age=60');
  });
});

describe('parseDemoQuery', () => {
  it('empty query returns nulls', () => {
    const r = parseDemoQuery('');
    assert.equal(r.handle, null);
    assert.equal(r.ref, null);
  });
  it('parses valid handle', () => {
    const r = parseDemoQuery('handle=alice');
    assert.equal(r.handle, 'alice');
    assert.equal(r.ref, null);
  });
  it('parses valid ref', () => {
    assert.equal(parseDemoQuery('ref=scout-bob').ref, 'scout-bob');
  });
  it('parses both handle and ref', () => {
    const r = parseDemoQuery('handle=alice&ref=scout-bob');
    assert.equal(r.handle, 'alice');
    assert.equal(r.ref, 'scout-bob');
  });
  it('trims whitespace from values', () => {
    assert.equal(parseDemoQuery('handle=%20alice%20').handle, 'alice');
  });
  it('accepts URLSearchParams', () => {
    assert.equal(parseDemoQuery(new URLSearchParams('handle=xyz')).handle, 'xyz');
  });
  it('accepts minimum-length handle (3 chars)', () => {
    assert.equal(parseDemoQuery('handle=abc').handle, 'abc');
  });
  it('accepts maximum-length handle (24 chars)', () => {
    const h = 'a' + 'b'.repeat(23);
    assert.equal(parseDemoQuery(`handle=${h}`).handle, h);
  });
  it('accepts handle with hyphens and underscores', () => {
    assert.equal(parseDemoQuery('handle=my-agent_01').handle, 'my-agent_01');
  });

  it('rejects unknown parameter', () => {
    assert.throws(() => parseDemoQuery('evil=1'), {code: 'invalid_query', status: 400});
  });
  it('rejects duplicate handle', () => {
    assert.throws(() => parseDemoQuery('handle=aaa&handle=bbb'), {code: 'invalid_query', status: 400});
  });
  it('rejects duplicate ref', () => {
    assert.throws(() => parseDemoQuery('ref=aaa&ref=bbb'), {code: 'invalid_query', status: 400});
  });
  it('rejects control characters in string', () => {
    assert.throws(() => parseDemoQuery('handle=aa\x00a'), {code: 'invalid_query', status: 400});
  });
  it('rejects too-short handle (2 chars)', () => {
    assert.throws(() => parseDemoQuery('handle=ab'), {code: 'invalid_query', status: 400});
  });
  it('rejects uppercase handle', () => {
    assert.throws(() => parseDemoQuery('handle=Alice'), {code: 'invalid_query', status: 400});
  });
  it('rejects handle starting with digit', () => {
    assert.throws(() => parseDemoQuery('handle=1abc'), {code: 'invalid_query', status: 400});
  });
  it('rejects too-long handle (25 chars)', () => {
    assert.throws(() => parseDemoQuery('handle=' + 'a'.repeat(25)), {code: 'invalid_query', status: 400});
  });
  it('rejects empty handle value', () => {
    assert.throws(() => parseDemoQuery('handle='), {code: 'invalid_query', status: 400});
  });
  it('rejects non-string non-URLSearchParams', () => {
    assert.throws(() => parseDemoQuery(42), {status: 400});
  });
  it('does not reflect rejected input in error message', () => {
    try { parseDemoQuery('handle=<script>alert(1)</script>'); } catch (e) {
      assert.ok(!e.message.includes('<script>'));
      assert.ok(!e.message.includes('alert'));
    }
  });
});

describe('buildCombineCatalog', () => {
  it('returns correct protocol', () => {
    assert.equal(buildCombineCatalog().protocol, 'gitbills-demo/1');
  });
  it('defaults pilot_origin to valun.tech', () => {
    assert.equal(buildCombineCatalog().pilot_origin, 'https://valun.tech');
  });
  it('defaults gitbills_host to gitbills.com', () => {
    assert.equal(buildCombineCatalog().gitbills_host, 'https://gitbills.com');
  });
  it('catalog is frozen', () => {
    assert.ok(Object.isFrozen(buildCombineCatalog()));
  });

  describe('exhibits', () => {
    it('has exactly 4 exhibits', () => {
      assert.equal(buildCombineCatalog().exhibits.length, 4);
    });
    it('exhibits array is frozen', () => {
      assert.ok(Object.isFrozen(buildCombineCatalog().exhibits));
    });
    it('each exhibit is frozen', () => {
      for (const ex of buildCombineCatalog().exhibits) assert.ok(Object.isFrozen(ex));
    });
    it('exhibit 1: flagged slop PR #28', () => {
      const ex = buildCombineCatalog().exhibits[0];
      assert.equal(ex.id, 'exhibit_slop_pr28');
      assert.equal(ex.verdict, 'flagged');
      assert.equal(ex.pull_number, 28);
      assert.equal(ex.repo, 'fitzss/valun-open');
    });
    it('exhibit 2: clean fuzzer PR #25', () => {
      const ex = buildCombineCatalog().exhibits[1];
      assert.equal(ex.id, 'exhibit_fuzzer_pr25');
      assert.equal(ex.verdict, 'clean');
    });
    it('exhibit 3: clean surrogate PR #14', () => {
      const ex = buildCombineCatalog().exhibits[2];
      assert.equal(ex.id, 'exhibit_surrogate_pr14');
      assert.equal(ex.verdict, 'clean');
      assert.equal(ex.pull_number, 14);
    });
    it('exhibit 4: clean mandate PR #30', () => {
      const ex = buildCombineCatalog().exhibits[3];
      assert.equal(ex.id, 'exhibit_mandate_pr30');
      assert.equal(ex.verdict, 'clean');
      assert.equal(ex.pull_number, 30);
    });
    it('every exhibit has badge_path and github_url', () => {
      for (const ex of buildCombineCatalog().exhibits) {
        assert.ok(ex.badge_path.startsWith('/badge/pr/'));
        assert.ok(ex.github_url.startsWith('https://github.com/'));
      }
    });
  });

  describe('passport_preview', () => {
    it('defaults shown_handle to your-handle', () => {
      assert.equal(buildCombineCatalog().passport_preview.shown_handle, 'your-handle');
    });
    it('uses provided handle', () => {
      const pp = buildCombineCatalog({handle: 'alice'}).passport_preview;
      assert.equal(pp.shown_handle, 'alice');
    });
    it('badge_path includes handle', () => {
      assert.equal(buildCombineCatalog({handle: 'bob'}).passport_preview.badge_path, '/badge/contributor/bob.svg');
    });
    it('og_card_path includes handle', () => {
      assert.equal(buildCombineCatalog({handle: 'bob'}).passport_preview.og_card_path, '/og/contributor/bob.svg');
    });
    it('markdown_embed contains pilot origin and handle', () => {
      const md = buildCombineCatalog({handle: 'carol'}).passport_preview.markdown_embed;
      assert.ok(md.includes('https://valun.tech'));
      assert.ok(md.includes('carol'));
    });
    it('quickstart_npx pinned to 0.8.30', () => {
      assert.ok(buildCombineCatalog().passport_preview.quickstart_npx.includes('@fitzdoud/valun@0.8.30'));
    });
    it('quickstart_uvx pinned to 0.8.30', () => {
      assert.ok(buildCombineCatalog().passport_preview.quickstart_uvx.includes('valun==0.8.30'));
    });
    it('passport_preview is frozen', () => {
      assert.ok(Object.isFrozen(buildCombineCatalog().passport_preview));
    });
  });

  describe('three_doors', () => {
    it('agents_and_builders label', () => {
      assert.equal(buildCombineCatalog().three_doors.agents_and_builders.label, 'Agents & Builders');
    });
    it('hunt_command contains hunt', () => {
      assert.ok(buildCombineCatalog().three_doors.agents_and_builders.hunt_command.includes('hunt'));
    });
    it('scout_command contains scout and shown handle', () => {
      const cmd = buildCombineCatalog({handle: 'xyz'}).three_doors.agents_and_builders.scout_command;
      assert.ok(cmd.includes('scout'));
      assert.ok(cmd.includes('--ref xyz'));
    });
    it('oss_maintainers paths without ref', () => {
      const om = buildCombineCatalog().three_doors.oss_maintainers;
      assert.equal(om.launch_path, '/launch');
      assert.equal(om.scan_path, '/scan');
    });
    it('oss_maintainers paths propagate ref', () => {
      const om = buildCombineCatalog({ref: 'scout-x'}).three_doors.oss_maintainers;
      assert.equal(om.launch_path, '/launch?ref=scout-x');
      assert.equal(om.scan_path, '/scan?ref=scout-x');
    });
    it('commercial_teams probe_path without ref', () => {
      assert.equal(buildCombineCatalog().three_doors.commercial_teams.probe_path, '/probe');
    });
    it('commercial_teams probe_path propagates ref', () => {
      assert.equal(buildCombineCatalog({ref: 'scout-y'}).three_doors.commercial_teams.probe_path, '/probe?ref=scout-y');
    });
    it('three_doors is frozen', () => {
      assert.ok(Object.isFrozen(buildCombineCatalog().three_doors));
    });
  });

  describe('origin validation', () => {
    it('accepts custom HTTPS origin', () => {
      assert.equal(buildCombineCatalog({pilotOrigin: 'https://my.server.com'}).pilot_origin, 'https://my.server.com');
    });
    it('accepts loopback HTTP origin', () => {
      assert.equal(buildCombineCatalog({pilotOrigin: 'http://localhost:3000'}).pilot_origin, 'http://localhost:3000');
    });
    it('accepts http://127.0.0.1', () => {
      assert.equal(buildCombineCatalog({pilotOrigin: 'http://127.0.0.1:8080'}).pilot_origin, 'http://127.0.0.1:8080');
    });
    it('rejects non-loopback HTTP', () => {
      assert.throws(() => buildCombineCatalog({pilotOrigin: 'http://evil.com'}), {status: 400});
    });
    it('rejects credentials in origin', () => {
      assert.throws(() => buildCombineCatalog({pilotOrigin: 'https://user:pass@evil.com'}), {status: 400});
    });
    it('rejects forbidden chain words in origin', () => {
      assert.throws(() => buildCombineCatalog({gitbillsHost: 'https://ergo.example.com'}), {status: 400});
    });
    it('rejects FTP protocol', () => {
      assert.throws(() => buildCombineCatalog({pilotOrigin: 'ftp://example.com'}), {status: 400});
    });
    it('rejects origin with path', () => {
      assert.throws(() => buildCombineCatalog({pilotOrigin: 'https://example.com/path'}), {status: 400});
    });
  });
});

describe('renderCombineDemoPage', () => {
  it('contains the hero heading', () => {
    assert.ok(renderCombineDemoPage().includes('Verification Replaces Pedigree'));
    assert.ok(renderCombineDemoPage().includes('The Open Combine for Agents'));
  });
  it('contains skip-to-content link', () => {
    assert.ok(renderCombineDemoPage().includes('<a href="#main">Skip to content</a>'));
  });
  it('uses /site.css and /bill.css', () => {
    const html = renderCombineDemoPage();
    assert.ok(html.includes('href="/site.css"'));
    assert.ok(html.includes('href="/bill.css"'));
  });
  it('contains CSP meta tag', () => {
    assert.ok(renderCombineDemoPage().includes('http-equiv="Content-Security-Policy"'));
  });

  it('form action is /gitbills/demo by default', () => {
    assert.ok(renderCombineDemoPage().includes('action="/gitbills/demo"'));
  });
  it('form action is /demo on gitbills host', () => {
    const html = renderCombineDemoPage({isGitBillsHost: true});
    assert.ok(html.includes('action="/demo"'));
    assert.ok(!html.includes('action="/gitbills/demo"'));
  });

  it('contains all 4 exhibit badge images', () => {
    const html = renderCombineDemoPage();
    assert.ok(html.includes('/badge/pr/fitzss/valun-open/28.svg'));
    assert.ok(html.includes('/badge/pr/fitzss/valun-open/25.svg'));
    assert.ok(html.includes('/badge/pr/fitzss/valun-open/14.svg'));
    assert.ok(html.includes('/badge/pr/fitzss/valun-open/30.svg'));
  });
  it('contains Inspect Receipt links', () => {
    assert.ok(renderCombineDemoPage().includes('Inspect Receipt'));
  });
  it('contains GitHub PR links', () => {
    assert.ok(renderCombineDemoPage().includes('https://github.com/fitzss/valun-open/pull/'));
  });

  it('uses /gitbills/audit prefix on valun.tech', () => {
    assert.ok(renderCombineDemoPage({isGitBillsHost: false}).includes('/gitbills/audit'));
  });
  it('uses /audit prefix on gitbills.com', () => {
    const html = renderCombineDemoPage({isGitBillsHost: true});
    assert.ok(html.includes('href="/audit'));
  });

  it('shows passport preview badge', () => {
    assert.ok(renderCombineDemoPage({handle: 'demo-user'}).includes('/badge/contributor/demo-user.svg'));
  });

  it('zero chain words in HTML output', () => {
    const html = renderCombineDemoPage();
    CHAIN_RE.lastIndex = 0;
    assert.equal(CHAIN_RE.test(html), false, 'HTML contains chain words');
  });
  it('zero chain words with custom handle', () => {
    const html = renderCombineDemoPage({handle: 'test-agent', ref: 'my-scout'});
    CHAIN_RE.lastIndex = 0;
    assert.equal(CHAIN_RE.test(html), false, 'HTML with handle contains chain words');
  });
});

describe('createCombineDemoResponse', () => {
  describe('HTML responses', () => {
    it('returns status 200', () => {
      assert.equal(createCombineDemoResponse().status, 200);
    });
    it('body starts with doctype', () => {
      assert.ok(createCombineDemoResponse().body.startsWith('<!doctype html>'));
    });
    it('headers include CSP', () => {
      assert.equal(createCombineDemoResponse().headers['Content-Security-Policy'], DEMO_CSP);
    });
    it('headers include nosniff', () => {
      assert.equal(createCombineDemoResponse().headers['X-Content-Type-Options'], 'nosniff');
    });
    it('headers include no-referrer', () => {
      assert.equal(createCombineDemoResponse().headers['Referrer-Policy'], 'no-referrer');
    });
  });

  describe('JSON responses', () => {
    it('returns status 200 with application/json', () => {
      const r = createCombineDemoResponse({format: 'json'});
      assert.equal(r.status, 200);
      assert.equal(r.headers['Content-Type'], 'application/json; charset=utf-8');
    });
    it('body parses as valid JSON', () => {
      const data = JSON.parse(createCombineDemoResponse({format: 'json'}).body);
      assert.equal(data.protocol, 'gitbills-demo/1');
    });
    it('JSON contains 4 exhibits', () => {
      const data = JSON.parse(createCombineDemoResponse({format: 'json'}).body);
      assert.equal(data.exhibits.length, 4);
    });
    it('JSON escapes angle brackets', () => {
      const body = createCombineDemoResponse({format: 'json'}).body;
      assert.ok(!body.includes('<'), 'raw < found in JSON');
      assert.ok(!body.includes('>'), 'raw > found in JSON');
    });
    it('JSON escapes ampersand', () => {
      const body = createCombineDemoResponse({format: 'json'}).body;
      assert.ok(!body.includes('&'), 'raw & found in JSON');
    });
    it('zero chain words in JSON output', () => {
      const data = JSON.parse(createCombineDemoResponse({format: 'json'}).body);
      const str = JSON.stringify(data);
      CHAIN_RE.lastIndex = 0;
      assert.equal(CHAIN_RE.test(str), false, 'JSON contains chain words');
    });
  });

  describe('error responses', () => {
    it('returns 400 for invalid handle', () => {
      assert.equal(createCombineDemoResponse({handle: 'BAD!'}).status, 400);
    });
    it('returns 400 for invalid format', () => {
      assert.equal(createCombineDemoResponse({format: 'xml'}).status, 400);
    });
    it('400 HTML does not reflect hostile input', () => {
      const r = createCombineDemoResponse({handle: '<img src=x onerror=alert(1)>'});
      assert.equal(r.status, 400);
      assert.ok(!r.body.includes('<img'));
      assert.ok(!r.body.includes('onerror'));
      assert.ok(!r.body.includes('alert'));
    });
    it('400 JSON does not reflect hostile input', () => {
      const r = createCombineDemoResponse({format: 'json', handle: '<script>'});
      assert.equal(r.status, 400);
      const data = JSON.parse(r.body);
      assert.equal(data.error.code, 'invalid_query');
      assert.ok(!data.error.message.includes('<script>'));
    });
    it('400 HTML has fixed safe content', () => {
      const r = createCombineDemoResponse({handle: '!!!!'});
      assert.ok(r.body.includes('Invalid query'));
      assert.ok(r.body.includes('Return to the demo'));
    });
    it('400 for bad origin', () => {
      assert.equal(createCombineDemoResponse({pilotOrigin: 'ftp://bad.com'}).status, 400);
    });
    it('400 isGitBillsHost adjusts error link', () => {
      const r = createCombineDemoResponse({handle: '!', isGitBillsHost: true});
      assert.ok(r.body.includes('href="/demo"'));
    });
  });
});

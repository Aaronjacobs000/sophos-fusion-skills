import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { batches, ingestTarget, INGEST_ENV, redateLines, sendLines } from '../lib/ingest.mjs';
import { isAllowedUrl, isIngestUrl } from '../lib/http.mjs';
import { RedirectRefusedError } from '../lib/errors.mjs';
import { redactText } from '../lib/redact.mjs';
import { setSleep } from '../lib/retry.mjs';
import { setQuiet } from '../lib/log.mjs';
import { installFetch } from './helpers/mock-fetch.mjs';
import { FAKE, ROOT, tempDir } from './helpers/scenario.mjs';

setQuiet(true);
const sleeps = [];
setSleep(async (ms) => {
  sleeps.push(ms);
});

const ID = '00000000-0000-4000-8000-000000000000';
const URL_ = `https://ingest.foxtrot.taegis.secureworks.com/http-endpoint/v1/${ID}`;
const KEY = 'test-ingest-key-value-0000000000000001';
const env = { [INGEST_ENV.url]: URL_, [INGEST_ENV.key]: KEY };
const LINES = ['<12>opencanaryd[1]: opencanary-1 WARNING {"logtype": 2000, "src_host": "198.51.100.23"}', 'a second line'];

describe('the ingest URL', () => {
  test('takes only an integration URL on a regional ingest host', () => {
    assert.equal(isIngestUrl(URL_), true);
    assert.equal(isIngestUrl(URL_.replace('foxtrot', 'hotel')), true);
    for (const u of [
      URL_.replace('https:', 'http:'),
      URL_.replace('ingest.foxtrot', 'ingest.foxtrot.example.com.x'),
      `https://ingest.foxtrot.taegis.secureworks.com.example.org/http-endpoint/v1/${ID}`,
      `https://api.taegis.sophos.com/http-endpoint/v1/${ID}`,
      `${URL_}?x=1`,
      URL_.replace('.com/', '.com:8443/'),
      'https://ingest.foxtrot.taegis.secureworks.com/http-endpoint/v1/not-a-uuid',
      'https://ingest.foxtrot.taegis.secureworks.com/graphql',
      'not a url',
    ]) assert.equal(isIngestUrl(u), false, u);
  });

  test('the API allowlist is unchanged: an API call never goes to the ingest host', () => {
    assert.equal(isAllowedUrl(URL_), false);
  });

  test('ingestTarget needs both variables, checks the URL, and keeps the key and integration ID out of output', () => {
    assert.throws(() => ingestTarget({ [INGEST_ENV.url]: URL_ }), /Set SOPHOS_FUSION_INGEST_URL and SOPHOS_FUSION_INGEST_KEY/);
    assert.throws(() => ingestTarget({ ...env, [INGEST_ENV.url]: 'https://example.com/http-endpoint/v1/x' }), /must be an HTTP Ingest integration URL/);
    const t = ingestTarget(env);
    assert.equal(t.host, 'ingest.foxtrot.taegis.secureworks.com');
    assert.equal(redactText(`key ${KEY} at ${URL_}`), 'key [redacted] at https://ingest.foxtrot.taegis.secureworks.com/http-endpoint/v1/[integration ID]');
  });
});

describe('redateLines', () => {
  const now = Date.parse('2026-12-05T09:30:00Z');

  test('moves every date by whole days so the newest is the day before now, and keeps the times', () => {
    const lines = [
      'Nov 10 14:15:21 192.0.2.10 Nov 10 14:15:21 canary-01 {"local_time": "2026-11-10 03:15:21.498751", "utc_time": "2026-11-10 03:15:21.498762"}',
      '<12>Nov  9 23:59:59 x {"utc_time": "2026-11-09T23:59:59Z"}',
      'no date here',
    ];
    const r = redateLines(lines, now);
    assert.equal(r.shiftDays, 24);
    assert.deepEqual(r.lines, [
      'Dec  4 14:15:21 192.0.2.10 Dec  4 14:15:21 canary-01 {"local_time": "2026-12-04 03:15:21.498751", "utc_time": "2026-12-04 03:15:21.498762"}',
      '<12>Dec  3 23:59:59 x {"utc_time": "2026-12-03T23:59:59Z"}',
      'no date here',
    ]);
  });

  test('crosses month and year ends, and leaves lines with no dated time alone', () => {
    assert.deepEqual(redateLines(['2025-12-31 10:00:00 a', 'Dec 31 10:00:00 b'], Date.parse('2026-01-02T00:00:00Z')).lines, ['2026-01-01 10:00:00 a', 'Jan  1 10:00:00 b']);
    assert.deepEqual(redateLines(['id 2026-11-10 only', 'x'], now), { lines: ['id 2026-11-10 only', 'x'], shiftDays: 0 });
  });
});

describe('batches', () => {
  test('one line per record, each ending with a line feed, under the request size', () => {
    const lines = Array.from({ length: 2500 }, (_, i) => `line ${i} ${'x'.repeat(100)}`);
    const parts = batches(lines);
    assert.ok(parts.length >= 3);
    assert.ok(parts.every((p) => p.bytes <= 100_000 && Buffer.byteLength(p.body) === p.bytes));
    assert.equal(parts.map((p) => p.body).join(''), lines.map((l) => `${l}\n`).join(''));
    assert.equal(parts.reduce((n, p) => n + p.lines, 0), 2500);
  });

  test('a line over the request size is refused', () => {
    assert.throws(() => batches(['x'.repeat(200)], 100), /over the 100-byte request size/);
  });
});

describe('sendLines', () => {
  let mock;
  beforeEach(() => sleeps.splice(0));
  afterEach(() => mock?.restore());

  test('posts text/plain with the key as a Bearer token, and returns no key or path', async () => {
    mock = installFetch([{ match: { url: 'ingest.foxtrot' }, respond: { status: 200 } }]);
    const r = await sendLines(LINES, ingestTarget(env));
    assert.equal(r.ok, true);
    assert.equal(r.lines, 2);
    assert.equal(r.requests, 1);
    assert.equal(mock.calls.length, 1);
    const c = mock.calls[0];
    assert.equal(c.method, 'POST');
    assert.equal(c.url, URL_);
    assert.equal(c.redirect, 'manual');
    assert.equal(c.headers.authorization, `Bearer ${KEY}`);
    assert.equal(c.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(c.body, `${LINES.join('\n')}\n`);
    assert.ok(!JSON.stringify(r).includes(KEY) && !JSON.stringify(r).includes(ID));
  });

  test('sends batches one at a time with a gap between them', async () => {
    mock = installFetch([{ match: {}, respond: { status: 200 } }]);
    const lines = Array.from({ length: 2500 }, (_, i) => `line ${i} ${'x'.repeat(100)}`);
    const r = await sendLines(lines, ingestTarget(env), { gapMs: 1000 });
    assert.equal(r.ok, true);
    assert.equal(r.lines, 2500);
    assert.equal(mock.calls.length, r.batches.length);
    assert.deepEqual(sleeps, Array(r.batches.length - 1).fill(1000));
  });

  test('retries 408, 429, 5xx, timeouts and dropped connections with growing waits', async () => {
    mock = installFetch([{ match: {}, responses: [{ status: 408 }, { status: 429 }, { status: 503, text: 'busy' }, { throws: 'timeout' }, { throws: 'network' }, { status: 200 }] }]);
    const r = await sendLines(LINES, ingestTarget(env), { timeoutMs: 50 });
    assert.equal(r.ok, true);
    assert.equal(r.requests, 6);
    assert.equal(sleeps.length, 5);
    assert.ok(sleeps.every((ms, i) => ms >= 500 * 2 ** i && ms <= 1000 * 2 ** i), sleeps.join(','));
  });

  test('honors Retry-After on a 429', async () => {
    mock = installFetch([{ match: {}, responses: [{ status: 429, headers: { 'retry-after': '7' } }, { status: 200 }] }]);
    const r = await sendLines(LINES, ingestTarget(env));
    assert.equal(r.ok, true);
    assert.deepEqual(sleeps, [7000]);
  });

  for (const status of [400, 403, 413]) {
    test(`does not retry ${status}, and stops before the next batch`, async () => {
      mock = installFetch([{ match: {}, respond: { status, text: 'refused' } }]);
      const lines = Array.from({ length: 2500 }, (_, i) => `line ${i} ${'x'.repeat(100)}`);
      const r = await sendLines(lines, ingestTarget(env));
      assert.equal(r.ok, false);
      assert.equal(mock.calls.length, 1);
      assert.deepEqual(r.batches.map((b) => [b.status, b.attempts, b.detail]), [[status, 1, 'refused']]);
      assert.equal(r.lines, 0);
    });
  }

  test('gives up after the retries run out', async () => {
    mock = installFetch([{ match: {}, respond: { status: 500 } }]);
    const r = await sendLines(LINES, ingestTarget(env), { retries: 2 });
    assert.equal(r.ok, false);
    assert.equal(mock.calls.length, 3);
    assert.equal(r.batches[0].status, 500);
  });

  test('refuses a redirect, so the key goes nowhere else', async () => {
    mock = installFetch([{ match: {}, respond: { status: 307, headers: { location: 'https://evil.example/x' } } }]);
    await assert.rejects(() => sendLines(LINES, ingestTarget(env)), RedirectRefusedError);
    assert.equal(mock.calls.length, 1);
  });
});

describe('live-smoke --ingest', () => {
  const run = (args, extra = {}) => {
    const dir = tempDir('sfs-smoke-');
    return spawnSync(process.execPath, [path.join(ROOT, 'tools', 'live-smoke.mjs'), ...args], {
      encoding: 'utf8',
      cwd: ROOT,
      timeout: 30_000,
      env: { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir, SOPHOS_FUSION_CLIENT_ID: FAKE.clientId, SOPHOS_FUSION_CLIENT_SECRET: FAKE.clientSecret, SOPHOS_FUSION_PROFILE_KIND: 'test', SOPHOS_FUSION_STATE_DIR: path.join(dir, 'state'), SOPHOS_FUSION_CONFIG_DIR: path.join(dir, 'config'), ...extra },
    });
  };

  test('is off unless asked, and only goes with the parsers suite at the full level', () => {
    const r = run(['--suite', 'rules', '--level', 'full', '--yes', '--ingest'], env);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--ingest goes with --suite parsers --level full/);
    assert.equal(run(['--suite', 'parsers', '--ingest'], env).status, 2);
  });

  test('stops before any call when the integration URL or key is missing or wrong, and never prints the key', () => {
    const missing = run(['--suite', 'parsers', '--level', 'full', '--yes', '--ingest'], { [INGEST_ENV.url]: URL_ });
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /Set SOPHOS_FUSION_INGEST_URL and SOPHOS_FUSION_INGEST_KEY/);
    const wrong = run(['--suite', 'parsers', '--level', 'full', '--yes', '--ingest'], { ...env, [INGEST_ENV.url]: 'https://api.taegis.sophos.com/graphql' });
    assert.equal(wrong.status, 2);
    assert.ok(!`${wrong.stdout}${wrong.stderr}`.includes(KEY));
  });
});

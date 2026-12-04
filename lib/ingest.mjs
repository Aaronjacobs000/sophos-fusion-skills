// Opt-in: posts synthetic lines to a Sophos NG-SIEM HTTP Ingest integration, for the live smoke
// test's ingest step, so verify-ingest has records to read. Nothing in the skills calls it: they
// never send a person's sample lines anywhere.
//
// The integration URL and key come from SOPHOS_FUSION_INGEST_URL and SOPHOS_FUSION_INGEST_KEY. The
// key goes only in the Authorization header and is registered for redaction. Output names the
// ingest host, never the URL's path, which holds the integration ID.
//
// The HTTP Ingest API (developer.sophos.com/http-ingest, read 05/12/2026): text/plain takes one
// record per line, JSON Lines included. About 100 KB a request gives the lowest delay, and 100 MB
// is the cap (413). 200 means accepted, not parsed or searchable. 408, 429 and 5xx are retried with
// exponential backoff and jitter; 400, 403 and 413 are not. Delivery is at least once, so a retry
// can store a line twice.

import { UsageError, HostNotAllowedError, RedirectRefusedError } from './errors.mjs';
import { isIngestUrl, safeFetch, TimeoutError } from './http.mjs';
import { addIdentifier, addSecret, redactText } from './redact.mjs';
import { retryAfterMs } from './retry-after.mjs';
import { sleep } from './retry.mjs';
import { log } from './log.mjs';

export const INGEST_ENV = { url: 'SOPHOS_FUSION_INGEST_URL', key: 'SOPHOS_FUSION_INGEST_KEY' };
export const BATCH_BYTES = 100_000;
export const DEFAULTS = { retries: 5, backoffBaseMs: 1000, maxBackoffMs: 60_000, gapMs: 1000, timeoutMs: 60_000 };

export const retryable = (status) => status === 408 || status === 429 || status >= 500;

/** The integration from the environment, checked. Registers the key as a secret and the integration ID as an identifier. */
export function ingestTarget(env = process.env) {
  const url = env[INGEST_ENV.url];
  const key = env[INGEST_ENV.key];
  if (!url || !key) throw new UsageError(`Set ${INGEST_ENV.url} and ${INGEST_ENV.key} to the test integration's URL and key.`);
  if (!isIngestUrl(url)) throw new UsageError(`${INGEST_ENV.url} must be an HTTP Ingest integration URL as Sophos Fusion shows it: https://ingest.<environment>.taegis.secureworks.com/http-endpoint/v1/<integration ID>.`);
  addSecret(key);
  const u = new URL(url);
  addIdentifier(u.pathname.split('/').pop(), 'integration ID');
  return { url, key, host: u.host };
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAY_MS = 86_400_000;
// A date followed by a time: 2026-11-10 03:14:44 or 2026-11-10T03:14:44, and Nov 10 14:15:21.
const ISO_DATE = /\b(\d{4})-(\d{2})-(\d{2})(?=[T ]\d{2}:\d{2})/g;
const BSD_DATE = /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]\d)(?= \d{2}:\d{2}:\d{2})/g;

/**
 * Moves every date in the lines by whole days, so the newest lands on the day before now (UTC),
 * and keeps the times of day. Data Lake Search finds a record by the time its parser read from the
 * line and refuses a search over more than 31 days (05/12/2026), so fixed synthetic lines go stale.
 * A month-and-day date with no year is read in the year of the newest dated line.
 */
export function redateLines(lines, now = Date.now()) {
  const dates = lines.flatMap((l) => [...String(l).matchAll(ISO_DATE)].map((m) => Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))));
  if (!dates.length) return { lines: [...lines], shiftDays: 0 };
  const newest = Math.max(...dates);
  const shiftDays = Math.round((Math.floor(now / DAY_MS) * DAY_MS - DAY_MS - newest) / DAY_MS);
  const year = new Date(newest).getUTCFullYear();
  const move = (y, month, d) => new Date(Date.UTC(y, month, d) + shiftDays * DAY_MS);
  const out = lines.map((l) =>
    String(l)
      .replace(ISO_DATE, (_, y, m, d) => move(Number(y), Number(m) - 1, Number(d)).toISOString().slice(0, 10))
      .replace(BSD_DATE, (_, mon, d) => {
        const t = move(year, MONTHS.indexOf(mon), Number(d));
        return `${MONTHS[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2, ' ')}`;
      }),
  );
  return { lines: out, shiftDays };
}

/** Lines as text/plain bodies of at most maxBytes, each line ending with a line feed. */
export function batches(lines, maxBytes = BATCH_BYTES) {
  const out = [];
  let cur = [];
  let size = 0;
  for (const line of lines) {
    const text = `${String(line).replace(/\r?\n/g, ' ')}\n`;
    const n = Buffer.byteLength(text);
    if (n > maxBytes) throw new UsageError(`A line is ${n} bytes, over the ${maxBytes}-byte request size.`);
    if (cur.length && size + n > maxBytes) {
      out.push({ body: cur.join(''), lines: cur.length, bytes: size });
      cur = [];
      size = 0;
    }
    cur.push(text);
    size += n;
  }
  if (cur.length) out.push({ body: cur.join(''), lines: cur.length, bytes: size });
  return out;
}

function backoff(attempt, { backoffBaseMs, maxBackoffMs }) {
  const cap = Math.min(maxBackoffMs, backoffBaseMs * 2 ** attempt);
  return Math.round(cap / 2 + Math.random() * (cap / 2));
}

async function sendBatch(batch, target, opts) {
  for (let attempt = 0; ; attempt++) {
    let status = null;
    let failure = null;
    let detail = null;
    let wait = null;
    try {
      const res = await safeFetch(
        target.url,
        { method: 'POST', headers: { authorization: `Bearer ${target.key}`, 'content-type': 'text/plain; charset=utf-8' }, body: batch.body },
        { timeoutMs: opts.timeoutMs, allow: isIngestUrl },
      );
      status = res.status;
      if (status >= 200 && status <= 299) return { status, attempts: attempt + 1, lines: batch.lines, bytes: batch.bytes };
      detail = redactText((await res.text().catch(() => '')).slice(0, 300)) || null;
      wait = retryAfterMs(res.headers.get('retry-after'), backoff(attempt, opts));
    } catch (error) {
      if (error instanceof HostNotAllowedError || error instanceof RedirectRefusedError) throw error;
      failure = error instanceof TimeoutError ? 'timeout' : 'connection';
      detail = redactText(String(error?.message || error)).slice(0, 300);
      wait = backoff(attempt, opts);
    }
    if ((status !== null && !retryable(status)) || attempt >= opts.retries) {
      return { status, failure, attempts: attempt + 1, lines: batch.lines, bytes: batch.bytes, detail };
    }
    log(`HTTP Ingest: ${status ?? failure}, sending the batch again in ${wait} ms (attempt ${attempt + 1} of ${opts.retries})`);
    await sleep(wait);
  }
}

/**
 * Posts lines to the integration in batches under maxBytes, one at a time with gapMs between them.
 * Returns { ok, host, lines, bytes, requests, batches: [{ status, attempts, lines, bytes }] }.
 */
export async function sendLines(lines, target, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const parts = batches(lines, options.maxBytes ?? BATCH_BYTES);
  const results = [];
  for (const [i, batch] of parts.entries()) {
    if (i && opts.gapMs) await sleep(opts.gapMs);
    const r = await sendBatch(batch, target, opts);
    results.push(r);
    if (!(r.status >= 200 && r.status <= 299)) break;
  }
  const sent = results.filter((r) => r.status >= 200 && r.status <= 299);
  return {
    ok: sent.length === parts.length,
    host: target.host,
    lines: sent.reduce((n, r) => n + r.lines, 0),
    bytes: sent.reduce((n, r) => n + r.bytes, 0),
    requests: results.reduce((n, r) => n + r.attempts, 0),
    batches: results,
  };
}

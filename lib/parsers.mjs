// Custom parsers for Sophos NG-SIEM: the local parser folder (the library's layout), the offline
// checks on the vendored emulator, the read-only checks in the tenant's own engine, and the parser
// API calls. The parser API is undocumented: references/api.md in the parsers skill dates each fact.
//
// A parser folder holds meta.json, one <NAME>.parser.txt per parser, samples.log (masked lines),
// expected.json (the emulator's output), and test-confirms.json (local only: the PATTERN confirm
// each child gets when it is tested flattened with its parent, since the tenant's test call takes
// one unsaved parser).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { SfsError, UsageError } from './errors.mjs';
import { stateDir, withLock } from './ledger.mjs';
import { pollUntil } from './fusion.mjs';
import {
  compareExpected,
  compileGo,
  enumNumbers,
  expectedFrom,
  GENERIC,
  lintParsers,
  messageType,
  parseCef,
  parseScript,
  runParsers,
  schemaInfo,
  SCHEMA_IDS,
  typeKind,
} from './xsl.mjs';
import { sampleLines } from './samples.mjs';

export const PARSER_FILE = /^([A-Z0-9_]+)\.parser\.txt$/;
export const API_FORMATS = { json: 'JSON', cef: 'CEF', leef: 'LEEF' };
export const API_TYPES = { parent: 'PARENT', child: 'CHILD', standalone: 'STANDALONE' };
// Fields the platform sets after parsing, which a parser can't set and the comparison skips.
export const PLATFORM_FIELDS = new Set(['resource_id', 'tenant_id', 'sensor_tenant', 'visibility', 'normalizer', 'normalizer_version', 'normalizer_revision', 'original_data', 'ingest_time_usec', 'ingest', 'schema_type', 'enrichSummary', 'enrich_summary']);
// Fields the engine fills when the parser leaves them unset.
export const ENGINE_DEFAULTS = new Set(['sensor_id', 'sensor_type', 'event_time_usec', 'event_time_fidelity']);
export const PASS_MAX_AGE_MS = 24 * 3600 * 1000;
// The parentId of a parser under one built into Sophos Fusion. Its !PARENT line names the parent
// (lab, 23/12/2026): with parentId 0, createParser refuses the line.
export const BUILTIN_PARENT_ID = -1;
// How many times tenant-check asks which of the tenant's own parsers read a line: two that match
// the same line take turns, so one run can miss one of them.
const CLAIM_RUNS = 3;
// The most neighbor lines the mixed test uses.
const MAX_NEIGHBORS = 100;

export const sha256 = (text) => crypto.createHash('sha256').update(String(text)).digest('hex');

// ---------------------------------------------------------------- the local folder

function readJson(file, label, fallback) {
  if (!fs.existsSync(file)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw new UsageError(`${label} is not valid JSON: ${error.message}`);
  }
}

/** Reads a parser folder. Parsers come from meta.json when it lists them, else from the .parser.txt files. */
export function loadParserFolder(dir) {
  const abs = path.resolve(dir);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new UsageError(`${dir} is not a folder.`);
  const meta = readJson(path.join(abs, 'meta.json'), 'meta.json', null);
  if (!meta || typeof meta !== 'object') throw new UsageError(`${dir} has no meta.json. Make the folder with "parser.mjs scaffold".`);
  const texts = {};
  for (const f of fs.readdirSync(abs)) {
    const m = PARSER_FILE.exec(f);
    if (m) texts[m[1]] = fs.readFileSync(path.join(abs, f), 'utf8').replace(/\r\n?/g, '\n');
  }
  const listed = Array.isArray(meta.parsers) && meta.parsers.length ? meta.parsers : Object.keys(texts).map((name) => ({ name, file: `${name}.parser.txt`, role: 'standalone' }));
  const parsers = listed.map((p) => {
    if (texts[p.name] === undefined) throw new UsageError(`meta.json lists ${p.name}, but ${p.name}.parser.txt is not in ${dir}.`);
    const script = parseScript(texts[p.name]);
    return { name: p.name, role: p.role || 'standalone', parent: p.parent || null, schema: script.directives.SCHEMA || p.schema || GENERIC, text: texts[p.name] };
  });
  const samplesFile = path.join(abs, 'samples.log');
  return {
    dir: abs,
    meta,
    parsers,
    texts,
    samples: fs.existsSync(samplesFile) ? sampleLines(fs.readFileSync(samplesFile, 'utf8')) : [],
    expected: readJson(path.join(abs, 'expected.json'), 'expected.json', null),
    testConfirms: readJson(path.join(abs, 'test-confirms.json'), 'test-confirms.json', {}),
  };
}

/** The parser a script's !PARENT line names, or null. */
export const parentLine = (text) => /^!PARENT=(.*)$/m.exec(String(text))?.[1].trim() || null;

/** The built-in parser a folder's child sits under: its meta.json parent, when the !PARENT line agrees and the folder has no such parser. */
export function builtInParent(folder, p) {
  return p.role === 'child' && p.parent && p.parent === parentLine(p.text) && !folder.parsers.some((x) => x.name === p.parent) ? p.parent : null;
}

/** The folder's parsers as the engine tries them: each top-level one with its children, and each child of a built-in on its own. */
export function parserUnits(folder) {
  return folder.parsers
    .filter((p) => p.role !== 'child' || builtInParent(folder, p))
    .map((p) => ({ top: p.name, under: builtInParent(folder, p), parsers: [p, ...folder.parsers.filter((c) => c.role === 'child' && c.parent === p.name)] }));
}

export const engineParsers = (folder) => folder.parsers.map((p) => ({ name: p.name, text: p.text, parent: p.parent || undefined, role: p.role }));

export function emulate(folder, lines = folder.samples, { now } = {}) {
  return runParsers(engineParsers(folder), lines, { now: now || folder.meta.reference_time || undefined });
}

export const firstSchema = (s) => String(s || GENERIC).split(',')[0].trim();
export const lastParser = (p) => String(p || '').split(/\s*(?:->|>)\s*/).filter(Boolean).pop() || null;

// ---------------------------------------------------------------- records

function fieldDefs(schemaId) {
  return schemaInfo(schemaId)?.fields || [];
}

/** A record as path -> value: objects join with dots, key-value lists become path[key]. */
export function flatten(value, prefix = '', out = new Map()) {
  if (Array.isArray(value)) {
    if (value.length && value.every((x) => x && typeof x === 'object' && !Array.isArray(x) && typeof x.key === 'string')) {
      for (const item of value) {
        const rest = { ...item };
        delete rest.key;
        const p = `${prefix}[${item.key}]`;
        if (Object.keys(rest).length === 1 && 'value' in rest) out.set(p, rest.value);
        else flatten(rest, p, out);
      }
    } else if (value.length && value.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
      value.forEach((item, i) => flatten(item, `${prefix}[${i}]`, out));
    } else if (prefix) out.set(prefix, value);
    return out;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value);
    if (!keys.length && prefix) out.set(prefix, value);
    for (const k of keys) flatten(value[k], prefix ? `${prefix}.${k}` : k, out);
    return out;
  }
  if (prefix) out.set(prefix, value);
  return out;
}

function zeroEnum(type) {
  const n = enumNumbers(type);
  return n ? n['0'] ?? null : null;
}

/** The schema definition of a flattened path, walking into message types, or null. */
export function defAt(schemaId, p) {
  let defs = fieldDefs(schemaId);
  let def = null;
  for (const seg of p.split('.')) {
    const name = seg.replace(/\[.*$/, '');
    def = (defs || []).find((f) => f.name === name) || null;
    if (!def) return null;
    if (/\[[^\]\d][^\]]*\]$/.test(seg)) return { name: p, type: 'string' };
    defs = messageType(def.type);
  }
  return def;
}

/** True for a value a record holds when nothing set it: empty, 0, false, or an enum's zero member. */
export function isUnset(v, def = null) {
  if (v === null || v === undefined || v === '' || v === false || v === 0) return true;
  if (Array.isArray(v)) return v.length === 0;
  if (typeof v === 'object') return Object.keys(v).length === 0;
  if (typeof v === 'string' && def && typeKind(def.type) === 'enum') return v === zeroEnum(def.type);
  return false;
}

function enumName(def, v) {
  if (typeof v !== 'number' && !(typeof v === 'string' && /^\d+$/.test(v))) return v;
  return enumNumbers(def.type)?.[String(v)] ?? v;
}

/** Engine values with enum numbers turned into member names, nested messages included. */
function namedValue(def, v) {
  if (!def) return v;
  const kind = typeKind(def.type);
  if (Array.isArray(v)) return v.map((x) => namedValue({ ...def, repeated: false }, x));
  if (kind === 'enum') return enumName(def, v);
  if (kind === 'message' && v && typeof v === 'object') {
    const subs = messageType(def.type) || [];
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, namedValue(subs.find((s) => s.name === k), x)]));
  }
  return v;
}

/** sampleParser's fields [{destination, value}] as a record in the emulator's form (enum names). */
export function engineRecord(result) {
  const schemaId = firstSchema(result?.schema);
  const defs = fieldDefs(schemaId);
  const record = {};
  for (const f of result?.fields || []) {
    if (!f || typeof f.destination !== 'string') continue;
    record[f.destination] = namedValue(defs.find((d) => d.name === f.destination), f.value);
  }
  return { schema: schemaId, path: String(result?.extractors || '').split(/\s*->\s*/).filter(Boolean), errors: result?.errors || null, record };
}

function sameValue(a, b) {
  if (Array.isArray(a) || Array.isArray(b)) {
    const x = Array.isArray(a) ? a : [a];
    const y = Array.isArray(b) ? b : [b];
    return x.length === y.length && x.every((v, i) => sameValue(v, y[i]));
  }
  if (typeof a === 'number' || typeof b === 'number') return a !== '' && b !== '' && Number(a) === Number(b);
  if (a && typeof a === 'object' && b && typeof b === 'object') return JSON.stringify(a) === JSON.stringify(b);
  return a === b;
}

/**
 * Field-by-field differences between the emulator's record and the engine's, in one schema:
 * [{path, kind: 'differ'|'emulatorOnly'|'engineOnly', emulator, engine}]. Values stay in the result
 * for --show-values; callers print paths unless asked.
 */
export function compareRecords(emulator, engine, schemaId, { emulatorNowUsec = null, engineIngestUsec = null, schemaFieldsOnly = false } = {}) {
  const e = flatten(emulator || {});
  const g = flatten(engine || {});
  const out = [];
  const top = (p) => p.replace(/[.[].*$/, '');
  for (const p of new Set([...e.keys(), ...g.keys()])) {
    if (PLATFORM_FIELDS.has(top(p))) continue;
    const def = defAt(schemaId, p);
    const ev = e.get(p);
    const gv = g.get(p);
    const eUnset = isUnset(ev, def);
    const gUnset = isUnset(gv, def);
    if (eUnset && gUnset) continue;
    // A line with no time of its own gets each side's own ingest time.
    if (p === 'event_time_usec' && Number(ev) === emulatorNowUsec && Number(gv) === engineIngestUsec) continue;
    if (eUnset && ENGINE_DEFAULTS.has(p)) continue;
    // A Data Lake record carries what Sophos Fusion adds after parsing (alerts_data, enrichments, origin);
    // a path the schema doesn't list is one of those, not a parser difference.
    if (eUnset && schemaFieldsOnly && !def) continue;
    if (eUnset) out.push({ path: p, kind: 'engineOnly', emulator: ev ?? null, engine: gv });
    else if (gUnset) out.push({ path: p, kind: 'emulatorOnly', emulator: ev, engine: gv ?? null });
    else if (!sameValue(ev, gv)) out.push({ path: p, kind: 'differ', emulator: ev, engine: gv });
  }
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

/** The field paths a record sets, and the enum members it holds, without other values. */
export function recordSummary(record, schemaId) {
  const fields = [];
  const enums = {};
  for (const [p, v] of flatten(record || {})) {
    const def = defAt(schemaId, p);
    if (isUnset(v, def)) continue;
    fields.push(p);
    if (def && typeKind(def.type) === 'enum') enums[p] = v;
  }
  return { fields: fields.sort(), enums };
}

// ---------------------------------------------------------------- offline checks

/** A !SAMPLE directive. The engine also reads one with spaces before it and around its !SAMPLE. */
export const SAMPLE_LINE = /^\s*!\s*SAMPLE\s*=/;

/** The lines of samples.log a !SAMPLE directive must come from, and the ones that don't. */
function sampleDirectiveProblems(folder) {
  const lines = new Set(folder.samples);
  const out = [];
  for (const p of folder.parsers) {
    p.text.split('\n').forEach((l, i) => {
      if (!SAMPLE_LINE.test(l)) return;
      const line = l.replace(SAMPLE_LINE, '');
      if (!lines.has(line) && !lines.has(line.trim())) {
        out.push({ level: 'error', code: 'sample-directive', parser: p.name, line: i + 1, message: `${p.name} line ${i + 1}: the !SAMPLE line is not a line of samples.log. Copy one from samples.log, so no unmasked line reaches the tenant's parser code.` });
      }
    });
  }
  return out;
}

/** Flatten a child into one script with its parent: what the tenant's test call can run. */
export function flattenChild(parentText, childText, confirm) {
  const split = (t) => {
    const d = [];
    const b = [];
    for (const l of String(t).split('\n')) (l.startsWith('!') ? d : b).push(l);
    return [d, b];
  };
  const [pd, pb] = split(parentText);
  const [cd, cb] = split(childText);
  const schema = cd.find((x) => x.startsWith('!SCHEMA=')) || '!SCHEMA=scwx.generic';
  const flags = [...new Set([...cd, ...pd].filter((x) => x === '!TRIMALLOFF' || x === '!SANITIZEALLOFF'))].sort();
  return `${['!CONFIRMWITH=PATTERN', `!CONFIRMSTRING=${confirm}`, schema, ...flags, '', ...pb, '', ...cb].join('\n').replace(/\n+$/, '')}\n`;
}

/** Each child's test-confirms.json pattern must take the lines the child takes in the emulator. */
export function confirmProblems(folder, results) {
  const out = [];
  const children = folder.parsers.filter((p) => p.role === 'child' && folder.parsers.some((x) => x.name === p.parent));
  for (const c of children) {
    const pattern = folder.testConfirms?.[c.name];
    if (typeof pattern !== 'string' || !pattern) {
      out.push({ level: 'warning', code: 'test-confirm', parser: c.name, message: `test-confirms.json has no PATTERN confirm for ${c.name}, so tenant-check can't run it flattened with ${c.parent}. Add a regex that matches exactly the lines ${c.name} takes.` });
      continue;
    }
    let re;
    try {
      re = compileGo(pattern);
    } catch (error) {
      out.push({ level: 'error', code: 'test-confirm', parser: c.name, message: `test-confirms.json: the pattern for ${c.name} doesn't compile as RE2: ${error.message}` });
      continue;
    }
    const takes = results.filter((r) => lastParser(r.extractor_path) === c.name).map((r) => r.line);
    const picks = results.filter((r) => re.test(r.sample)).map((r) => r.line);
    const extra = picks.filter((l) => !takes.includes(l));
    const missing = takes.filter((l) => !picks.includes(l));
    if (extra.length || missing.length) {
      out.push({ level: 'error', code: 'test-confirm', parser: c.name, message: `test-confirms.json: the pattern for ${c.name} picks other lines than its confirm does in the emulator${missing.length ? `; it misses lines ${missing.join(', ')}` : ''}${extra.length ? `; it also picks lines ${extra.join(', ')}` : ''}.` });
    }
  }
  return out;
}

// A CEF key name is letters, digits, _, . and -. CEF() starts a key at any word that follows a
// space and comes before an unescaped =, so request=GET /login?user=admin HTTP/1.1 gives request
// the value GET and starts a key named /login?user. A key that isn't a key name shows such a cut.
const CEF_KEY_NAME = '[A-Za-z_][A-Za-z0-9_.-]*';
const READS_CEF = /\b(?:CEF|LEEF)\s*\(/;

function recordStrings(record) {
  const out = [];
  for (const [p, v] of flatten(record || {})) if (typeof v === 'string' && !PLATFORM_FIELDS.has(p.replace(/[.[].*$/, ''))) out.push(v.trim());
  return out;
}

/** A key's whole value in a CEF line: from key= up to the next key name and =, or the end. */
export function cefWholeValue(line, key) {
  const k = String(key).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = new RegExp(`(?:^|[\\s|])${k}=(.*?)(?:\\s+${CEF_KEY_NAME}=|\\s*$)`).exec(String(line));
  return m ? m[1].trim() : null;
}

/**
 * Warnings for CEF values CEF() cuts at an unescaped =, on lines a parser here takes, when no field
 * of the record holds the whole value. Names the key and the line numbers, never a value.
 */
export function cefCutProblems(folder, results) {
  if (!folder.parsers.some((p) => READS_CEF.test(p.text))) return [];
  const keyName = new RegExp(`^${CEF_KEY_NAME}$`);
  const byKey = new Map();
  for (const r of results) {
    if (!r.normalized || typeof r.sample !== 'string' || !r.sample.includes('CEF:')) continue;
    let obj;
    try {
      obj = parseCef(r.sample);
    } catch {
      continue;
    }
    const cut = new Set();
    let owner = null;
    for (const k of obj?.map?.keys() || []) {
      if (obj.labels?.has(k)) continue;
      if (keyName.test(k)) owner = k;
      else if (owner) cut.add(owner);
    }
    if (!cut.size) continue;
    const held = recordStrings(r.normalized);
    for (const key of cut) {
      const whole = cefWholeValue(r.sample, key);
      if (!whole || held.includes(whole) || held.includes(whole.replace(/\\([=\\"])/g, '$1'))) continue;
      if (!byKey.has(key)) byKey.set(key, []);
      byKey.get(key).push(r.line);
    }
  }
  return [...byKey].map(([key, lines]) => {
    const shown = lines.length > 10 ? `${lines.slice(0, 10).join(', ')} and ${lines.length - 10} more` : lines.join(', ');
    return {
      level: 'warning',
      code: 'cef-cut',
      key,
      lines,
      message: `samples.log line${lines.length > 1 ? 's' : ''} ${shown}: the ${key} value holds an unescaped =, so CEF() cuts it at the word before the = and starts a new key there, and no field keeps the whole value. Read ${key} from originalData$ up to the next key instead (syntax.md, "Reading the line").`,
    };
  });
}

/** Problems with where each parser says it sits: meta.json and the !PARENT line have to agree. */
export function parentProblems(folder) {
  const out = [];
  const err = (p, message) => out.push({ level: 'error', code: 'builtin-parent', parser: p.name, message: `${p.name}: ${message}` });
  for (const p of folder.parsers) {
    const line = parentLine(p.text);
    const mine = folder.parsers.find((x) => x.name === p.parent);
    if (p.role !== 'child') {
      if (line) err(p, `the script has !PARENT=${line}, but meta.json says ${p.role}. For a parser under the built-in ${line}, set "role": "child" and "parent": "${line}". Otherwise take the line out.`);
    } else if (mine) {
      if (line) err(p, `its parent ${p.parent} is in this folder, so take the !PARENT line out. The line is only for parsers built into Sophos Fusion.`);
      if (builtInParent(folder, mine)) err(p, `its parent ${p.parent} is itself under the built-in ${mine.parent}. Sophos's docs say a child can't have children. Move ${p.parent}'s statements into ${p.name} and put it under ${mine.parent}.`);
    } else if (!line) {
      err(p, `meta.json says its parent is ${p.parent || '(none)'}, which isn't in this folder, and the script has no !PARENT line. For a parser built into Sophos Fusion, add !PARENT=<its name> above !CONFIRMWITH.`);
    } else if (line !== p.parent) {
      err(p, `meta.json says its parent is ${p.parent || '(none)'}, but the script has !PARENT=${line}. They must name the same built-in parser.`);
    } else if (parseScript(p.text).directives.CONFIRMWITH !== 'PATTERN') {
      err(p, `a parser under a built-in needs !CONFIRMWITH=PATTERN. An EXPRESSION reads what ${line} set, which can't be seen or tested here.`);
    }
  }
  return out;
}

/**
 * The offline check: lint, where each parser sits, the emulator on samples.log, expected.json,
 * !SAMPLE lines, the test confirms, and CEF values cut at an unescaped =. Field names and enum members per line; no other
 * values.
 */
export function checkFolder(folder, { strict = false } = {}) {
  const problems = [];
  if (!folder.samples.length) problems.push({ level: 'error', code: 'samples', message: 'samples.log has no lines.' });
  for (const p of folder.parsers) {
    if (!SCHEMA_IDS.includes(p.schema)) problems.push({ level: 'error', code: 'schema', parser: p.name, message: `${p.name}: ${p.schema} is not a schema custom parsers can use. Use one of ${SCHEMA_IDS.join(', ')}.` });
  }
  problems.push(...parentProblems(folder));
  // Before library commit 07ac829 the lint threw a TypeError on a $ field set under a schema it
  // doesn't know. If a lint ever stops that way again, the schema error stands without the lint
  // rather than the check failing with no reason.
  let lint = { problems: [], results: null };
  try {
    lint = lintParsers(engineParsers(folder), { samples: folder.samples, now: folder.meta.reference_time || undefined });
  } catch (error) {
    if (!problems.some((p) => p.code === 'schema')) throw error;
    problems.push({ level: 'warning', code: 'lint-skipped', message: 'The lint stopped at the unknown schema, so other problems may be hidden. Fix !SCHEMA, then run check again.' });
  }
  for (const p of lint.problems) {
    if (p.level === 'info' || p.code === 'unmatched') continue;
    // How to save a !PARENT line in the console. install saves it with parentId -1, and parentProblems checks the line.
    if (p.code === 'restricted-syntax' && p.level === 'warning') continue;
    problems.push({ level: p.level === 'inferred' ? 'info' : p.level, code: `lint:${p.code}`, parser: p.parser || null, line: p.line || null, message: `${p.parser ? `${p.parser}${p.line ? ` line ${p.line}` : ''}: ` : ''}${p.message}` });
  }
  const results = lint.results?.length === folder.samples.length ? lint.results : emulate(folder);
  problems.push(...sampleDirectiveProblems(folder));
  problems.push(...confirmProblems(folder, results));
  problems.push(...cefCutProblems(folder, results));
  let expected = null;
  if (Array.isArray(folder.expected)) {
    const diffs = compareExpected(results, folder.expected);
    expected = { matches: diffs.length === 0, differences: diffs.length };
    for (const d of diffs.slice(0, 50)) problems.push({ level: 'error', code: 'expected', message: `expected.json: ${d.replace(/ gives .*$| has .*$/, ' differs')}` });
  }
  const lines = results.map((r) => {
    const schema = firstSchema(r.schema);
    const s = r.normalized ? recordSummary(r.normalized, schema) : { fields: [], enums: {} };
    return { line: r.line, parser: lastParser(r.extractor_path), path: r.extractor_path, schema, error: r.error ? true : undefined, fields: s.fields, enums: s.enums };
  });
  const errors = problems.filter((p) => p.level === 'error').length;
  const warnings = problems.filter((p) => p.level === 'warning').length;
  const bySchema = {};
  for (const l of lines) bySchema[l.schema] = (bySchema[l.schema] || 0) + 1;
  return { ok: errors === 0 && (!strict || warnings === 0), errors, warnings, problems, lines, summary: { lines: lines.length, bySchema, errorLines: lines.filter((l) => l.error).length }, expected, results };
}

// ---------------------------------------------------------------- the parser API (undocumented)

const P_FIELDS = 'id name parentId disabled overrideGlobal code';

export async function listParsers(client) {
  const { data } = await client.request('query { allParsers { id name parentId disabled overrideGlobal } }', {}, { operation: 'allParsers' });
  if (!Array.isArray(data.allParsers)) throw new SfsError('allParsers answered without a list.', { code: 'bad_response' });
  return data.allParsers;
}

/** One parser by ID. A deleted parser reads as an error, the same as a failed read, so this throws then. */
export async function getParser(client, id) {
  const { data } = await client.request(`query($f: ParserFilterInput!) { parser(filter: $f) { ${P_FIELDS} } }`, { f: { id: Number(id) } }, { operation: 'parser' });
  return data.parser ?? null;
}

/** A parser by ID from the list of every parser: null only when a list read without error lacks it. */
export async function findParser(client, id) {
  const all = await listParsers(client);
  return all.find((p) => Number(p.id) === Number(id)) ?? null;
}

export async function parserSchemas(client) {
  const { data } = await client.request('query { parserSchemas }', {}, { operation: 'parserSchemas' });
  return data.parserSchemas || [];
}

export async function validateParser(client, { code, parentId = 0, name }) {
  const { data } = await client.request('query($u: UnvalidatedParserInput!) { validateParser(unvalidatedParser: $u) { ok message } }', { u: { code, parentId, ...(name ? { name } : {}) } }, { operation: 'validateParser' });
  return data.validateParser;
}

/** Runs the tenant's engine on lines. Saves nothing. With no parser, only the tenant's own parsers run. */
export async function sampleParser(client, lines, parser = null) {
  const { data } = await client.request(
    'query($m: [String!]!, $p: UnvalidatedParserInput) { sampleParser(messages: $m, parser: $p) { message results { schema extractors errors fields } } }',
    { m: lines, p: parser ? { code: parser.code, parentId: parser.parentId ?? 0, name: parser.name } : null },
    { operation: 'sampleParser', timeoutMs: 120_000 },
  );
  return data.sampleParser || [];
}

export async function createParser(client, input) {
  const { data } = await client.request(`mutation($p: ParserInput!) { createParser(parser: $p) { ${P_FIELDS} } }`, { p: input }, { operation: 'createParser' });
  return data.createParser;
}

export async function updateParser(client, id, update) {
  const { data } = await client.request(`mutation($id: Int!, $u: UpdatedParserInput!) { updateParser(id: $id, updatedParser: $u) { ${P_FIELDS} } }`, { id: Number(id), u: update }, { operation: 'updateParser' });
  return data.updateParser;
}

export async function deleteParser(client, id) {
  const { data } = await client.request('mutation($id: Int!) { deleteParser(id: $id) { id name } }', { id: Number(id) }, { operation: 'deleteParser' });
  return data.deleteParser;
}

/** Reads a parser until it matches, since reads lag writes. A read that errors counts as not yet. */
export async function readParserUntil(client, id, ok) {
  return pollUntil(async () => {
    try {
      const p = await getParser(client, id);
      return p && ok(p) ? p : null;
    } catch {
      return null;
    }
  });
}

/**
 * Disable (if on), delete, and wait for a clean parser list to lack it. Only list reads are used:
 * reading a parser by ID can answer "Internal server error" whether it is there or not.
 */
export async function removeParser(client, id) {
  const listed = async () => {
    try {
      return { ok: true, parser: await findParser(client, id) };
    } catch {
      return { ok: false, parser: null };
    }
  };
  const first = await pollUntil(async () => {
    const r = await listed();
    return r.ok ? r : null;
  });
  if (!first.ok) throw new SfsError(`The parser list could not be read, so parser ${id} was left as it is.`, { code: 'read_failed' });
  if (!first.value.parser) return { ok: true, waitedMs: 0, already: true };
  if (!first.value.parser.disabled) {
    await updateParser(client, id, { disabled: true });
    const off = await pollUntil(async () => (await listed()).parser?.disabled === true);
    if (!off.ok) throw new SfsError(`Parser ${id} did not read back disabled, so it was not deleted.`, { code: 'readback_failed' });
  }
  await deleteParser(client, id);
  return pollUntil(async () => {
    const r = await listed();
    return r.ok && r.parser === null;
  });
}

export function installedName(name, { asIs = false, prefix = 'ZZTest_' } = {}) {
  const out = asIs ? name : `${prefix}${name}`;
  if (/claude/i.test(out)) throw new UsageError('Keep assistant names out of tenant object names.');
  return out;
}

export function apiFormat(meta) {
  return API_FORMATS[String(meta?.format || '').toLowerCase()] || 'UNSTRUCTURED';
}

// ---------------------------------------------------------------- tenant check

/**
 * The unsaved scripts tenant-check runs: standalone parsers, parents and children of a built-in as
 * they are, and each child of a parent in this folder flattened with it.
 */
export function testScripts(folder) {
  const out = [];
  for (const p of folder.parsers) {
    const under = builtInParent(folder, p);
    if (p.role === 'child' && !under) {
      const parent = folder.parsers.find((x) => x.name === p.parent);
      const confirm = folder.testConfirms?.[p.name];
      if (!parent) continue;
      out.push({ name: p.name, code: confirm ? flattenChild(parent.text, p.text, confirm) : null, flattened: true, parent: parent.name, missingConfirm: !confirm });
    } else {
      out.push({ name: p.name, code: p.text, flattened: false, ...(under ? { under } : {}) });
    }
  }
  return out;
}

const chunk = (arr, n) => Array.from({ length: Math.ceil(arr.length / n) }, (_, i) => arr.slice(i * n, i * n + n));
const parserPath = (extractors) => String(extractors || '').split(/\s*->\s*/).filter((n) => n && n !== 'Master');

/** Line numbers as text: "1 to 4, 7". */
export function lineRanges(lines) {
  const out = [];
  for (const n of [...new Set(lines)].sort((a, b) => a - b)) {
    const last = out[out.length - 1];
    if (last && n === last[1] + 1) last[1] = n;
    else out.push([n, n]);
  }
  return out.map(([a, b]) => (a === b ? `${a}` : b === a + 1 ? `${a}, ${b}` : `${a} to ${b}`)).join(', ');
}

/**
 * Which of the tenant's own parsers read each line: sampleParser with no parser of ours. paths
 * holds each line's distinct [{path, schema}], with path the parser names after Master.
 */
export async function builtInClaims(client, lines, { runs = CLAIM_RUNS } = {}) {
  const paths = lines.map(() => new Map());
  for (let run = 0; run < runs; run++) {
    for (const [ci, part] of chunk(lines, 50).entries()) {
      const res = await sampleParser(client, part, null);
      res.forEach((r, i) => {
        for (const x of r.results || []) {
          const at = parserPath(x.extractors);
          if (at.length) paths[ci * 50 + i].set(at.join(' > '), { path: at, schema: firstSchema(x.schema) });
        }
      });
    }
  }
  const byParser = {};
  for (const m of paths) for (const n of new Set([...m.values()].map((c) => c.path[c.path.length - 1]))) byParser[n] = (byParser[n] || 0) + 1;
  return { lines: paths.filter((m) => m.size).length, byParser, paths: paths.map((m) => [...m.values()]) };
}

/** Library entries (from a local clone) whose parsers claim any of the lines in the emulator. */
export function libraryClaims(libraryDir, lines) {
  const base = path.join(libraryDir, 'parsers');
  if (!fs.existsSync(base)) throw new UsageError(`${libraryDir} has no parsers folder. Give a clone of the library.`);
  const out = [];
  for (const v of fs.readdirSync(base, { withFileTypes: true }).filter((d) => d.isDirectory())) {
    for (const p of fs.readdirSync(path.join(base, v.name), { withFileTypes: true }).filter((d) => d.isDirectory())) {
      let entry;
      try {
        entry = loadParserFolder(path.join(base, v.name, p.name));
      } catch {
        continue;
      }
      const res = emulate(entry, lines);
      const taken = res.filter((r) => r.extractor_path).length;
      if (taken) out.push({ entry: `parsers/${v.name}/${p.name}`, lines: taken });
    }
  }
  return out.sort((a, b) => b.lines - a.lines);
}

/** Runs lines through one unsaved script: for each, the engine's record and the parser that took it (null for none). */
async function runLines(client, script, lines) {
  const out = [];
  for (const part of chunk(lines, 50)) {
    const res = await sampleParser(client, part, { code: script.code, parentId: 0, name: script.name });
    part.forEach((_, k) => {
      const rec = engineRecord((res[k]?.results || [])[0]);
      const at = rec.path.filter((n) => n !== 'Master');
      const parser = at[at.length - 1] ?? null;
      out.push({ ...rec, parser, took: parser === script.name });
    });
  }
  return out;
}

/** For the report: who competes, and what to do about it. */
function competesMessage({ script, under, rival, lines, custom, allowed }) {
  const where = `line${lines.length > 1 ? 's' : ''} ${lineRanges(lines)}`;
  const why = `${rival} reads ${where} on its own, so it competes with ${script} for them. Sophos Fusion tries the parser it used last first, so once ${rival} takes a line it keeps taking every line it matches.`;
  if (allowed) return `${why} Allowed with --allow-competing, so expect some of these lines to go to ${rival}.`;
  if (custom) return `${why} ${rival} is a custom parser on this tenant, not a built-in one. Ask the person which of the two should read these lines, and turn the other off.`;
  return `${why} Build ${script} under ${rival}${under ? `, not under ${under}: a parser beside it still loses` : ''}. Set "role": "child" and "parent": "${rival}" in meta.json, and add !PARENT=${rival} to the script, or run scaffold --under ${rival}.`;
}

/**
 * The mixed test: a line only the built-in reads goes in just before each of ours, in one call, the
 * order that makes the engine try the built-in first. Ours must be taken every time.
 * pairs: [{line, script, builtIn}], neighbors: lines. Neighbor lines never reach the report.
 */
async function mixedTest(client, folder, { pairs, scripts, neighbors, runs, problems, allowed, own }) {
  const builtIns = [...new Set(pairs.map((p) => p.builtIn))];
  if (!builtIns.length) return { needed: false, ran: false };
  const notRun = (names, why) => problems.push({ level: 'warning', code: 'mixed-not-run', message: `The mixed test was not run for ${names.join(', ')}: ${why} Lines in real traffic come mixed, and a line the built-in took just before can change who gets yours. Give --neighbors a file of lines it reads that aren't from your source (testing.md, "The mixed test").` });
  if (!neighbors) {
    notRun(builtIns, 'no --neighbors file.');
    return { needed: true, ran: false, builtIns };
  }
  // A neighbor our own parsers read is one of our lines, so it can't stand for the built-in's.
  const units = parserUnits(folder).map((u) => emulate({ ...folder, parsers: u.parsers }, neighbors));
  const others = neighbors.filter((_, i) => !units.some((r) => r[i].extractor_path));
  const ours = neighbors.length - others.length;
  others.length = Math.min(others.length, MAX_NEIGHBORS);
  const claims = others.length ? await builtInClaims(client, others) : { paths: [] };
  const readBy = (name) => others.filter((_, i) => claims.paths[i].some((c) => c.path.includes(name)));
  const out = { needed: true, ran: false, runs, neighbors: { given: neighbors.length, ours, used: others.length, usable: {} }, results: [] };
  for (const builtIn of builtIns) {
    const near = readBy(builtIn);
    out.neighbors.usable[builtIn] = near.length;
    if (!near.length) {
      notRun([builtIn], `none of the ${neighbors.length} neighbor lines is a line ${builtIn} reads and yours don't.`);
      continue;
    }
    out.ran = true;
    for (const name of new Set(pairs.filter((p) => p.builtIn === builtIn).map((p) => p.script))) {
      const script = scripts.find((s) => s.name === name);
      const lines = [...new Set(pairs.filter((p) => p.builtIn === builtIn && p.script === name).map((p) => p.line))];
      const taken = new Map(lines.map((l) => [l, 0]));
      let wide = false;
      for (let run = 0; run < runs; run++) {
        // 25 pairs a call, so a pair never splits over two calls.
        for (const [ci, part] of chunk(lines, 25).entries()) {
          const got = await runLines(client, script, part.flatMap((l, k) => [near[(ci * 25 + k + run) % near.length], folder.samples[l - 1]]));
          part.forEach((l, k) => {
            if (got[2 * k].took) wide = true;
            if (got[2 * k + 1].took || own.has(got[2 * k + 1].parser)) taken.set(l, taken.get(l) + 1);
          });
        }
      }
      const lost = lines.filter((l) => taken.get(l) < runs);
      const total = [...taken.values()].reduce((a, b) => a + b, 0);
      out.results.push({ builtIn, parser: name, lines: lines.length, taken: total, of: lines.length * runs, lost });
      const level = allowed.has(builtIn) ? 'warning' : 'error';
      if (lost.length) problems.push({ level, code: 'mixed', parser: name, message: `Right after a line ${builtIn} reads, ${name} took ${total} of ${lines.length * runs} (line${lost.length > 1 ? 's' : ''} ${lineRanges(lost)} lost at least once in ${runs} runs).` });
      if (wide) problems.push({ level: 'error', code: 'mixed-wide', parser: name, message: `${name} took a neighbor line in the engine that it doesn't take in the emulator. Its confirm string may take ${builtIn}'s other lines too.` });
    }
  }
  return out;
}

/**
 * The read-only tenant check. Returns the full report; the caller prints it. retries: how many more
 * times a line runs when no parser took it, or an installed copy of this folder's own parsers did.
 * allowCompeting: parsers the person has agreed may take some of these lines. neighbors: lines for the mixed test.
 */
export async function tenantCheck(client, folder, { retries = 3, library = null, neighbors = null, mixedRuns = 5, allowCompeting = [] } = {}) {
  const problems = [];
  const allowed = new Set(allowCompeting);
  const own = new Set(folder.parsers.flatMap((p) => [p.name, `ZZTest_${p.name}`]));
  const offline = checkFolder(folder);
  if (offline.errors) problems.push({ level: 'error', code: 'offline', message: `The offline check has ${offline.errors} errors. Fix them first (parser.mjs check).` });

  // Schemas the tenant takes
  const tenantSchemas = await parserSchemas(client);
  for (const p of folder.parsers) if (!tenantSchemas.includes(p.schema)) problems.push({ level: 'error', code: 'schema', parser: p.name, message: `The tenant doesn't list ${p.schema} (parserSchemas), so ${p.name} can't be saved.` });
  const newOnTenant = tenantSchemas.filter((s) => !SCHEMA_IDS.includes(s));
  for (const s of newOnTenant) problems.push({ level: 'warning', code: 'schema-data', message: `The tenant has schema ${s}, which the vendored schema data lacks. Checks on its fields are skipped.` });

  // Parsers already there
  const existing = await listParsers(client);
  const clashes = folder.parsers.flatMap((p) => existing.filter((x) => x.name === p.name || x.name === `ZZTest_${p.name}`).map((x) => ({ parser: p.name, existing: x.name, id: x.id, disabled: x.disabled })));

  // Syntax in the real engine. It also names a !PARENT that isn't a parser on this tenant.
  const scripts = testScripts(folder);
  const validate = [];
  for (const s of scripts) {
    const text = folder.parsers.find((p) => p.name === s.name).text;
    const alone = await validateParser(client, { code: text, parentId: 0, name: s.name });
    validate.push({ script: s.name, flattened: false, ok: alone.ok, message: alone.ok ? null : alone.message });
    if (s.flattened && s.code) {
      const flat = await validateParser(client, { code: s.code, parentId: 0, name: s.name });
      validate.push({ script: s.name, flattened: true, ok: flat.ok, message: flat.ok ? null : flat.message });
    }
  }
  for (const v of validate.filter((x) => !x.ok)) problems.push({ level: 'error', code: 'validate', parser: v.script, message: `validateParser refused ${v.script}${v.flattened ? ' (flattened with its parent)' : ''}: ${String(v.message).slice(0, 400)}` });
  const refused = new Set(validate.filter((x) => !x.ok).map((x) => x.script));

  // The tenant's own parsers that read each line. This folder's installed copies don't count.
  const builtIn = await builtInClaims(client, folder.samples);
  const copies = Object.keys(builtIn.byParser).filter((n) => own.has(n));
  const taken = builtIn.paths.filter((claims) => claims.some((c) => own.has(c.path[c.path.length - 1]))).length;
  if (copies.length) problems.push({ level: 'warning', code: 'builtin-claim', message: `This folder's own installed parsers (${copies.join(', ')}) already take ${taken} of ${folder.samples.length} lines, and they compete with the test runs. For a clean tenant check, disable them first.` });
  const readers = builtIn.paths.map((claims) => {
    const out = new Map();
    for (const c of claims) {
      const last = c.path.filter((n) => !own.has(n)).pop();
      if (last) out.set(last, c.path.some((n) => own.has(n)) ? null : c.schema);
    }
    return out;
  });
  const libraryHits = library ? libraryClaims(library, folder.samples) : null;
  if (libraryHits?.length) problems.push({ level: 'warning', code: 'library-claim', message: `Library entries claim these lines in the emulator: ${libraryHits.map((h) => `${h.entry} (${h.lines})`).join(', ')}. One may already do the job.` });
  for (const s of scripts.filter((x) => x.missingConfirm)) problems.push({ level: 'error', code: 'test-confirm', parser: s.name, message: `${s.name} has no PATTERN in test-confirms.json, so its lines can't run in the tenant's engine.` });

  // The parser that should take each line. A line a built-in reads must go to one of ours under that
  // built-in. A line none reads must go to one of ours that isn't under a built-in.
  const units = parserUnits(folder).map((u) => ({ ...u, results: emulate({ ...folder, parsers: u.parsers }) }));
  const routes = [];
  const idle = [];
  folder.samples.forEach((_, i) => {
    const takers = units.filter((u) => u.results[i].extractor_path).map((u) => ({ i, script: lastParser(u.results[i].extractor_path), under: u.under, result: u.results[i], rivals: [] }));
    if (!takers.length) {
      idle.push(i);
      return;
    }
    const free = takers.find((t) => !t.under) || takers[0];
    const names = [...readers[i].keys()];
    const covered = takers.filter((t) => t.under && names.includes(t.under));
    const rivals = names.filter((n) => !covered.some((t) => t.under === n));
    routes.push(...covered.filter((t) => t !== free || !rivals.length));
    if (rivals.length || !names.length) routes.push({ ...free, rivals });
  });

  const emulatorNowUsec = Date.parse(folder.meta.reference_time || '') * 1000 || null;
  const lines = [];
  for (const name of new Set(routes.map((r) => r.script))) {
    const s = scripts.find((x) => x.name === name);
    const mine = routes.filter((r) => r.script === name);
    if (!s?.code || refused.has(name)) {
      for (const r of mine) lines.push({ line: r.i + 1, expectedParser: name, expectedSchema: firstSchema(r.result.schema), engineParser: null, engineSchema: null, differences: [], skipped: s?.code ? 'validateParser refused the script' : 'no test confirm' });
      continue;
    }
    const got = await runLines(client, s, mine.map((r) => folder.samples[r.i]));
    for (const [k, r] of mine.entries()) {
      let g = got[k];
      let attempts = 1;
      // A parser that isn't ours and took the line reads it on its own, so running the line again
      // would only toss the coin again. An installed copy of this folder's own parser is no rival.
      const rival = () => (!g.took && g.parser && !own.has(g.parser) && g.parser !== r.under ? g.parser : null);
      const note = () => {
        const n = rival();
        if (n && !r.rivals.includes(n)) r.rivals.push(n);
        return n;
      };
      while (!g.took && attempts <= retries) {
        const n = note();
        // A built-in above ours that kept the line, or never read it, does the same every time.
        if ((r.under && (!g.parser || g.parser === r.under)) || (n && !allowed.has(n))) break;
        [g] = await runLines(client, s, [folder.samples[r.i]]);
        attempts++;
      }
      note();
      const expectedSchema = firstSchema(r.result.schema);
      const engineSchema = g.took ? g.schema : GENERIC;
      const ingestUsec = Number(g.record?.ingest_time_usec) || null;
      lines.push({
        line: r.i + 1,
        expectedParser: name,
        ...(r.under ? { under: r.under } : {}),
        expectedSchema,
        engineParser: g.parser,
        engineSchema,
        routeOk: g.took && engineSchema === expectedSchema && !g.errors?.length && r.rivals.every((n) => allowed.has(n)),
        ...(r.rivals.length ? { competing: r.rivals } : {}),
        attempts,
        engineErrors: g.errors?.length ? g.errors.length : 0,
        differences: g.took ? compareRecords(r.result.normalized, g.record, expectedSchema, { emulatorNowUsec, engineIngestUsec: ingestUsec }) : [],
      });
    }
  }
  // Lines none of ours take in the emulator run through every top-level script, and must stay with none of them.
  if (idle.length) {
    const runs = scripts.filter((x) => !x.flattened && x.code && !refused.has(x.name));
    const got = new Map();
    for (const run of runs) (await runLines(client, run, idle.map((i) => folder.samples[i]))).forEach((g, k) => { if (!got.has(idle[k]) || g.took) got.set(idle[k], g); });
    for (const i of idle) {
      const g = got.get(i);
      lines.push({ line: i + 1, expectedParser: null, expectedSchema: '(stays generic)', engineParser: g?.parser ?? null, engineSchema: g?.took ? g.schema : '(stays generic)', routeOk: !g?.took, attempts: g ? 1 : 0, engineErrors: g?.errors?.length ? g.errors.length : 0, differences: [] });
    }
  }
  lines.sort((a, b) => a.line - b.line);

  // Parsers that compete, one problem for each pair
  const competing = [];
  for (const r of routes) {
    for (const rival of r.rivals) {
      const hit = competing.find((c) => c.parser === r.script && c.competitor === rival);
      if (hit) hit.lines.push(r.i + 1);
      else competing.push({ parser: r.script, under: r.under, competitor: rival, lines: [r.i + 1], allowed: allowed.has(rival) });
    }
  }
  for (const c of competing) problems.push({ level: c.allowed ? 'warning' : 'error', code: 'competes', parser: c.parser, message: competesMessage({ script: c.parser, under: c.under, rival: c.competitor, lines: c.lines, custom: existing.some((x) => x.name === c.competitor), allowed: c.allowed }) });
  for (const n of allowed) if (!competing.some((c) => c.competitor === n)) problems.push({ level: 'warning', code: 'allow-unused', message: `--allow-competing ${n}: ${n} competes for none of these lines, so the flag does nothing.` });
  for (const l of lines.filter((x) => x.routeOk === false && !x.competing?.some((n) => !allowed.has(n)))) {
    const unseen = l.under && !readers[l.line - 1].has(l.under) ? ` ${l.expectedParser} sits under ${l.under}, which doesn't read this line, so it never sees it.` : '';
    problems.push({ level: 'error', code: 'route', line: l.line, message: `Line ${l.line}: the emulator gives it to ${l.expectedParser || 'no parser'} in ${l.expectedSchema}; the engine gave it to ${l.engineParser || 'no parser'} in ${l.engineSchema}${l.engineErrors ? ` with ${l.engineErrors} engine errors` : ''}.${unseen}` });
  }

  // Lines that move from a built-in to ours, and what the built-in makes of them today
  const moves = [];
  for (const r of routes.filter((x) => x.under && readers[x.i].has(x.under))) {
    const writes = readers[r.i].get(r.under);
    const schema = writes && SCHEMA_IDS.includes(writes) && writes !== GENERIC ? writes : null;
    const hit = moves.find((m) => m.from === r.under && m.to === r.script && m.schemaToday === schema);
    if (hit) hit.lines.push(r.i + 1);
    else moves.push({ from: r.under, to: r.script, schemaToday: schema, lines: [r.i + 1] });
  }
  for (const m of moves.filter((x) => x.schemaToday)) problems.push({ level: 'warning', code: 'builtin-claim', message: `${m.from} already writes line${m.lines.length > 1 ? 's' : ''} ${lineRanges(m.lines)} to ${m.schemaToday}. ${m.to} would replace those records. Ask the person whether they want that before going on.` });

  const pairs = routes.filter((r) => scripts.some((s) => s.name === r.script && s.code) && !refused.has(r.script)).flatMap((r) => (r.rivals.length ? r.rivals : r.under && readers[r.i].has(r.under) ? [r.under] : []).map((n) => ({ line: r.i + 1, script: r.script, builtIn: n })));
  const mixed = await mixedTest(client, folder, { pairs, scripts, neighbors, runs: mixedRuns, problems, allowed, own });

  const differences = {};
  const setByBuiltIn = {};
  for (const l of lines) for (const d of l.differences || []) {
    // A field only the engine has, on a parser under a built-in, is one the built-in set.
    const into = l.under && d.kind === 'engineOnly' ? setByBuiltIn : differences;
    const k = into === setByBuiltIn ? d.path : `${d.path} (${d.kind})`;
    into[k] = (into[k] || 0) + 1;
  }
  const errors = problems.filter((p) => p.level === 'error').length;
  return {
    ok: errors === 0,
    errors,
    warnings: problems.filter((p) => p.level === 'warning').length,
    problems,
    schemas: { tenant: tenantSchemas.length, missingFromVendoredData: newOnTenant },
    existingParsers: existing.length,
    clashes,
    validate,
    builtIn: { lines: builtIn.lines, byParser: builtIn.byParser },
    competing: competing.map(({ under, ...c }) => c),
    allowedCompeting: competing.filter((c) => c.allowed).map((c) => c.competitor).filter((n, i, a) => a.indexOf(n) === i),
    moves,
    mixed,
    library: libraryHits,
    lines,
    differences,
    setByBuiltIn,
  };
}

// ---------------------------------------------------------------- pass records

export function checksPath(env = process.env) {
  return path.join(stateDir(env), 'checks.json');
}

export function readChecks(env = process.env) {
  const file = checksPath(env);
  if (!fs.existsSync(file)) return { parsers: [], rules: [] };
  try {
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    return { parsers: Array.isArray(d.parsers) ? d.parsers : [], rules: Array.isArray(d.rules) ? d.rules : [] };
  } catch {
    return { parsers: [], rules: [] };
  }
}

/** Adds a pass record under kind ("parsers" or "rules"), keeping the newest 100. */
export function savePass(kind, rec, env = process.env) {
  withLock(env, () => {
    const d = readChecks(env);
    d[kind] = [...d[kind], { ...rec, at: rec.at || new Date().toISOString() }].slice(-100);
    const file = checksPath(env);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, `${JSON.stringify(d, null, 2)}\n`, { mode: 0o600 });
  });
}

/** The newest passing tenant check for this tenant that ran this exact code, within maxAgeMs. */
export function findParserPass(tenantId, codeSha, { env = process.env, now = Date.now(), maxAgeMs = PASS_MAX_AGE_MS } = {}) {
  return readChecks(env).parsers
    .filter((r) => r.tenantId === tenantId && Object.values(r.scripts || {}).includes(codeSha) && now - Date.parse(r.at) <= maxAgeMs)
    .pop() ?? null;
}

// A stand-in for the tenant's engine, for tests of tenant-check: sampleParser's answers for one parser,
// and an engine with built-in parsers that tries the parser it used last first.

import * as P from '../../lib/parsers.mjs';
import { compileGo, enumNumbers, schemaInfo, typeKind } from '../../lib/xsl.mjs';
import { fakeClient } from './fake-client.mjs';

/** A fake tenant engine: the vendored emulator, with enum names turned back into numbers as sampleParser answers. */
export function engineAnswer(code, name, lines, { tweak = null, now = '2026-11-22T00:00:00Z' } = {}) {
  const res = P.emulate({ meta: {}, parsers: [{ name, role: 'standalone', text: code, schema: 'x' }] }, lines, { now });
  return res.map((r) => {
    if (!r.extractor_path) return { message: r.sample, results: [{ schema: '(None)', extractors: 'Master', errors: null, fields: [], variables: [] }] };
    const schema = P.firstSchema(r.schema);
    const defs = schemaInfo(schema)?.fields || [];
    const rec = { ...(r.normalized || {}), ...(tweak ? tweak(r) : {}) };
    const fields = Object.entries(rec).map(([k, v]) => {
      const def = defs.find((d) => d.name === k);
      if (def && typeKind(def.type) === 'enum' && typeof v === 'string') {
        const num = Object.entries(enumNumbers(def.type)).find(([, n]) => n === v)?.[0];
        return { destination: k, value: num === undefined ? v : Number(num) };
      }
      return { destination: k, value: v };
    });
    fields.push({ destination: 'tenant_id', value: '1' }, { destination: 'ingest_time_usec', value: 1795309441000000 });
    return { message: r.sample, results: [{ schema, extractors: `Master -> ${r.extractor_path.split(' > ').pop()}`, errors: null, fields, variables: [] }] };
  });
}

const INGEST = new Date(1795309441000).toISOString();
const NONE = { schema: '(None)', extractors: 'Master', errors: null, fields: [], variables: [] };
const confirmOf = (code) => compileGo(/^!CONFIRMSTRING=(.*)$/m.exec(code)[1]);

/**
 * An engine with built-in parsers. builtIns: [{ name, under, test, schema, sets }], where test is a
 * regex for the lines it reads, under is its parent, and sets is fields it leaves on the record.
 * Within one call, the parser used last goes first among those that match a line. Before that,
 * first ('ours' or 'theirs') says who wins, so a test can make every coin toss go one way.
 */
export function fakeEngine({ builtIns = [], custom = [], first = 'ours', schemas = ['scwx.generic', 'scwx.auth', 'scwx.netflow'] } = {}) {
  const run = ({ m: lines, p }) => {
    const ours = p ? { name: p.name, under: P.parentLine(p.code), re: confirmOf(p.code) } : null;
    const lastAt = new Map();
    return lines.map((line) => {
      const path = [];
      for (let at = null; ; ) {
        const theirs = builtIns.filter((b) => (b.under || null) === at && b.test.test(line)).map((b) => b.name);
        const mine = ours && ours.under === at && ours.re.test(line) ? [ours.name] : [];
        const all = first === 'ours' ? [...mine, ...theirs] : [...theirs, ...mine];
        if (!all.length) break;
        const pick = all.includes(lastAt.get(at)) ? lastAt.get(at) : all[0];
        lastAt.set(at, pick);
        path.push(pick);
        if (pick === ours?.name) break;
        at = pick;
      }
      if (!path.length) return { message: line, results: [NONE] };
      const last = path[path.length - 1];
      const extractors = ['Master', ...path].join(' -> ');
      const sets = Object.entries(Object.assign({}, ...path.map((n) => builtIns.find((b) => b.name === n)?.sets || {}))).map(([destination, value]) => ({ destination, value }));
      if (last !== ours?.name) return { message: line, results: [{ ...NONE, schema: builtIns.find((b) => b.name === last).schema || '(None)', extractors, fields: sets }] };
      const [own] = engineAnswer(p.code, p.name, [line], { now: INGEST });
      const [res] = own.results;
      return { message: line, results: [{ ...res, extractors, fields: [...sets.filter((s) => !res.fields.some((f) => f.destination === s.destination)), ...res.fields] }] };
    });
  };
  const known = new Set(builtIns.map((b) => b.name));
  return fakeClient({
    parserSchemas: () => schemas,
    allParsers: () => custom,
    validateParser: ({ u }) => {
      const under = P.parentLine(u.code);
      return under && !known.has(under) ? { ok: false, message: `parent ${under} not found` } : { ok: true, message: '' };
    },
    sampleParser: run,
  });
}

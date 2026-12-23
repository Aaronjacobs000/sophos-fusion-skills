// Drafts for scaffold --under <built-in>: the generator's parsers, moved under a parser built into
// Sophos Fusion. The built-in stays the parent, so each draft carries the whole reading of its
// lines and its own PATTERN confirm. A pattern is kept only when it picks exactly the lines the
// generator meant for that parser. Without one the confirm stays empty, which check refuses.

import { SfsError } from './errors.mjs';
import { emulate, flattenChild, lastParser } from './parsers.mjs';
import { compileGo, expectedFrom, fieldsByParser } from './xsl.mjs';

const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const quoted = (v) => `"?${esc(v)}"?`;
/** The last key of a JSONPath such as $.a.b or $['a.b'], or null when it ends in a list position. */
const lastKey = (jsonPath) => {
  const m = /(?:\.([^.[\]']+)|\['([^']+)'\])$/.exec(jsonPath);
  return m ? m[1] ?? m[2] : null;
};

/** Patterns that each match one thing about the source: its own confirm, or the JSON keys an EXPRESSION confirm names. */
function sourceParts(confirm, splitKey) {
  if (confirm.kind !== 'EXPRESSION') return confirm.text ? [confirm.text] : [];
  return [...String(confirm.text).matchAll(/"(\$[^"]+)"/g)].map((m) => lastKey(m[1])).filter((k) => k && k !== splitKey).map((k) => `"${esc(k)}"\\s*:`);
}

/** Patterns for one event type: its key and value where the line has them. [=] because Fusion won't save *=. */
function valueParts(plan, value) {
  const { split, format, confirm, extract } = plan;
  const source = confirm?.kind === 'PATTERN' ? confirm.text : '';
  if (format === 'json') {
    const key = lastKey(split.path || `$.${split.key}`);
    const end = `\\s*${quoted(value)}\\s*[,}]`;
    return { part: key && `"${esc(key)}"\\s*:${end}`, whole: source ? [`${source}${end}`] : [] };
  }
  if (format === 'cef' && split.index !== undefined && split.index !== null) return { part: null, whole: source ? [`${source}(?:[^|]*\\|)*${esc(value)}\\|`] : [] };
  if (format === 'cef' || format === 'leef') return { part: `\\b${esc(split.key)}[=]${esc(value)}(?:\\s+[A-Za-z_][A-Za-z0-9_.-]*[=]|\\s*$)`, whole: [] };
  if (format === 'kv') {
    const sep = !extract?.sep || extract.sep === '=' ? '[=]' : esc(extract.sep);
    const end = `\\s*${quoted(value)}(?:\\W|$)`;
    // The source's confirm can end at the split key, as in "acme: type" or "acme: type=".
    return { part: `\\b${esc(split.key)}\\s*${sep}${end}`, whole: source ? [`${source}${end}`, `${source}\\s*${sep}${end}`] : [] };
  }
  return { part: null, whole: [] };
}

function picks(pattern, lines) {
  try {
    const re = compileGo(pattern);
    return lines.flatMap((l, i) => (re.test(l) ? [i] : [])).join();
  } catch {
    return null;
  }
}

/** The parts joined in the order they come in a line, or null when one is missing or two overlap. */
function inOrder(parts, line) {
  const at = parts.map((p) => {
    const m = compileGo(p).exec(line);
    return m ? { p, from: m.index, to: m.index + m[0].length } : null;
  });
  if (at.some((x) => !x)) return null;
  at.sort((a, b) => a.from - b.from);
  return at.every((x, k) => k === 0 || x.from >= at[k - 1].to) ? at.map((x) => x.p).join('.*') : null;
}

/** A PATTERN that names the source and picks exactly the wanted lines, or null. value: the event type, or null for every line. */
export function confirmPattern(plan, value, wanted, lines) {
  if (!wanted.length) return null;
  const { part, whole } = value === null ? { part: null, whole: [] } : valueParts(plan, value);
  const source = sourceParts(plan.confirm || {}, value === null || !plan.split ? null : lastKey(plan.split.path || `$.${plan.split.key}`));
  const tries = [];
  if (source.length && (value === null || part)) for (const i of wanted) tries.push(inOrder([...source, ...(part ? [part] : [])], lines[i]));
  // Text from the lines can put *= in a pattern, which Fusion won't save. It is never inside a character class here.
  return [...new Set([...tries, ...whole])].map((t) => t && t.replaceAll('*=', '*[=]')).find((t) => t && picks(t, lines) === wanted.join()) ?? null;
}

const COMMENT = /^# (Child of |Standalone parser for )|^# .* come from the parent\.$/;
const HEADER = /^# (Parser Studio|Emulator result|Source: |No !SAMPLE line: )/;
const PARENT_COMMENT = /^# (Parent: |Variables and \$ fields set here)/;

/** One draft's text: directives, the header comment, the parent's statements when there is one, then its own. */
function draftText(p, parent, builtIn, pattern) {
  const keep = p.text.split('\n').filter((l) => !COMMENT.test(l));
  const header = [...keep.filter((l) => HEADER.test(l)), `# Child of ${builtIn}, a parser built into Sophos Fusion, for the ${p.schema} schema.`];
  const own = keep.filter((l) => !HEADER.test(l)).join('\n');
  // The parent set eventType$ for its children's confirms. Only a schema that stores it still needs it.
  const typed = fieldsByParser(p.schema).has('eventType$') || own.split('\n').some((l) => !l.startsWith('!') && l.includes('eventType$'));
  const above = parent ? parent.text.split('\n').filter((l) => !HEADER.test(l) && !PARENT_COMMENT.test(l) && (typed || !l.startsWith('eventType$ = '))).join('\n') : '';
  const flat = flattenChild(above, own, pattern).split('\n');
  const body = flat.findIndex((l) => !l.startsWith('!'));
  // The generator leaves !SAMPLE out when Fusion would refuse every line the parser reads.
  const sample = keep.filter((l) => l.startsWith('!SAMPLE='));
  return `${[...sample, `!PARENT=${builtIn}`, ...flat.slice(0, body), '', ...header, ...flat.slice(body)].join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
}

/**
 * The generator's parsers as children of a built-in: { parsers, expected, open }. A parent and its
 * children become one parser for each child, with the parent's statements in each. expected is what
 * the generator's own parsers read, so check fails a confirm that picks other lines. open names the
 * parsers whose confirm is still empty. now: the folder's reference time.
 */
export function draftsUnder(builtIn, generated, plan, lines, { now } = {}) {
  const parent = generated.find((p) => p.role === 'parent') || null;
  const family = emulate({ parsers: generated, meta: {} }, lines, { now });
  const results = emulate({ parsers: [], meta: {} }, lines, { now });
  const parsers = [];
  const open = [];
  for (const p of generated.filter((x) => x !== parent)) {
    const wanted = family.flatMap((r, i) => (lastParser(r.extractor_path) === p.name ? [i] : []));
    const value = parent ? plan.units.find((u) => u.name === p.name)?.eventType ?? null : null;
    const pattern = confirmPattern(plan, value, wanted, lines);
    const name = p.name.replace('_STANDALONE_', '_CHILD_');
    const draft = (confirm) => ({ name, role: 'child', parent: builtIn, schema: p.schema, text: draftText(p, parent, builtIn, confirm) });
    // On its own lines, the draft must read what the generator's parsers read.
    const alone = emulate({ parsers: [draft('.')], meta: {} }, lines, { now });
    for (const i of wanted) {
      const [a, b] = [family[i], alone[i]].map((r) => JSON.stringify([r.schema, r.normalized, Boolean(r.error)]));
      if (a !== b) throw new SfsError(`${name} doesn't read line ${i + 1} the way the generator's parsers did, so nothing was written.`, { code: 'draft_differs' });
      results[i] = alone[i];
    }
    if (!pattern) open.push(name);
    parsers.push(draft(pattern ?? ''));
  }
  return { parsers, expected: expectedFrom(results), open };
}

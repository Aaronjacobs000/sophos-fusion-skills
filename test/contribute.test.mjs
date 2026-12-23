import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { contributeParser, copiedLines, lineValues } from '../lib/contribute.mjs';
import { addToWorkspace, maskText, sampleLines } from '../lib/samples.mjs';
import { unpackBundle, validateEntry } from '../lib/xsl.mjs';
import { setQuiet } from '../lib/log.mjs';
import { ROOT, runScript, tempDir } from './helpers/scenario.mjs';

setQuiet(true);

const EXAMPLE = path.join(ROOT, 'examples', 'parsers', 'opencanary');
const RAW = fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'parsers', 'acme-raw.log'), 'utf8');

describe('copied lines', () => {
  test('values come from JSON, key=value text, quoted strings and long numbers', () => {
    const v = lineValues('{"user": "alice", "port": 51515} src=192.0.2.4 msg="hello there" id=99 code 4625');
    for (const x of ['alice', '51515', '192.0.2.4', 'hello there', '4625']) assert.ok(v.has(x), x);
    assert.ok(!v.has('99'));
  });

  test('an equal line and a near copy are found; a line written fresh is not', () => {
    const masked = sampleLines(maskText(RAW).text);
    const local = new Set(masked);
    const near = masked[0].replace(/spt=\d+/, 'spt=60000');
    const fresh = fs.readFileSync(path.join(ROOT, 'test', 'fixtures', 'parsers', 'acme-synthetic.log'), 'utf8').trim();
    const r = copiedLines([masked[1], near, fresh], local);
    assert.deepEqual(r.map((x) => x.line), [1, 2]);
    assert.match(r[0].reason, /the same as/);
    assert.match(r[1].reason, /shares \d+ of its \d+ values/);
  });
});

describe('contributeParser', () => {
  test('refuses a masked line copied from a workspace, without printing it', () => {
    const state = tempDir();
    const ws = addToWorkspace(fs.readFileSync(path.join(EXAMPLE, 'samples.log'), 'utf8'), { env: { SOPHOS_FUSION_STATE_DIR: state } });
    const out = tempDir();
    const r = contributeParser(EXAMPLE, { samplesFile: ws.masked, out, env: { SOPHOS_FUSION_STATE_DIR: state } });
    assert.equal(r.ok, false);
    assert.ok(r.problems.every((p) => p.code === 'copied'));
    assert.equal(fs.readdirSync(out).length, 0, 'nothing is written');
  });

  test('the OpenCanary example passes, writes the entry outside any repo, and its bundle round-trips', () => {
    const out = tempDir();
    const r = contributeParser(EXAMPLE, { samplesFile: path.join(EXAMPLE, 'samples.log'), out, env: { SOPHOS_FUSION_STATE_DIR: tempDir() } });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.equal(r.folder, path.join(out, 'parsers', 'thinkst', 'opencanary'));
    assert.deepEqual(fs.readdirSync(r.folder).sort(), ['OPENCANARY_JSON_CHILD_THIRDPARTYALERT.parser.txt', 'OPENCANARY_JSON_PARENT.parser.txt', 'expected.json', 'meta.json', 'samples.log']);
    assert.equal(r.links.upload, 'https://github.com/Aaronjacobs000/sophos-xdr-siem-library/upload/main/parsers/thinkst/opencanary');
    const entry = unpackBundle(fs.readFileSync(r.bundleFile, 'utf8'));
    assert.equal(entry.id, 'thinkst/opencanary');
    assert.equal(entry.samples.length, 48);
    assert.equal(validateEntry({ ...entry, id: 'thinkst/opencanary' }).ok, true);
  });

  /** The OpenCanary example with an edit to its scripts, contributed with an edit to its synthetic lines. */
  const contribute = (editText, editSamples = (l) => l) => {
    const dir = tempDir();
    for (const f of fs.readdirSync(EXAMPLE)) {
      const text = fs.readFileSync(path.join(EXAMPLE, f), 'utf8');
      fs.writeFileSync(path.join(dir, f), f.endsWith('.parser.txt') ? editText(text) : text);
    }
    const synthetic = path.join(tempDir(), 'synthetic.log');
    fs.writeFileSync(synthetic, `${editSamples(sampleLines(fs.readFileSync(path.join(EXAMPLE, 'samples.log'), 'utf8'))).join('\n')}\n`);
    const r = contributeParser(dir, { samplesFile: synthetic, out: tempDir(), env: { SOPHOS_FUSION_STATE_DIR: tempDir() } });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    const read = (f) => fs.readFileSync(path.join(r.folder, f), 'utf8');
    const samples = sampleLines(read('samples.log'));
    const texts = Object.fromEntries(fs.readdirSync(r.folder).filter((f) => f.endsWith('.parser.txt')).map((f) => [f, read(f)]));
    assert.deepEqual(unpackBundle(fs.readFileSync(r.bundleFile, 'utf8')).texts, Object.fromEntries(Object.entries(texts).map(([f, t]) => [f.replace('.parser.txt', ''), t])), 'the bundle holds the same scripts');
    return { samples, texts, sampleLinesOf: Object.values(texts).map((t) => t.split('\n').filter((l) => /!\s*SAMPLE\s*=/.test(l)).map((l) => samples.indexOf(l.slice('!SAMPLE='.length)))) };
  };
  const original = Object.fromEntries(fs.readdirSync(EXAMPLE).filter((f) => f.endsWith('.parser.txt')).map((f) => [f, fs.readFileSync(path.join(EXAMPLE, f), 'utf8')]));

  test('every old !SAMPLE line and the test messages the console saved are gone from the entry', () => {
    const left = 'left over from a tenant';
    const r = contribute((t) => `${t.replace(/^(!SAMPLE=).*$/m, `$1${left} 1\n!SAMPLE=${left} 2`).replace(/^!SCHEMA=/m, `  ! SAMPLE = ${left} 3\n$&`)}\n*** Tests ***\n${left} 4\n`);
    assert.doesNotMatch(Object.values(r.texts).join('\n'), /left over|\*\*\* Tests/);
    assert.ok(r.sampleLinesOf.every((x) => x.length === 1 && x[0] !== -1), JSON.stringify(r.sampleLinesOf));
    const body = (t) => t.replace(/^!SAMPLE=.*\n/m, '').trimEnd();
    assert.deepEqual(Object.entries(r.texts).map(([f, t]) => [f, body(t)]), Object.entries(original).map(([f, t]) => [f, body(t)]), 'nothing else changes');
  });

  test("a synthetic line Fusion won't save in a parser is passed over, and with no other there is no !SAMPLE line", () => {
    const refused = (l) => l.replace(/\}$/, ',"zz_note":"a*=b"}');
    const some = contribute((t) => `# No !SAMPLE line: an old note\n${t.replace(/^!SAMPLE=.*\n/m, '')}`, (lines) => lines.map((l, i) => (i < 20 ? refused(l) : l)));
    assert.ok(some.samples[0].includes('*='));
    assert.ok(some.sampleLinesOf.every((x) => x.length === 1 && x[0] >= 20), JSON.stringify(some.sampleLinesOf));
    assert.doesNotMatch(Object.values(some.texts).join('\n'), /No !SAMPLE line/);
    const none = contribute((t) => t, (lines) => lines.map(refused));
    assert.deepEqual(none.sampleLinesOf, [[], []]);
  });

  test("the entry keeps the folder's reads, read_first and add_all, and the library's check still applies to them", () => {
    const withMeta = (edit) => {
      const dir = tempDir();
      for (const f of fs.readdirSync(EXAMPLE)) fs.copyFileSync(path.join(EXAMPLE, f), path.join(dir, f));
      const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
      edit(meta);
      fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify(meta));
      return contributeParser(dir, { samplesFile: path.join(dir, 'samples.log'), out: tempDir(), env: { SOPHOS_FUSION_STATE_DIR: tempDir() } });
    };
    const readFirst = { text: 'Skip these parsers if a built-in parser already reads your logs.' };
    const r = withMeta((m) => {
      m.parsers.find((p) => p.role === 'child').reads = 'OpenCanary sign-in and scan events';
      m.read_first = readFirst;
      m.add_all = true;
    });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    for (const meta of [JSON.parse(fs.readFileSync(path.join(r.folder, 'meta.json'), 'utf8')), unpackBundle(fs.readFileSync(r.bundleFile, 'utf8')).meta]) {
      assert.deepEqual(meta.parsers.map((p) => [p.role, p.reads]), [['parent', undefined], ['child', 'OpenCanary sign-in and scan events']]);
      assert.deepEqual(meta.read_first, readFirst);
      assert.equal(meta.add_all, true);
    }
    const bad = withMeta((m) => { m.parsers[0].reads = 'Ends with a period.'; });
    assert.equal(bad.ok, false);
    assert.ok(bad.problems.some((p) => p.code === 'meta' && /reads must say/.test(p.message)));
  });

  test('refuses an output folder inside a git work tree', () => {
    const r = runScript('skills/parsers/scripts/parser.mjs', ['contribute', EXAMPLE, '--samples', path.join(EXAMPLE, 'samples.log'), '--out', path.join(ROOT, 'test', '.tmp-contribute'), '--quiet']);
    assert.equal(r.status, 2);
    assert.match(r.json.error.message, /git work tree/);
    assert.ok(!fs.existsSync(path.join(ROOT, 'test', '.tmp-contribute')));
  });

  test('the folder\'s own samples count as the user\'s unless meta.json says they are synthetic', () => {
    const dir = tempDir();
    for (const f of fs.readdirSync(EXAMPLE)) fs.copyFileSync(path.join(EXAMPLE, f), path.join(dir, f));
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
    delete meta.sample_source;
    fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify(meta));
    const r = contributeParser(dir, { samplesFile: path.join(dir, 'samples.log'), out: tempDir(), env: { SOPHOS_FUSION_STATE_DIR: tempDir() } });
    assert.equal(r.ok, false);
    assert.equal(r.problems.filter((p) => p.code === 'copied').length, 48);
  });
});

describe('rule contributions', () => {
  test('a detection set goes to rules/<vendor>/<name> once its parser is a library entry', () => {
    const out = tempDir();
    const r = runScript('skills/detection-rules/scripts/rules.mjs', ['contribute', path.join(ROOT, 'examples', 'rules', 'opencanary-honeypot-activity'), '--parser-entry', EXAMPLE, '--out', out, '--quiet']);
    assert.equal(r.status, 0, r.stdout);
    assert.equal(r.json.folder, path.join(out, 'rules', 'thinkst', 'opencanary-honeypot-activity'));
    assert.deepEqual(fs.readdirSync(r.json.folder).sort(), ['meta.json', 'rules.yaml', 'tests.json']);
    assert.match(r.json.links.upload, /upload\/main\/rules\/thinkst\/opencanary-honeypot-activity$/);
  });

  test('a case entry goes in after its detection entry', () => {
    const out = tempDir();
    const r = runScript('skills/detection-rules/scripts/case-rule.mjs', ['contribute', path.join(ROOT, 'examples', 'rules', 'opencanary-one-case-per-source-ip'), '--out', out, '--quiet']);
    assert.equal(r.status, 0, r.stdout);
    assert.ok(fs.existsSync(path.join(out, 'rules', 'thinkst', 'opencanary-one-case-per-source-ip', 'case-rule.yaml')));
  });
});

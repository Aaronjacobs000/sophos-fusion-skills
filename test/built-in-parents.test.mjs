import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import * as P from '../lib/parsers.mjs';
import { contributeParser } from '../lib/contribute.mjs';
import { readLedger, record, startRun } from '../lib/ledger.mjs';
import { setQuiet } from '../lib/log.mjs';
import { fakeEngine } from './helpers/fake-engine.mjs';
import { authRules, FAKE, runScript, tempDir } from './helpers/scenario.mjs';

// Parsers under a parser built into Sophos Fusion. The built-in and the source are made up.

setQuiet(true);

const SCRIPT = 'skills/parsers/scripts/parser.mjs';
const BUILTIN = 'Acme_Builtin_Master';
const LINES = [
  '<134>Oct 13 01:00:01 gw01 acmegw: device="gw01" type=login user=user1 src=192.0.2.10 result=success',
  '<134>Oct 13 01:00:02 gw01 acmegw: device="gw01" type=login user=user2 src=192.0.2.11 result=failure',
  '<134>Oct 13 01:00:03 gw01 acmegw: device="gw01" type=traffic src=192.0.2.10 dst=198.51.100.7 spt=50111 dpt=443 proto=tcp action=allow',
  '<134>Oct 13 01:00:04 gw01 acmegw: device="gw01" type=traffic src=192.0.2.12 dst=198.51.100.8 spt=50112 dpt=80 proto=tcp action=deny',
  '<134>Oct 13 01:00:05 gw01 acmegw: device="gw01" type=heartbeat uptime=100',
];
const NEIGHBOR = '<134>Oct 13 01:00:09 oldgw01 acmegw: legacy=1 zebra-crossing=7';
const MASTER = { name: BUILTIN, test: /acmegw: / };
const AUTH = 'ACME_GATE_KV_CHILD_AUTH';
const NETFLOW = 'ACME_GATE_KV_CHILD_NETFLOW';
const gql = (data) => ({ json: { data } });
const FAST = { SOPHOS_FUSION_READBACK_MS: '400' };

function scaffold(args = [], lines = LINES) {
  const samples = path.join(tempDir(), 'masked.log');
  fs.writeFileSync(samples, `${lines.join('\n')}\n`);
  const out = path.join(tempDir(), 'gate');
  const r = runScript(SCRIPT, ['scaffold', '--samples', samples, '--vendor', 'Acme', '--product', 'Gate', '--out', out, '--quiet', ...args]);
  return { r, out };
}

const under = scaffold(['--under', BUILTIN]).out;
const onTop = (() => {
  const { out } = scaffold();
  fs.writeFileSync(path.join(out, 'test-confirms.json'), JSON.stringify({ [AUTH]: 'acmegw:.*type=login', [NETFLOW]: 'acmegw:.*type=traffic' }));
  return out;
})();
/** The folder under the built-in with an edit to its meta.json and scripts. */
function variant(edit) {
  const dir = path.join(tempDir(), 'gate');
  fs.cpSync(under, dir, { recursive: true });
  const metaFile = path.join(dir, 'meta.json');
  const meta = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
  edit({ meta, script: (name, f) => { const p = path.join(dir, `${name}.parser.txt`); fs.writeFileSync(p, f(fs.readFileSync(p, 'utf8'))); } });
  fs.writeFileSync(metaFile, JSON.stringify(meta));
  return dir;
}
const check = (dir) => P.checkFolder(P.loadParserFolder(dir));
const tenant = (dir, engine, opts) => P.tenantCheck(fakeEngine({ builtIns: [MASTER], ...engine }), P.loadParserFolder(dir), opts);
const codes = (r, level = 'error') => r.problems.filter((p) => p.level === level).map((p) => p.code);

describe('scaffold --under', () => {
  test('a parent and children become one child of the built-in each, with a confirm that picks its own lines', () => {
    const folder = P.loadParserFolder(under);
    assert.deepEqual(folder.parsers.map((p) => [p.name, p.role, p.parent, p.schema]), [[AUTH, 'child', BUILTIN, 'scwx.auth'], [NETFLOW, 'child', BUILTIN, 'scwx.netflow']]);
    for (const p of folder.parsers) {
      assert.match(p.text, /^!SAMPLE=.*\n!PARENT=Acme_Builtin_Master\n!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=acmegw:.*type/);
      assert.match(p.text, /\nvals = SPLIT_NAME_VALUES\(/, "the parent's statements are in each child");
      assert.doesNotMatch(p.text, /PARENT:|come from the parent/);
    }
    const r = check(under);
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.equal(r.warnings, 0, JSON.stringify(r.problems));
    assert.deepEqual(r.lines.map((l) => l.parser), [AUTH, AUTH, NETFLOW, NETFLOW, null]);
    assert.equal(r.expected.matches, true);
  });

  test('a standalone parser becomes one child', () => {
    const { r, out } = scaffold(['--under', BUILTIN, '--schema', 'scwx.auth', '--standalone'], LINES.slice(0, 2));
    assert.equal(r.status, 0, r.stdout);
    assert.deepEqual(r.json.parsers, [{ name: AUTH, role: 'child', parent: BUILTIN, parentIsBuiltIn: true, schema: 'scwx.auth' }]);
    assert.equal(check(out).ok, true);
  });

  test('with no text to tell the source by, the confirm stays empty and check refuses it', () => {
    const { r, out } = scaffold(['--under', BUILTIN], ['a=1 b=2 user=user1', 'c=3 user=user2']);
    assert.equal(r.status, 0, r.stdout);
    assert.equal(r.json.confirmsToWrite.length, 1);
    assert.match(r.json.next[0], /^Write the !CONFIRMSTRING of /);
    assert.ok(codes(check(out)).includes('lint:confirm-missing'));
  });

  test("lines with *= in them, which Fusion won't save in a parser, leave !SAMPLE out and give confirms with [=]", () => {
    const line = (type, more) => `<134>Oct 13 01:00:01 gw01 acmegw: {"event_type":"${type}","user":"user1","src_ip":"192.0.2.10","dest_ip":"198.51.100.7"${more}}`;
    const { r, out } = scaffold(['--under', BUILTIN], [line('login*=ok', ''), line('flow', ',"src_port":50111,"dest_port":443,"note":"a*=b"'), line('flow', ',"src_port":50112,"dest_port":80,"note":"a*=b"')]);
    assert.equal(r.status, 0, r.stdout);
    assert.deepEqual(r.json.confirmsToWrite, []);
    const { parsers } = P.loadParserFolder(out);
    assert.equal(parsers.length, 2);
    for (const p of parsers) {
      assert.match(p.text, /^!PARENT=Acme_Builtin_Master\n!CONFIRMWITH=PATTERN\n!CONFIRMSTRING=acmegw:/, 'no empty line where !SAMPLE would be');
      assert.equal(p.text.match(/^# No !SAMPLE line: .*\n# Child of Acme_Builtin_Master/gm)?.length, 1, 'the header says why, once');
      assert.equal(p.text.match(/No !SAMPLE line/g).length, 1);
    }
    assert.match(parsers[0].text, /^!CONFIRMSTRING=.*login\\\*\[=\]ok/m);
    const c = check(out);
    assert.equal(c.ok, true, JSON.stringify(c.problems));
  });

  test('a confirm that picks another line is caught by expected.json', () => {
    const r = check(variant(({ script }) => script(AUTH, (t) => t.replace(/^!CONFIRMSTRING=.*$/m, '!CONFIRMSTRING=acmegw: device'))));
    assert.ok(codes(r).includes('expected'));
  });
});

describe('check: where a parser sits', () => {
  const problem = (edit) => check(variant(edit)).problems.find((p) => p.code === 'builtin-parent')?.message;

  test('meta.json and the !PARENT line have to name the same built-in, and both have to be there', () => {
    assert.match(problem(({ script }) => script(AUTH, (t) => t.replace(`!PARENT=${BUILTIN}`, '!PARENT=Other_Master'))), /parent is Acme_Builtin_Master, but the script has !PARENT=Other_Master/);
    assert.match(problem(({ script }) => script(AUTH, (t) => t.replace(`!PARENT=${BUILTIN}\n`, ''))), /isn't in this folder, and the script has no !PARENT line/);
    assert.match(problem(({ meta }) => { meta.parsers[0] = { ...meta.parsers[0], role: 'standalone' }; delete meta.parsers[0].parent; }), /has !PARENT=Acme_Builtin_Master, but meta\.json says standalone/);
  });

  test('a parent in the folder takes no !PARENT line, and a child of a built-in takes no children', () => {
    assert.match(problem(({ meta, script }) => { meta.parsers[1].parent = AUTH; script(NETFLOW, (t) => t.replace(BUILTIN, AUTH)); }), /is in this folder, so take the !PARENT line out/);
    const nested = check(variant(({ meta, script }) => { meta.parsers[1].parent = AUTH; script(NETFLOW, (t) => t.replace(`!PARENT=${BUILTIN}\n`, '')); }));
    assert.ok(nested.problems.some((p) => /itself under the built-in Acme_Builtin_Master/.test(p.message)));
  });

  test('an EXPRESSION confirm is refused: nothing here can show what the built-in set', () => {
    assert.match(problem(({ script }) => script(AUTH, (t) => t.replace('!CONFIRMWITH=PATTERN', '!CONFIRMWITH=EXPRESSION').replace(/^!CONFIRMSTRING=.*$/m, '!CONFIRMSTRING=eventType$=="login"'))), /needs !CONFIRMWITH=PATTERN/);
  });
});

describe('tenant-check: a built-in that reads the lines', () => {
  test('a parser beside it fails even when it wins every toss, with no line run twice, and is told what to build under', async () => {
    const r = await tenant(onTop, { first: 'ours' });
    assert.equal(r.ok, false);
    assert.deepEqual([...new Set(codes(r))], ['competes']);
    assert.deepEqual(r.competing.map((c) => [c.competitor, c.parser, c.lines, c.allowed]), [[BUILTIN, AUTH, [1, 2], false], [BUILTIN, NETFLOW, [3, 4], false], [BUILTIN, 'ACME_GATE_KV_PARENT', [5], false]]);
    assert.ok(r.problems.every((p) => p.code !== 'competes' || p.message.includes(`scaffold --under ${BUILTIN}`)));
    assert.ok(r.lines.every((l) => l.routeOk === false && l.attempts === 1));
  });

  test('a line it lost is not run again', async () => {
    const r = await tenant(onTop, { first: 'theirs' }, { retries: 5 });
    assert.equal(r.ok, false);
    assert.ok(r.lines.every((l) => l.attempts === 1 && l.engineParser === BUILTIN));
  });

  test('a parser under it passes: the lines move, and the fields the built-in set are listed apart', async () => {
    const r = await tenant(under, { first: 'theirs', builtIns: [{ ...MASTER, sets: { extra_severity: 'low' } }] });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.deepEqual(r.competing, []);
    assert.deepEqual(r.moves, [{ from: BUILTIN, to: AUTH, schemaToday: null, lines: [1, 2] }, { from: BUILTIN, to: NETFLOW, schemaToday: null, lines: [3, 4] }]);
    assert.deepEqual([r.differences, r.setByBuiltIn], [{}, { extra_severity: 4 }]);
    assert.equal(r.lines[4].expectedParser, null, "the heartbeat line stays the built-in's");
  });

  test('a parser under an ancestor of it still competes', async () => {
    const r = await tenant(under, { builtIns: [MASTER, { name: 'Acme_Builtin_Login', under: BUILTIN, test: /type=login/, schema: 'scwx.auth' }] });
    assert.equal(r.ok, false);
    assert.deepEqual(r.competing.map((c) => [c.competitor, c.parser, c.lines]), [['Acme_Builtin_Login', AUTH, [1, 2]]]);
    assert.match(r.problems.find((p) => p.code === 'competes').message, /under Acme_Builtin_Login, not under Acme_Builtin_Master: a parser beside it still loses/);
    assert.ok(r.lines.filter((l) => l.expectedParser === NETFLOW).every((l) => l.routeOk));
  });

  test('a built-in that writes the schema already is a question for the person', async () => {
    const r = await tenant(under, { builtIns: [{ ...MASTER, schema: 'scwx.auth' }] });
    assert.match(r.problems.find((p) => p.code === 'builtin-claim').message, /already writes lines 1, 2 to scwx\.auth/);
  });

  test("a line the built-in doesn't read never reaches the parser under it", async () => {
    const r = await tenant(under, { builtIns: [{ ...MASTER, test: /type=login/ }] }, { retries: 5 });
    assert.equal(r.ok, false);
    assert.match(r.problems.find((p) => p.code === 'route' && p.line === 3).message, /sits under Acme_Builtin_Master, which doesn't read this line/);
    assert.ok(r.lines.every((l) => l.attempts <= 1));
  });

  test('one parser on its own and one under the built-in cover a source the built-in reads only in part', async () => {
    const dir = path.join(tempDir(), 'both');
    fs.cpSync(onTop, dir, { recursive: true });
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
    fs.writeFileSync(path.join(dir, 'ACME_GATE_KV_UNDER_CHILD_AUTH.parser.txt'), fs.readFileSync(path.join(under, `${AUTH}.parser.txt`), 'utf8'));
    meta.parsers.push({ name: 'ACME_GATE_KV_UNDER_CHILD_AUTH', file: 'ACME_GATE_KV_UNDER_CHILD_AUTH.parser.txt', role: 'child', parent: BUILTIN, schema: 'scwx.auth' });
    fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify(meta));
    const r = await tenant(dir, { builtIns: [{ ...MASTER, test: /type=login/ }] });
    assert.equal(r.ok, true, JSON.stringify(r.problems.filter((p) => p.level === 'error')));
    assert.deepEqual(r.lines.map((l) => l.expectedParser), ['ACME_GATE_KV_UNDER_CHILD_AUTH', 'ACME_GATE_KV_UNDER_CHILD_AUTH', NETFLOW, NETFLOW, 'ACME_GATE_KV_PARENT']);
  });

  test('a !PARENT that names no parser on the tenant is an error, and its lines are not run', async () => {
    const r = await tenant(under, { builtIns: [{ ...MASTER, name: 'Renamed_Master' }] });
    assert.ok(r.problems.some((p) => p.code === 'validate' && /parent Acme_Builtin_Master not found/.test(p.message)));
    assert.ok(r.lines.filter((l) => l.expectedParser).every((l) => l.skipped));
  });

  test("a rival that is someone's custom parser is not one to build under", async () => {
    const r = await tenant(onTop, { custom: [{ id: 7, name: BUILTIN, parentId: 0, disabled: false }] });
    const { message } = r.problems.find((p) => p.code === 'competes');
    assert.match(message, /is a custom parser on this tenant/);
    assert.doesNotMatch(message, /--under/);
  });

  test("this folder's own installed copies are no rivals: a warning, as before", async () => {
    const r = await tenant(onTop, { builtIns: [{ name: `ZZTest_${AUTH}`, test: /type=login/, schema: 'scwx.auth' }], first: 'ours' });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.match(r.problems.find((p) => p.code === 'builtin-claim').message, /own installed parsers/);
    // The same for copies under the built-in, which still keeps the heartbeat line.
    const below = await tenant(under, { builtIns: [MASTER, { name: `ZZTest_${AUTH}`, under: BUILTIN, test: /type=login/, schema: 'scwx.auth' }], first: 'ours' });
    assert.equal(below.ok, true, JSON.stringify(below.problems));
    assert.match(below.problems.find((p) => p.code === 'builtin-claim').message, /own installed parsers \(ZZTest_ACME_GATE_KV_CHILD_AUTH\) already take 2 of 5 lines/);
  });

  test('--allow-competing turns the error into a warning for the parser it names, and the report keeps it', async () => {
    const r = await tenant(onTop, { first: 'ours' }, { allowCompeting: [BUILTIN] });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.deepEqual(r.allowedCompeting, [BUILTIN]);
    assert.match(r.problems.find((p) => p.code === 'competes').message, /Allowed with --allow-competing/);
    const other = await tenant(onTop, { first: 'ours' }, { allowCompeting: ['Other_Master'] });
    assert.equal(other.ok, false);
    assert.ok(codes(other, 'warning').includes('allow-unused'));
  });
});

describe('the mixed test', () => {
  test('with no neighbors file the report says it was not run', async () => {
    const r = await tenant(under, {});
    assert.deepEqual(r.mixed, { needed: true, ran: false, builtIns: [BUILTIN] });
    assert.match(r.problems.find((p) => p.code === 'mixed-not-run').message, /not run for Acme_Builtin_Master: no --neighbors file/);
  });

  test('a parser under the built-in takes its lines every time, right after a line of the built-in', async () => {
    const r = await tenant(under, { first: 'theirs' }, { neighbors: [NEIGHBOR], mixedRuns: 4 });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.deepEqual(r.mixed.results.map((m) => [m.parser, m.taken, m.of]), [[AUTH, 8, 8], [NETFLOW, 8, 8]]);
    assert.ok(!JSON.stringify(r).includes('zebra-crossing'), 'no neighbor line in the report');
  });

  test('a parser beside it wins every line alone and none of them mixed', async () => {
    const r = await tenant(onTop, { first: 'ours' }, { neighbors: [NEIGHBOR], mixedRuns: 3, allowCompeting: [BUILTIN] });
    assert.ok(r.lines.every((l) => l.routeOk));
    assert.ok(r.mixed.results.every((m) => m.taken === 0));
    assert.ok(codes(r, 'warning').includes('mixed'));
  });

  test("neighbors that are our own lines, or that the built-in doesn't read, prove nothing and are not used", async () => {
    const r = await tenant(under, {}, { neighbors: [LINES[0], 'some other source entirely'] });
    assert.equal(r.mixed.ran, false);
    assert.deepEqual([r.mixed.neighbors.ours, r.mixed.neighbors.usable[BUILTIN]], [1, 0]);
    assert.match(r.problems.find((p) => p.code === 'mixed-not-run').message, /none of the 2 neighbor lines/);
  });

  test('a source no built-in reads needs none', async () => {
    const r = await tenant(onTop, { builtIns: [] });
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    assert.deepEqual(r.mixed, { needed: false, ran: false });
  });

  test('raw.log is refused as a neighbors file', () => {
    const raw = path.join(tempDir(), 'raw.log');
    fs.writeFileSync(raw, `${NEIGHBOR}\n`);
    const r = runScript(SCRIPT, ['tenant-check', under, '--neighbors', raw, '--quiet'], { rules: authRules() });
    assert.equal(r.status, 2);
    assert.match(r.json.error.message, /masked copy/);
  });
});

describe('the writes', () => {
  const text = (name) => P.loadParserFolder(under).texts[name];
  const TEMPLATE = '!CONFIRMWITH=PATTERN\n#!CONFIRMSTRING=<<your regex here>>\n';
  const live = (id, name, extra = {}) => ({ id, name: `ZZTest_${name}`, parentId: -1, disabled: true, overrideGlobal: false, code: text(name), ...extra });
  function seed(pass = null) {
    const stateDir = tempDir();
    const e = { SOPHOS_FUSION_STATE_DIR: stateDir };
    startRun({ env: e });
    const sha = P.sha256(text(AUTH));
    record({ kind: 'parser', id: 201, name: `ZZTest_${AUTH}`, tenantId: FAKE.tenantId, profile: 'env', detail: { dir: under, localName: AUTH, role: 'child', sha256: sha, builtInParent: BUILTIN } }, { env: e });
    if (pass) P.savePass('parsers', { tenantId: FAKE.tenantId, folder: under, scripts: { [AUTH]: sha }, ...pass }, e);
    return stateDir;
  }

  test('install sends parentId -1, then the code, and reads both back', () => {
    const stateDir = tempDir();
    const rules = [
      ...authRules(),
      { match: { op: 'allParsers' }, respond: gql({ allParsers: [] }) },
      { match: { op: 'createParser' }, responses: [gql({ createParser: live(201, AUTH, { code: TEMPLATE }) }), gql({ createParser: live(202, NETFLOW, { code: TEMPLATE }) })] },
      { match: { op: 'parser' }, responses: [gql({ parser: live(201, AUTH, { code: TEMPLATE }) }), gql({ parser: live(201, AUTH) }), gql({ parser: live(202, NETFLOW, { code: TEMPLATE }) }), gql({ parser: live(202, NETFLOW) })] },
      { match: { op: 'updateParser' }, respond: gql({ updateParser: live(201, AUTH) }) },
    ];
    const r = runScript(SCRIPT, ['install', under, '--yes', '--quiet'], { rules, stateDir, env: FAST });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(r.calls.filter((c) => c.op === 'createParser').map((c) => JSON.parse(c.body).variables.p).map((p) => [p.type, p.parentId, p.disabled, p.overrideGlobal]), [['CHILD', -1, true, false], ['CHILD', -1, true, false]]);
    assert.ok(r.json.installed.every((x) => x.builtInParent === BUILTIN && x.readBack.parentId && x.readBack.code));
    assert.match(r.json.next, /Lines its confirm string matches move from Acme_Builtin_Master to it/);
    const objs = Object.values(readLedger({ SOPHOS_FUSION_STATE_DIR: stateDir }).runs)[0].objects;
    assert.deepEqual(objs.map((o) => [o.id, o.parentId, o.detail.builtInParent]), [[201, null, BUILTIN], [202, null, BUILTIN]]);
  });

  test('a parent that reads back as another one fails the install', () => {
    const rules = [
      ...authRules(),
      { match: { op: 'allParsers' }, respond: gql({ allParsers: [] }) },
      { match: { op: 'createParser' }, respond: gql({ createParser: live(201, AUTH, { parentId: 0 }) }) },
      { match: { op: 'parser' }, respond: gql({ parser: live(201, AUTH, { parentId: 0 }) }) },
    ];
    const one = variant(({ meta }) => { meta.parsers.pop(); });
    fs.rmSync(path.join(one, `${NETFLOW}.parser.txt`));
    fs.writeFileSync(path.join(one, 'expected.json'), JSON.stringify(P.loadParserFolder(one).expected.map((e, i) => (i < 2 ? e : { ...e, extractor_path: null, schema: 'scwx.generic', normalized: null }))));
    const r = runScript(SCRIPT, ['install', one, '--yes', '--quiet'], { rules, env: FAST });
    assert.equal(r.json.ok, false, r.stdout);
    assert.equal(r.json.installed[0].readBack.parentId, false);
  });

  test('the enable gate says which built-in the lines leave, a rival that was allowed, and a mixed test that was not run', () => {
    const r = runScript(SCRIPT, ['enable', '--id', '201', '--quiet'], { rules: authRules(), stateDir: seed({ allowedCompeting: ['Other_Master'], mixed: { needed: true, ran: false } }) });
    assert.equal(r.status, 3);
    assert.equal(r.calls.length, 0);
    for (const re of [/move from Acme_Builtin_Master to it/, /--allow-competing was given for Other_Master/, /mixed test was not run/]) assert.match(r.json.error.message, re);
  });

  test('enable needs no parent of ours, and disable works the same way', () => {
    const rules = (from, to) => [...authRules(), { match: { op: 'parser' }, responses: [gql({ parser: live(201, AUTH, { disabled: from }) }), gql({ parser: live(201, AUTH, { disabled: to }) })] }, { match: { op: 'allParsers' }, respond: gql({ allParsers: [] }) }, { match: { op: 'updateParser' }, respond: gql({ updateParser: live(201, AUTH, { disabled: to }) }) }];
    const on = runScript(SCRIPT, ['enable', '--id', '201', '--yes', '--quiet'], { rules: rules(true, false), stateDir: seed({ allowedCompeting: [], mixed: { needed: true, ran: true } }), env: FAST });
    assert.equal(on.status, 0, on.stdout);
    assert.equal(on.json.enabled, true);
    const off = runScript(SCRIPT, ['disable', '--id', '201', '--yes', '--quiet'], { rules: rules(false, true), stateDir: seed(), env: FAST });
    assert.equal(off.json.enabled, false, off.stdout);
  });

  test('update-code sends the new code, and refuses a parser the folder has moved', () => {
    const ok = runScript(SCRIPT, ['update-code', under, '--id', '201', '--yes', '--quiet'], { rules: [...authRules(), { match: { op: 'parser' }, respond: gql({ parser: live(201, AUTH) }) }, { match: { op: 'updateParser' }, respond: gql({ updateParser: live(201, AUTH) }) }], stateDir: seed(), env: FAST });
    assert.equal(ok.json.codeMatches, true, ok.stdout);
    const moved = runScript(SCRIPT, ['update-code', under, '--id', '201', '--yes', '--quiet'], { rules: [...authRules(), { match: { op: 'parser' }, respond: gql({ parser: live(201, AUTH, { parentId: 0 }) }) }], stateDir: seed(), env: FAST });
    assert.equal(moved.status, 2);
    assert.match(moved.json.error.message, /New code can't move it/);
    assert.equal(moved.calls.filter((c) => c.mutation).length, 0);
  });

  test('list and show name the built-in instead of an ID of -1', () => {
    const rules = [...authRules(), { match: { op: 'allParsers' }, respond: gql({ allParsers: [{ id: 201, name: 'X', parentId: -1, disabled: true, overrideGlobal: false }] }) }, { match: { op: 'parser' }, respond: gql({ parser: live(201, AUTH) }) }];
    assert.deepEqual((({ parentId, underBuiltIn }) => [parentId, underBuiltIn])(runScript(SCRIPT, ['list', '--quiet'], { rules }).json.items[0]), [null, true]);
    assert.equal(runScript(SCRIPT, ['show', '--id', '201', '--quiet'], { rules }).json.parser.underBuiltIn, BUILTIN);
  });

  test('rollback turns it off, deletes it, and needs no parent', () => {
    const on = live(201, AUTH, { disabled: false });
    const rules = [
      ...authRules(),
      { match: { op: 'allParsers' }, responses: [gql({ allParsers: [on] }), gql({ allParsers: [on] }), gql({ allParsers: [{ ...on, disabled: true }] }), gql({ allParsers: [] })] },
      { match: { op: 'updateParser' }, respond: gql({ updateParser: { ...on, disabled: true } }) },
      { match: { op: 'deleteParser' }, respond: gql({ deleteParser: { id: 201, name: on.name } }) },
    ];
    const r = runScript('skills/deployment/scripts/ledger.mjs', ['rollback', '--yes', '--quiet'], { rules, stateDir: seed(), env: FAST });
    assert.equal(r.status, 0, r.stdout);
    assert.deepEqual(r.calls.filter((c) => c.mutation).map((c) => c.op), ['updateParser', 'deleteParser']);
  });
});

describe('records in Data Lake', () => {
  const search = (rows) => [
    { match: { op: 'createSearch' }, respond: gql({ createSearch: { urn: 'urn:s', status: 'COMPLETE', errors: [], outcome: { success: 'ALL', errors: [] } } }) },
    { match: { op: 'searchResults' }, responses: rows.map((values) => gql({ searchResults: { values, totals: { total: { value: values.length } }, nextCursor: null } })) },
  ];

  test("verify-ingest compares with the parser that made the record, and lists the built-in's fields apart", () => {
    const usec = Date.parse('2026-10-13T01:00:10Z') * 1000;
    const folder = P.loadParserFolder(under);
    const row = (i, name) => ({ ...P.emulate({ ...folder, parsers: folder.parsers.filter((p) => p.name === name) }, [LINES[i]], { now: '2026-10-13T01:00:10Z' })[0].normalized, original_data: LINES[i], ingest_time_usec: usec, normalizer_revision: `Master -> ${BUILTIN} -> ZZTest_${name}`, sensor_event_id: '77' });
    const r = runScript(SCRIPT, ['verify-ingest', under, '--wait', '0', '--quiet'], { rules: [...authRules(), ...search([[row(0, AUTH)], [row(2, NETFLOW)]])] });
    assert.equal(r.status, 0, r.stdout);
    assert.deepEqual([r.json.compared, r.json.parserPathDiffers, r.json.differences], [2, 0, {}]);
    assert.deepEqual(r.json.setByBuiltIn, { sensor_event_id: 2 });
  });

  test('samples from-tenant --parser keeps only records that parser made, masked, with no value printed', () => {
    const stateDir = tempDir();
    const rows = [{ original_data: `${NEIGHBOR} user=jsmith`, normalizer_revision: `Master -> ${BUILTIN}`, schema_type: 'generic' }, { original_data: 'not this one', normalizer_revision: `Master -> ${BUILTIN}_Other` }];
    const r = runScript(SCRIPT, ['samples', 'from-tenant', '--parser', BUILTIN, '--quiet'], { rules: [...authRules(), ...search([rows])], stateDir });
    assert.equal(r.status, 0, r.stdout);
    assert.deepEqual(r.json.foundIn, { generic: 1 });
    assert.equal(r.calls.filter((c) => c.op === 'createSearch').length, 1);
    assert.match(r.json.query, /^from generic, antivirus, .*, thirdparty where normalizer_revision contains 'Acme_Builtin_Master' earliest=-24h$/);
    assert.ok(r.json.masked.startsWith(stateDir));
    assert.equal(fs.readFileSync(r.json.masked, 'utf8').trim().split('\n').length, 1);
    assert.doesNotMatch(r.stdout, /zebra-crossing|jsmith/);
  });
});

describe('contribute', () => {
  const fresh = path.join(tempDir(), 'synthetic.log');
  fs.writeFileSync(fresh, `${LINES.join('\n')}\n`);
  const about = ({ meta }) => Object.assign(meta, { author: 'someone', license: 'MIT', docs: ['https://example.com/docs'], sample_source: 'synthetic', reference_time: '2026-10-14T00:00:00Z', tested: { emulator: '0.1.0', tenant: null }, summary: 'Reads Acme Gate logins and traffic from its key=value syslog.', notes: 'Setup:\n- Send the gateway syslog to the data collector.' });
  const run = (edit) => contributeParser(variant((v) => { about(v); edit?.(v); }), { samplesFile: fresh, out: tempDir(), env: { SOPHOS_FUSION_STATE_DIR: tempDir() } });

  test('a child of a built-in goes into the entry with its parent and its !PARENT line', () => {
    const r = run();
    assert.equal(r.ok, true, JSON.stringify(r.problems));
    const meta = JSON.parse(fs.readFileSync(path.join(r.folder, 'meta.json'), 'utf8'));
    assert.deepEqual(meta.parsers.map((p) => [p.role, p.parent]), [['child', BUILTIN], ['child', BUILTIN]]);
    assert.match(fs.readFileSync(path.join(r.folder, `${NETFLOW}.parser.txt`), 'utf8'), /^!SAMPLE=.*type=traffic.*\n!PARENT=Acme_Builtin_Master\n/);
  });

  test('a !PARENT line that disagrees with meta.json stops it', () => {
    const r = run(({ script }) => script(AUTH, (t) => t.replace(BUILTIN, 'Other_Master')));
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => p.code === 'builtin-parent'));
  });
});

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { authRules, runScript } from './helpers/scenario.mjs';

// Fusion saves one connection for each connector and drops the others without an error, so
// instance-create refuses a second one and compares what the instance holds with what was sent.

const gql = (data) => ({ json: { data } });
const FIRST = { id: 'CN-1', name: 'Tenant one', connector: { id: 'C-1', name: 'Acme.Tenant' } };
const SECOND = { id: 'CN-2', name: 'Tenant two', connector: { id: 'C-1', name: 'Acme.Tenant' } };
const CASE = { id: 'CN-3', name: 'Taegis.Case', connector: { id: 'C-2', name: 'Taegis.Case' } };
const binding = (...connections) => ({ interface: 'IF-1', version: 'IFV-1', playbook: 'IMPL-1', connections: connections.map((c) => c.id) });
const saved = (...connections) => ({ interface: { id: 'IF-1' }, version: { id: 'IFV-1' }, playbook: { id: 'IMPL-1', name: 'Acme_Lookup:1.0.0' }, connections });

/** Runs instance-create on a tenant where the new instance reads back as held. */
function create(args, held = {}) {
  const version = { id: 'V-1', version: '1.0.0', published: true };
  const instance = { id: 'I-1', name: 'ZZ Test x', enabled: false, connections: [], interfaces: [], ...held };
  const rules = [
    ...authRules(),
    { match: { op: 'playbooks' }, respond: gql({ playbooks: [{ id: 'P-1', name: 'ZZTest_X', head: version, versions: [version] }] }) },
    { match: { op: 'playbookInstances' }, respond: gql({ playbookInstances: [] }) },
    { match: { op: 'playbookExport' }, respond: gql({ playbookExport: { export: 'kind: Playbook\nname: ZZTest_X\nconnectors:\n  - Taegis.Case:1.0.5\n' } }) },
    { match: { op: 'connections' }, respond: gql({ connections: [FIRST, SECOND, CASE] }) },
    { match: { op: 'playbookTriggerTypesV2' }, respond: gql({ playbookTriggerTypesV2: [{ id: 'g', name: 'generic' }] }) },
    { match: { op: 'createPlaybookInstance' }, respond: gql({ createPlaybookInstance: { id: 'I-1', name: 'ZZ Test x' } }) },
    { match: { op: 'playbookInstance' }, respond: gql({ playbookInstance: instance }) },
  ];
  const r = runScript('skills/deployment/scripts/deploy.mjs', ['instance-create', '--template', 'ZZTest_X', '--name', 'ZZ Test x', '--trigger', 'generic', '--yes', '--quiet', ...args], { rules, env: { SOPHOS_FUSION_READBACK_MS: '200' } });
  const sent = r.calls.find((c) => c.op === 'createPlaybookInstance');
  return { ...r, sent: sent ? JSON.parse(sent.body).variables.i : null };
}

describe('instance-create refuses two connections for one connector', () => {
  test('in --connections, naming the connector and both connections, with nothing written', () => {
    const r = create(['--connections', 'CN-1,CN-3,CN-2']);
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.json.error.message, /--connections has 2 connections for Acme\.Tenant: Tenant one \(CN-1\), Tenant two \(CN-2\)\./);
    assert.match(r.json.error.message, /own --interfaces entry.*Connection sets/);
    assert.equal(r.calls.filter((c) => c.mutation).length, 0);
  });

  test('inside one --interfaces entry', () => {
    const r = create(['--interfaces', JSON.stringify([binding(FIRST), binding(CASE, FIRST, SECOND)])]);
    assert.equal(r.status, 2, r.stdout);
    assert.match(r.json.error.message, /--interfaces entry 2 has 2 connections for Acme\.Tenant: Tenant one \(CN-1\), Tenant two \(CN-2\)\./);
    assert.equal(r.calls.filter((c) => c.mutation).length, 0);
  });
});

describe('the instance-create read-back compares connections', () => {
  test('a connection set for each tenant goes in, and ok means the instance holds them all', () => {
    const r = create(['--interfaces', JSON.stringify([binding(FIRST), binding(SECOND)])], { connections: [CASE], interfaces: [saved(SECOND), saved(FIRST)] });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(r.sent.connections, ['CN-3']);
    assert.deepEqual(r.sent.interfaces, [binding(FIRST), binding(SECOND)]);
    assert.deepEqual(r.json.readBack.connections, { matches: true, missing: [], unexpected: [] });
    assert.deepEqual(r.json.readBack.interfaces, { matches: true, missing: [], unexpected: [] });
    assert.deepEqual(r.json.instance.interfaces.map((b) => b.connections), [['Tenant two'], ['Tenant one']]);
  });

  test('a connection Fusion left out makes ok false, and the output shows what the instance holds', () => {
    const r = create(['--connections', 'CN-1,CN-3'], { connections: [CASE] });
    assert.equal(r.status, 1, r.stdout);
    assert.equal(r.json.ok, false);
    assert.equal(r.json.readBack.found, true);
    assert.deepEqual(r.json.readBack.connections, { matches: false, missing: ['CN-1'], unexpected: [] });
    assert.deepEqual(r.json.instance.connections, [{ connector: 'Taegis.Case', connection: 'Taegis.Case', id: 'CN-3' }]);
    assert.match(r.json.next, /does not hold the connections that were sent/);
  });

  test('a binding Fusion left out makes ok false', () => {
    const r = create(['--interfaces', JSON.stringify([binding(FIRST), binding(SECOND)])], { connections: [CASE], interfaces: [saved(FIRST)] });
    assert.equal(r.json.ok, false);
    assert.equal(r.json.readBack.connections.matches, true);
    assert.deepEqual(r.json.readBack.interfaces, { matches: false, missing: ['IMPL-1 + CN-2'], unexpected: [] });
  });
});

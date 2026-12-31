// The nolog, dry run gate, response tier and skipped task rules follow what a value is and what a run does, not only names.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { validateText } from '../lib/rules.mjs';

// A template with the given tasks. Its settings are two on/off choices, a text setting and dry_run.
const template = (tasks, { category = 'response', extra = '', head = '' } = {}) => `apiVersion: v0.0.1
kind: Playbook
name: Acme.Values
version: 1.0.0
title: Values
description: Values
documentation: Values
${head}connectors:
    - Taegis.Case:1.0.5
    - Taegis.MicrosoftGraphAPI:2.12.2
    - Taegis.Webhook:1.0.0
    - Taegis.MicrosoftTeams:1.0.0
    - Taegis.SalesforceSlack:1.0.0
    - Acme.Intel:1.0.0
    - Acme.Mail:1.0.0
playbooks:
    - Taegis.GetCaseDetections:1.0.1
    - Acme.Helper:1.0.0
triggerHints:
    - type: actions
      config:
        category: ${category}
        context: case
inputs:
    type: object
    properties:
        configuration:
            type: object
            properties:
                password_reset:
                    type: boolean
                    default: true
                service_password:
                    type: string
${extra}
dsl:
    name: Values
    tasks:
${tasks}
`;
const DRY_RUN = `                dry_run:
                    type: boolean
                    default: true
                approval:
                    type: boolean
                    default: false
                max_users:
                    type: integer
                    default: 5`;
const found = (text, rule) => {
  const r = validateText(text);
  assert.ok(!r.findings.some((f) => f.rule === 'cel.syntax' || f.rule === 'yaml.syntax'), JSON.stringify(r.findings));
  return r.findings.filter((f) => f.rule === rule).map((f) => f.path);
};
const setup = (lets) => `        - name: setup\n          let:\n${Object.entries(lets).map(([k, v]) => `            ${k}: "${v}"`).join('\n')}`;
const act = (name, action, condition, more = '') => `        - name: ${name}\n          condition: "${condition}"\n          action: ${action}\n${more}`;

describe('secret.nolog follows the value', () => {
  const nolog = (tasks) => found(template(tasks), 'secret.nolog');

  test('an on/off setting named after a password is not a secret, wherever it is read', () => {
    assert.deepEqual(nolog([setup({ reset: 'inputs.?configuration.password_reset.orValue(true)' }),
      '        - name: words\n          let:\n            line: "setup.variables.reset ? \'Would reset it.\' : \'\'"'].join('\n')), []);
  });

  test('a result flag and the error text of a step that keeps its log are not secrets', () => {
    assert.deepEqual(nolog([
      act('force_change', 'Taegis.MicrosoftGraphAPI.forcePasswordChange', '!setup.variables.dry_run', '          optional: true'),
      `        - name: flags
          let:
            password_ok: "has(force_change, 'outputs.outcome') && force_change.outputs.outcome == 'success'"
            password_error: "has(force_change, 'status.error') ? string(force_change.status.error) : 'no reply'"`,
      `        - name: steps
          let:
            line: "flags.variables.password_ok ? 'Done' : 'Failed: ' + flags.variables.password_error"`,
    ].join('\n')), []);
  });

  test('a password, a password setting, and a step that sends one still need nolog', () => {
    assert.deepEqual(nolog(setup({ service: 'inputs.?configuration.service_password.orValue(\'\')' })), ['dsl.tasks[0]']);
    assert.deepEqual(nolog(setup({ password: 'inputs.?configuration.other.orValue(\'\')' })), ['dsl.tasks[0]']);
    assert.deepEqual(nolog(setup({ password: '\'AJ-test-only\'' })), ['dsl.tasks[0]']);
    assert.deepEqual(nolog(setup({ line: 'inputs.?configuration.password_reset.orValue(true) ? inputs.configuration.service_password : \'\'' })), ['dsl.tasks[0]']);
    assert.deepEqual(nolog(act('reset', 'Taegis.MicrosoftGraphAPI.changePassword', '!setup.variables.dry_run')), ['dsl.tasks[0]']);
    assert.deepEqual(nolog(act('post', 'Taegis.Webhook.post', '!setup.variables.dry_run')), ['dsl.tasks[0]']);
  });

  test('a variable passes a secret on, and so does the error of a step kept out of the log', () => {
    assert.deepEqual(nolog([setup({ api_token: 'inputs.?configuration.other.orValue(\'\')' }), '        - name: words\n          let:\n            line: "\'Bearer \' + setup.variables.api_token"'].join('\n')), ['dsl.tasks[0]', 'dsl.tasks[1]']);
    assert.deepEqual(nolog([act('post', 'Taegis.Webhook.post', '!setup.variables.dry_run', '          nolog: true\n          optional: true'),
      '        - name: flags\n          let:\n            webhook_error: "has(post, \'status.error\') ? string(post.status.error) : \'\'"'].join('\n')), ['dsl.tasks[1]']);
  });
});

describe('response.gate follows a variable worked out from dry_run', () => {
  const gates = (lets, condition) => found(template([setup({ dry_run: 'inputs.?configuration.dry_run.orValue(true)', ...lets }), act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', condition)].join('\n'), { extra: DRY_RUN }), 'response.gate');
  const HOLD = 'inputs.?configuration.dry_run.orValue(true) || inputs.?configuration.approval.orValue(false)';

  test('a hold that dry run turns on, and a go that it turns off, gate the action', () => {
    assert.deepEqual(gates({ hold: HOLD }, '!setup.variables.hold && size(inputs.users) > 0'), []);
    assert.deepEqual(gates({ act: 'size(inputs.users) > 0 && !inputs.?configuration.dry_run.orValue(true)' }, 'setup.variables.act'), []);
    assert.deepEqual(gates({ hold: HOLD }, '!setup.?variables.hold.orValue(true)'), []);
    assert.deepEqual(gates({}, '(!setup.variables.dry_run && size(inputs.users) > 0) || (!setup.variables.dry_run && inputs.force)'), []);
  });

  test('a variable that dry run does not settle is still an error', () => {
    for (const [lets, condition] of [
      [{ hold: HOLD }, 'setup.variables.hold'],
      [{ hold: 'inputs.?configuration.approval.orValue(false)' }, '!setup.variables.hold'],
      [{ hold: 'inputs.?configuration.dry_run.orValue(true) && inputs.?configuration.approval.orValue(false)' }, '!setup.variables.hold'],
      [{ act: 'size(inputs.users) > 0 || !inputs.?configuration.dry_run.orValue(true)' }, 'setup.variables.act'],
      [{ act: '!inputs.?configuration.dry_run.orValue(true)' }, 'setup.?variables.act.orValue(true)'],
      [{ hold: HOLD }, '!setup.?variables.hold.orValue(false)'],
      [{}, '!setup.variables.dry_run || size(inputs.users) > 0'],
      [{ a: '!setup.variables.b', b: '!setup.variables.a' }, 'setup.variables.a'],
    ]) assert.deepEqual(gates(lets, condition), ['dsl.tasks[1]'], `${JSON.stringify(lets)} ${condition}`);
  });
});

describe('the response tier', () => {
  const lookup = act('look', 'Acme.Intel.lookupIp', 'true');
  const note = act('note', 'Taegis.Case.addComment', 'true');
  const needs = (tasks, options) => found(template(tasks, options), 'response.dry-run').length;

  test('a playbook in the Response category that only looks things up and notes the case needs no dry run', () => {
    assert.equal(needs([lookup, note, '        - name: read\n          exec: Taegis.GetCaseDetections'].join('\n')), 0);
    assert.equal(needs('        - name: text\n          exec: Taegis.CaseWorkNote'), 0);
  });

  test('one that changes something, or runs a step that might, still does', () => {
    assert.equal(needs([lookup, act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', 'true')].join('\n')), 1);
    assert.equal(needs([lookup, act('send', 'Acme.Mail.send', 'true')].join('\n')), 1);
    assert.equal(needs([lookup, '        - name: other\n          exec: Acme.Helper'].join('\n')), 1);
    assert.equal(needs(act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', 'true'), { category: 'other' }), 1);
    assert.equal(needs(lookup, { extra: 'tags:\n    - Type:Response' }), 1);
  });

  test('a playbook tagged Type:Notification that only sends a message needs no dry run', () => {
    const head = 'tags:\n    - Type:Notification\n';
    for (const action of ['Taegis.MicrosoftTeams.sendWorkflowMessage', 'Taegis.SalesforceSlack.sendMessage', 'Taegis.Webhook.post']) {
      const send = act('send', action, 'true', '          nolog: true');
      assert.equal(needs([lookup, send].join('\n'), { head }), 0, action);
      assert.equal(needs([lookup, send].join('\n')), 1, `${action} without the tag`);
      assert.equal(needs([send, act('other', 'Acme.Mail.send', 'true')].join('\n'), { head }), 1, `${action} next to a step that might change something`);
    }
    assert.equal(needs(act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', 'true'), { head }), 1);
    assert.equal(needs(act('send', 'Taegis.Webhook.post', 'true'), { head: 'tags:\n    - Type:Notification\n    - Type:Response\n' }), 1);
  });

  test('an activity takes dry run from one of its interface\'s inputs, on unless the caller turns it off', () => {
    const head = 'implements: Taegis.ExecuteEndpointCommand:1.0.0\n';
    const activity = (read, options = { head }) => needs([setup({ dry_run: read }), act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', '!setup.variables.dry_run')].join('\n'), options);
    assert.equal(activity('inputs.?params.dry_run.orValue(true) != false'), 0);
    assert.equal(activity('inputs.?params.dry_run.orValue(false)'), 1);
    assert.equal(activity('inputs.params.dry_run'), 1);
    assert.equal(activity('true'), 1);
    assert.equal(activity('inputs.?params.dry_run.orValue(true) != false', {}), 1, 'a playbook that implements nothing declares the input');
  });

  test('a step that only reads needs no gate, whatever its name mentions', () => {
    const gates = (action) => found(template(act('step', action, 'true'), { extra: DRY_RUN, head: 'tags:\n    - Type:Response\n' }), 'response.gate').length;
    for (const action of ['Acme.Intel.listBlockedAddresses', 'Acme.Intel.getIsolationStatus', 'Acme.Intel.lookup_locked_users']) assert.equal(gates(action), 0, action);
    for (const action of ['Acme.Intel.blockAddress', 'Acme.Intel.findAndBlock', 'Acme.Intel.get_and_lock_user', 'Acme.Intel.getOrCreateBlock']) assert.equal(gates(action), 1, action);
  });
});

describe('response.cap follows how many things one run can change', () => {
  const inputs = `                dry_run:
                    type: boolean
                    default: true
                user:
                    type: string
                users:
                    type: array
                    items:
                        type: string`;
  const caps = (tasks) => found(template([setup({
    ids: 'inputs.case.assets.map(a, a.id)',
    first: 'size(inputs.configuration.users) > 0 ? inputs.configuration.users[0] : \'\'',
    csv: 'inputs.configuration.users.join(\',\')',
  }), tasks].join('\n'), { extra: inputs }), 'response.cap').length;
  const GATE = '!inputs.configuration.dry_run';
  const disable = (value) => act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', GATE, `          inputs:\n            user: "${value}"`);

  test('one that changes a single thing needs no cap', () => {
    for (const value of ['inputs.configuration.user', 'inputs.configuration.users[0]', 'setup.variables.first', 'inputs.case.id', '[inputs.configuration.user]', '\'Case \' + string(size(setup.variables.ids))']) {
      assert.equal(caps(disable(value)), 0, value);
    }
    assert.equal(caps([disable('inputs.configuration.user'), act('note', 'Taegis.Case.addComment', 'true', '          inputs:\n            content: "setup.variables.csv"')].join('\n')), 0);
  });

  test('one that takes a list, or text joined from one, still does', () => {
    for (const value of ['inputs.configuration.users', 'setup.variables.ids', 'setup.variables.csv', '{\'targets\': setup.variables.ids}', 'inputs.case.assets', 'cel.bind(l, inputs.configuration.users, l)', 'size(setup.variables.ids) > 0 ? setup.variables.ids : []', '\'id in \' + setup.variables.ids.join(\' \')']) {
      assert.equal(caps(disable(value)), 1, value);
    }
  });

  test('one that changes something in a loop still does', () => {
    const inside = disable('each.value').split('\n').map((l) => `    ${l}`).join('\n');
    assert.equal(caps(`        - name: each\n          range: inputs.configuration.users\n          do:\n${inside}`), 1);
    assert.equal(caps(`        - name: each\n          while: "size(inputs.case.assets) > 0"\n          do:\n${inside.replace('each.value', 'inputs.configuration.user')}`), 1);
  });
});

describe('ref.skipped follows whether the task ran', () => {
  const skipped = (condition, reader, more = '') => found(template([
    setup({ skip: 'inputs.?reason.orValue(\'\')', create: 'inputs.create', dry_run: 'inputs.dry_run' }),
    `        - name: build\n          condition: "${condition}"\n          let:\n            body: "'x'"`,
    reader, more].filter(Boolean).join('\n')), 'ref.skipped');
  const line = (expr, condition) => `        - name: words\n${condition ? `          condition: "${condition}"\n` : ''}          let:\n            line: "${expr}"`;
  const SKIP = 'setup.variables.skip == \'\'';

  test('a read that only happens where the task\'s condition held is fine', () => {
    for (const [condition, expr] of [
      [SKIP, 'setup.variables.skip != \'\' ? \'Skipped\' : build.variables.body'],
      [SKIP, 'setup.variables.skip == \'\' ? build.variables.body : \'\''],
      [SKIP, 'inputs.a ? \'\' : !(setup.variables.skip == \'\') ? \'Skipped\' : \'Sent \' + build.variables.body'],
      ['setup.variables.create', 'setup.variables.create && build.variables.body == \'x\''],
      ['setup.variables.create', '!setup.variables.create || build.variables.body == \'x\''],
      [`setup.variables.create && ${SKIP}`, `${SKIP} && setup.variables.create ? build.variables.body : ''`],
    ]) assert.deepEqual(skipped(condition, line(expr)), [], `${condition} ${expr}`);
  });

  test('so is a read in a task that only runs when the other one did', () => {
    assert.deepEqual(skipped('setup.variables.create', line('build.variables.body', 'setup.variables.create && !setup.variables.dry_run')), []);
    assert.deepEqual(skipped('setup.variables.create', `        - name: branch\n          condition: "!setup.variables.dry_run && setup.variables.create"\n          do:\n    ${line('build.variables.body').replaceAll('\n', '\n    ')}`), []);
  });

  test('a read that can happen when the task was skipped is still an error', () => {
    for (const [condition, expr, reader] of [
      [SKIP, 'build.variables.body'],
      [SKIP, 'setup.variables.skip != \'\' ? build.variables.body : \'\''],
      [SKIP, 'build.variables.body == \'x\' && setup.variables.skip == \'\''],
      [SKIP, '(setup.variables.skip == \'\' ? build.variables.body : \'\') + build.variables.body'],
      [SKIP, 'setup.variables.skip == \'other\' ? build.variables.body : \'\''],
      [`${SKIP} && inputs.other`, 'setup.variables.skip == \'\' ? build.variables.body : \'\''],
      ['setup.variables.create', 'build.variables.body', 'setup.variables.create || !setup.variables.dry_run'],
      ['setup.variables.create', 'build.variables.body', '!setup.variables.create'],
      ['setup.variables.create && !setup.variables.dry_run', 'build.variables.body', 'setup.variables.create'],
    ]) assert.deepEqual([...new Set(skipped(condition, line(expr, reader)))], ['dsl.tasks[2].let.line'], `${condition} ${expr} ${reader}`);
  });

  test('a condition on a loop\'s own variable proves nothing, because a task in the loop can change it', () => {
    const loop = `        - name: page
          variables:
            next: "'start'"
          while: page.variables.next != ''
          do:
            - name: get
              condition: "page.variables.next == 'start'"
              let:
                body: "'x'"
            - name: step
              let:
                next: "'start'"
            - name: words
              let:
                line: "page.variables.next == 'start' ? get.variables.body : ''"`;
    assert.deepEqual(found(template(loop), 'ref.skipped'), ['dsl.tasks[0].do[2].let.line']);
  });

  test('an optional task can fail even when its condition held', () => {
    const post = act('post', 'Acme.Intel.lookupIp', 'setup.variables.create', '          optional: true');
    assert.deepEqual(found(template([setup({ create: 'inputs.create' }), post, line('setup.variables.create ? post.outputs.id : \'\'')].join('\n')), 'ref.skipped'), ['dsl.tasks[2].let.line']);
  });
});

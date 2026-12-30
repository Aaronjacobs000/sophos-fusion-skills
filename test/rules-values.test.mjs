// The nolog, dry run gate and response tier rules follow what a value is, not only what it's called.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { validateText } from '../lib/rules.mjs';

// A template with the given tasks. Its settings are two on/off choices, a text setting and dry_run.
const template = (tasks, { category = 'response', extra = '' } = {}) => `apiVersion: v0.0.1
kind: Playbook
name: Acme.Values
version: 1.0.0
title: Values
description: Values
documentation: Values
connectors:
    - Taegis.Case:1.0.5
    - Taegis.MicrosoftGraphAPI:2.12.2
    - Taegis.Webhook:1.0.0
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
  });

  test('one that changes something, or runs a step that might, still does', () => {
    assert.equal(needs([lookup, act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', 'true')].join('\n')), 1);
    assert.equal(needs([lookup, act('send', 'Acme.Mail.send', 'true')].join('\n')), 1);
    assert.equal(needs([lookup, '        - name: other\n          exec: Acme.Helper'].join('\n')), 1);
    assert.equal(needs(act('disable', 'Taegis.MicrosoftGraphAPI.disableUser', 'true'), { category: 'other' }), 1);
    assert.equal(needs(lookup, { extra: 'tags:\n    - Type:Response' }), 1);
  });
});

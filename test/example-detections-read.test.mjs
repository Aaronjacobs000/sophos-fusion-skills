// The threat feed example reads the entities it needs, and can tell a failed or short read of a case's detections from a case with none.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadYaml } from '../lib/yamlx.mjs';
import { ROOT } from './helpers/scenario.mjs';

const { dsl } = loadYaml(fs.readFileSync(path.join(ROOT, 'examples/playbooks/case-ip-threat-feed-block/template.yaml'), 'utf8')).value;
const task = (name) => dsl.tasks.find((t) => t.name === name);
const reads = dsl.tasks.filter((t) => t.exec === 'Taegis.GetCaseDetections');

test('the detections come back with their severity and entities, unfiltered, so the count can be compared', () => {
  assert.equal(reads.length, 1);
  assert.match(reads[0].inputs.fields ?? '', /entities \{ entities \}/);
  assert.match(reads[0].inputs.fields, /metadata \{[^}]*severity/);
  assert.equal(reads[0].inputs.severity_filter, undefined);
  assert.match(task('collect').let.eligible, /detectionSeverity\(d\) >= settings\.variables\.min_severity/);
});

test('the case\'s own count decides whether the read failed or came back short, and the outcome says so', () => {
  assert.equal(task('get_count').action, 'Taegis.Case.queryCustom');
  assert.match(task('get_count').inputs.fields, /detectionsCount/);
  assert.match(task('detections_read').let.failed, /get_count\.\?outputs\.case\.detectionsCount/);
  assert.match(dsl.outcomeStatus, /^detections_read\.variables\.failed \? 'FAIL'/);
  assert.match(dsl.outcomeMessage, /^detections_read\.variables\.failed \? 'The detections of the case could not be read/);
  assert.match(dsl.outcomeMessage, /detections_read\.variables\.short$/);
});

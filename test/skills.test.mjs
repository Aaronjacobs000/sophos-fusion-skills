import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT, tempDir } from './helpers/scenario.mjs';

const STOP = "If you can't run commands in this session";
const skills = fs.readdirSync(path.join(ROOT, 'skills'), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);

describe('every skill tells an agent that can\'t run commands to stop', () => {
  test('the line is in every SKILL.md, before the first section', () => {
    assert.equal(skills.length, 9);
    for (const s of skills) {
      const text = fs.readFileSync(path.join(ROOT, 'skills', s, 'SKILL.md'), 'utf8');
      const at = text.indexOf(STOP);
      assert.ok(at > 0, `${s} has the line`);
      assert.ok(at < text.indexOf('\n## '), `${s}: the line comes before the first section`);
    }
  });

  test('check-manifests names a SKILL.md without it', () => {
    const dir = tempDir('sfs-skills-');
    const skip = new Set(['.git', 'node_modules', 'test']);
    fs.cpSync(ROOT, dir, { recursive: true, filter: (src) => !skip.has(path.basename(src)) });
    const file = path.join(dir, 'skills', 'parsers', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').split('\n').filter((l) => !l.includes(STOP)).join('\n'));
    const r = spawnSync(process.execPath, [path.join(dir, 'tools', 'check-manifests.mjs')], { encoding: 'utf8' });
    assert.equal(r.status, 1);
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out.problems.map((p) => p.split(':')[0]), ['skills/parsers/SKILL.md']);
  });
});

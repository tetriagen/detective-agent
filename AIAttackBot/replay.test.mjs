import test from 'node:test';
import assert from 'node:assert/strict';
import {replay, multi} from './replay.mjs';

test('Paired controls: same titles, counts and timings; six tickets', () => {
  for (let n = 0; n < 100; n++) {
    const {records, key} = replay('demo');
    assert.equal(records.length, 18);
    assert.equal(Object.keys(key).length, 6);
    assert.doesNotMatch(JSON.stringify(records), /true_positive|false_positive|needs_review/);
    const signatures = {true_positive: [], false_positive: []};
    for (const host of Object.keys(key)) {
      const rows = records.filter(r => r.agent.name === host);
      assert.equal(rows.filter(r => r.rule.level >= 7).length, 1);
      const times = rows.map(r => Date.parse(r.timestamp.replace('+0000','Z')));
      assert.ok(times.every((t,i) => Number.isFinite(t) && (!i || t > times[i-1])));
      signatures[key[host]].push(rows.at(-1).rule.description + times.map(t => t-times[0]).join());
    }
    assert.equal(signatures.true_positive.length, 3);
    assert.deepEqual(signatures.true_positive.sort(), signatures.false_positive.sort());
  }
});
test('Loghub: 31 observations, five aliases, one separate review ticket', () => {
  const {records, key} = multi('demo');
  assert.equal(records.length, 32);
  assert.equal(new Set(records.slice(0,-1).map(r => r.data.srcip)).size, 5);
  assert.equal(records.filter(r => r.rule.level >= 7).length, 1);
  assert.deepEqual(Object.values(key), ['needs_review']);
});

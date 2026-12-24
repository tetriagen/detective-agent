import test from 'node:test';
import assert from 'node:assert/strict';
import {generate} from './scenarios.mjs';

test('Six isolated tickets with evidence and private labels', () => {
  for (let n = 0; n < 100; n++) {
    const {records, key} = generate('test');
    assert.equal(records.length, 12);
    assert.equal(Object.keys(key).length, 6);
    assert.equal(Object.values(key).filter(x => x === 'true_positive').length, 3);
    assert.equal(Object.values(key).filter(x => x === 'false_positive').length, 3);
    assert.doesNotMatch(JSON.stringify(records), /true_positive|false_positive/);
    for (const host of Object.keys(key)) {
      const pair = records.filter(r => r.agent.name === host);
      assert.deepEqual(pair.map(r => r.rule.level), [3, 8]);
      assert.ok(pair[0].timestamp < pair[1].timestamp);
    }
  }
});

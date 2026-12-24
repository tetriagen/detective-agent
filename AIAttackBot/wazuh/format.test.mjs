import test from 'node:test';
import assert from 'node:assert/strict';
import {formatRun, verify} from './format.mjs';
import {replay} from '../replay.mjs';

test('Simulator to JSON and verification of mock Wazuh exports', () => {
  const id = 'ab12cdef';
  for (let i=0; i<100; i++) {
    const rows = formatRun(id, replay(id).records);
    assert.doesNotMatch(JSON.stringify(rows), /true_positive|false_positive|needs_review/);
    const out = rows.map(data => ({agent:{id:'005'},data,
      rule:data.xs_kind === 'ticket' ? {level:8,id:'11009'+data.xs_case[1]} : {level:3,id:'110081'}}));
    assert.ok(verify(id, out).startsWith('OK'));
    assert.throws(() => verify(id, out.slice(1)));
    assert.throws(() => verify(id, [...out, out[0]]));
    assert.throws(() => verify(id, out.map(a => ({...a,agent:{id:'000'}}))));
    assert.throws(() => verify(id, out.map(a => ({...a,rule:{level:3,id:'110081'}}))));
  }
});

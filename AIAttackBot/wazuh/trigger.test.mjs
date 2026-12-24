import {test} from 'node:test';
import assert from 'node:assert/strict';
import {trigger} from './trigger.mjs';

test('Fixed authenticated replay, denied requests and cooldown', () => {
  let now = 10000;
  const log = [];
  const op = 'operator@example.org';
  const req = {url:'/v1/replay', method:'POST',
    headers:{'tailscale-user-login':op, 'x-xs-action':'replay-six','content-length':'0'}};
  const run = trigger(op, b => log.push(b), () => 'deadcafe', () => now);
  assert.throws(() => trigger(''));
  assert.equal(run({...req,method:'GET'})[0],404);
  assert.equal(run({...req,url:'/v1/replay?test=1'})[0],404);
  for (const [name,value,status] of [['tailscale-user-login','other',403],['x-xs-action','',403],
    ['origin','https://example.org',403],['content-length','2',400],['transfer-encoding','chunked',400]]) {
    assert.equal(run({...req,headers:{...req.headers,[name]:value}})[0],status);
  }
  assert.equal(log.length,0);
  const [status,data] = run(req);
  assert.equal(status,200);
  assert.equal(Object.keys(data.key).length,6);
  const rows = log[0].trim().split('\n').map(x=>JSON.parse(x));
  assert.equal(rows.length,18);
  assert.equal(rows.filter(r=>r.xs_kind==='ticket').length,6);
  assert.doesNotMatch(log[0],/true_positive|false_positive|needs_review/);
  assert.equal(run(req)[0],429);
  assert.equal(log.length,1);
  now += 60000;
  assert.equal(run(req)[0],200);
  assert.equal(trigger(op,()=>{throw Error()},()=> 'deadcafe')(req)[0],503);
});

test('Browser accepts only fixed cases, binds origin, hides key', () => {
  for (const choice of ['all','1','2','3','4','5','6']) {
    let rows = [];
    const run = trigger('operator', batch => { rows = batch.trim().split('\n').map(s=>JSON.parse(s)); },
      () => 'ab12cdef');
    const headers = {'tailscale-user-login':'operator','x-xs-action':'replay-six'};
    const req = {method:'POST',url:'/training/'+choice,headers};
    assert.equal(run(req)[0],403);
    headers.origin='https://example.org';
    assert.equal(run(req)[0],403);
    headers.origin='https://yslpc.tailb370c2.ts.net:9443';
    assert.equal(run({...req,url:'/training/7'})[0],404);
    const [status, data] = run(req);
    assert.equal(status,200);
    assert.equal(data.key, undefined);
    assert.equal(rows.length, choice === 'all' ? 18 : [0,3,4,2,3,4,2][Number(choice)]);
    assert.equal(rows.filter(r=>r.xs_kind==='ticket').length,choice==='all'?6:1);
    assert.doesNotMatch(JSON.stringify(rows),/true_positive|false_positive/);
  }
});

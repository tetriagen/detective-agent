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

test('Browser sends one complete batch and never returns the answer key', () => {
  const batches = [];
  const run = trigger('operator', batch => batches.push(batch), () => 'ab12cdef');
  const headers = {'tailscale-user-login':'operator','x-xs-action':'replay-six'};
  const req = {method:'POST',url:'/training/all',headers};
  assert.equal(run(req)[0],403);
  headers.origin='https://example.org';
  assert.equal(run(req)[0],403);
  headers.origin='https://yslpc.tailb370c2.ts.net:9443';
  for (let i=1; i<=7; i++) assert.equal(run({...req,url:'/training/'+i})[0],404);
  assert.equal(batches.length,0);
  const [status,data] = run(req);
  assert.equal(status,200);
  assert.equal(data.key,undefined);
  assert.equal(data.tickets,6);
  assert.equal(data.written,18);
  assert.equal(run(req)[0],429);
  assert.equal(batches.length,1);
  const rows = batches[0].trim().split('\n').map(s=>JSON.parse(s));
  assert.equal(rows.length,18);
  const tickets = rows.filter(r=>r.xs_kind==='ticket');
  assert.equal(tickets.length,6);
  assert.equal(new Set(tickets.map(r=>r.xs_case)).size,6);
  assert.ok(rows.every(r=>r.xs_run===data.id));
  assert.doesNotMatch(batches[0],/true_positive|false_positive/);
});

import {replay} from '../replay.mjs';
import {formatRun} from './format.mjs';

// No client-supplied records, paths, commands or scenario parameters.
export function trigger(allowed, append, makeId, clock = Date.now) {
  if (!allowed || !allowed.trim()) throw Error('Set XS_OPERATOR to the Tailscale login');
  let next = 0;
  return ({method, url, headers}) => {
    const ui = /^\/training\/(all|[1-6])$/.exec(url);
    if ((!ui && url !== '/v1/replay') || method !== 'POST') return [404, {}];
    if (headers['tailscale-user-login'] !== allowed ||
        headers['x-xs-action'] !== 'replay-six' || (ui ? headers.origin !== 'https://yslpc.tailb370c2.ts.net:9443' : headers.origin !== undefined))
      return [403, {error:'Tailscale operator not authorized'}];
    if (headers['transfer-encoding'] || Number(headers['content-length'] ?? 0) !== 0)
      return [400, {error:'No request body accepted'}];
    const now = clock();
    if (now < next) return [429, {retrySeconds:Math.ceil((next-now)/1000)}];
    const id = makeId();
    const one = ui && ui[1] !== 'all';
    const {records,key} = replay(id, now, Math.random, one ? Number(ui[1])-1 : null);
    const rows = formatRun(id, records).filter(r => !one || r.xs_case === 'C6');
    const batch = rows.map(r => JSON.stringify(r)).join('\n') + '\n';
    next = now + 60000;
    try {
      append(batch);
    } catch {
      return [503, {id, error:'Write failed. Check lab log before retrying.'}];
    }
    if (ui) return [200, {id, written:rows.length, tickets:one ? 1 : 6}];
    return [200, {id, written:rows.length, tickets:Object.keys(key).length, key}];
  };
}

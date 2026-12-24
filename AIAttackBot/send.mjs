import {mkdirSync, writeFileSync} from 'node:fs';

const endpoint = 'https://yslpc.tailb370c2.ts.net:9443/v1/replay';
try {
  const res = await fetch(endpoint, {method:'POST', redirect:'error',
    headers:{'X-XS-Action':'replay-six'}, signal:AbortSignal.timeout(15000)});
  const data = await res.json();
  if (res.status === 429) throw Error('Подождите ' + data.retrySeconds + ' сек.');
  if (!res.ok) throw Error('HTTP ' + res.status + ' ' + (data.id ?? '') + ' ' + (data.error ?? ''));
  const {id, written, tickets, key} = data;
  if (!/^[a-f0-9]{8}$/.test(id) || written !== 18 || tickets !== 6 || Object.keys(key).length !== 6)
    throw Error('Неожиданный ответ приёмника');
  console.log('Учебный журнал: 18 записей, 6 сценариев. ID: ' + id);
  console.log('Проверьте в Wazuh: data.xs_run: "' + id + '" AND data.xs_kind: "ticket"');
  mkdirSync('runs/' + id, {recursive:true});
  writeFileSync('runs/' + id + '/answers.json', JSON.stringify(key,null,2)+'\n',
    {flag:'wx',mode:0o600});
} catch (e) {
  console.error(e.message, e.cause?.message ?? '');
  console.error('Перед повтором проверьте журнал приёмника. Автоповтора нет.');
  process.exitCode = 1;
}

import {mkdirSync, writeFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {generate} from './scenarios.mjs';

import {multi, replay} from './replay.mjs';

import {formatRun} from './wazuh/format.mjs';
const mode = process.argv[2] ?? '--replay';
const run = new Map([['--replay', replay], ['--multi', multi], ['--classic', generate]]).get(mode);
if (!run) throw new Error('Use --replay, --multi or --classic');
const id = randomUUID().slice(0, 8);
const dir = 'runs/' + id;
const {records, key} = run(id);
mkdirSync('runs', {recursive: true});
mkdirSync(dir);
writeFileSync(dir + '/answers.json', JSON.stringify(key, null, 2) + '\n', {mode: 0o600});
writeFileSync(dir + '/alerts.jsonl', records.map(row => JSON.stringify(row)).join('\n') + '\n');
if (mode === '--replay') {
  const rows = formatRun(id, records);
  writeFileSync(dir + '/wazuh.jsonl', rows.map(r => JSON.stringify(r)).join('\n') + '\n');
  console.log('Для Wazuh: ' + dir + '/wazuh.jsonl');
}
console.log('Для офлайн-конвертера: ' + dir + '/alerts.jsonl');
console.log('Только для проверяющего: ' + dir + '/answers.json');

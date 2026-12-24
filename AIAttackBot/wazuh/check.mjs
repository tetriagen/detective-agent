import {readFileSync} from 'node:fs';
import {verify} from './format.mjs';
const [id, path] = process.argv.slice(2);
if (!/^[a-f0-9]{8}$/.test(id) || !path) throw Error('node wazuh/check.mjs RUN_ID export.jsonl');
const raw = readFileSync(path,'utf8').trim();
let events;
try { events = JSON.parse(raw); }
catch { events = raw.split(/\r?\n/).map(line => JSON.parse(line)); }
console.log(verify(id, events.hits?.hits ?? (Array.isArray(events) ? events : [events])));

import {createServer} from 'node:http';
import {readFileSync, appendFileSync, closeSync, constants, fstatSync, openSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {trigger} from './trigger.mjs';

const page = readFileSync(new URL('./training.html', import.meta.url));
const script = readFileSync(new URL('./training.js', import.meta.url));
const path = process.env.XS_LAB_LOG || '/var/log/xs-lab/events.jsonl';
function withLog(fn) {
  // Only append to an existing regular file. Never create a missing mount.
  const fd = openSync(path, constants.O_WRONLY | constants.O_APPEND |
    (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    if (!fstatSync(fd).isFile()) throw Error('Expected regular log file');
    fn(fd);
  } finally { closeSync(fd); }
}
withLog(() => {});
const handle = trigger(process.env.XS_OPERATOR,
  batch => withLog(fd => appendFileSync(fd, batch)),
  () => randomBytes(4).toString('hex'));
createServer({requestTimeout:10000, headersTimeout:5000}, (req,res) => {
  req.resume();
  if (req.method === 'GET' && (req.url === '/' || req.url === '/training.js')) {
    if (req.headers['tailscale-user-login'] !== process.env.XS_OPERATOR) {
      res.writeHead(403); res.end('Tailscale login not authorized'); return;
    }
    const html = req.url === '/';
    res.writeHead(200, {'Content-Type':html ? 'text/html; charset=utf-8' : 'text/javascript',
      'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
      'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"});
    res.end(html ? page : script);
    return;
  }
  const [status, result] = handle(req);
  console.log(new Date().toISOString(), status, result.id ?? '-');
  res.writeHead(status, {'Content-Type':'application/json','Cache-Control':'no-store','Connection':'close'});
  res.end(JSON.stringify(result));
}).listen(18765, '127.0.0.1', () => console.log('Lab receiver: 127.0.0.1:18765'));

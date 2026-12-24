// Minimized observations. Source rows and clock choices are in VALIDATION.md.
// Original hosts, identities and absolute times are deliberately not emitted.
const cases = [
  ['true_positive', 'Process activity near LSASS', [
    [0, 'Sysmon 1: rundll32.exe created, process reference P1.'],
    [53, 'Sysmon 11: P1 created a .dmp file.'],
    [84, 'Sysmon 10: P1 accessed LSASS. Access mask 0x1fffff.']]],
  ['true_positive', 'Activity during a remote session', [
    [0, 'Security 4778: RDP session reconnected.'],
    [8608, 'Sysmon 1: Taskmgr.exe created, process reference P2.'],
    [23339, 'Sysmon 10: P2 accessed LSASS, mask 0x1fffff.'],
    [23340, 'Sysmon 11: P2 created a .dmp file.']]],
  ['true_positive', 'New listening endpoint', [
    [0, 'Security 1102: the Security audit log was cleared.'],
    [3608, 'Security 5154: Windows permitted an application to listen on port 8000.']]],
  ['false_positive', 'Process activity near LSASS', [
    [0, 'Endpoint protection service started, process reference P1.'],
    [53, 'Inventory confirms signed binary and hash match managed endpoint protection policy.'],
    [84, 'P1 queried limited LSASS process information. No dump observed in the monitoring window.']]],
  ['false_positive', 'Activity during a remote session', [
    [0, 'Security 4778: RDP session reconnected.'],
    [8608, 'Sysmon 1: Taskmgr.exe created, process reference P2.'],
    [23339, 'Support case CHG-307 authorizes diagnostics of the frozen demo application.'],
    [23340, 'P2 created a .dmp file for demo-app.exe. No LSASS access observed.']]],
  ['false_positive', 'New listening endpoint', [
    [0, 'Approved release CHG-204 specifies a local health endpoint on port 8000. Signed package matches.'],
    [3608, 'Security 5154: the release service was allowed to listen on loopback port 8000.']]]
];

function row(host, time, title, full_log, alert, source) {
  return {
    timestamp: new Date(time).toISOString().replace('Z', '+0000'),
    agent: {name: host}, data: source ? {srcip: '192.0.2.' + source} : {},
    full_log, synthetic: true,
    rule: {id: alert ? '110071' : '110070', level: alert ? 8 : 3,
      groups: ['lab_simulation'], description: alert ? title : 'Related observation'}
  };
}

export function replay(id, now = Date.now(), random = Math.random, focus = null) {
  const order = cases.slice();
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }
  if (focus !== null) {
    if (!Number.isInteger(focus) || !cases[focus]) throw Error('Unknown training case');
    const pos = order.indexOf(cases[focus]);
    [order[pos], order[5]] = [order[5], order[pos]];
  }
  const records = [], key = {};
  order.forEach(([label, title, trace], i) => {
    const host = 'sim-' + id + '-' + (i + 1);
    key[host] = label;
    const start = now - (5 - i) * 30000 - trace.at(-1)[0];
    trace.forEach(([offset, msg], j) => records.push(
      row(host, start + offset, title, msg, j === trace.length - 1)));
  });
  return {records, key};
}

// Loghub OpenSSH: seconds after 07:00 and source aliases, not real addresses.
const observations = [[465,1],[510,2],[704,3],[823,4],[836,4],[1672,5],[1675,5],[1678,5],[1680,5],[1683,5],[1685,5],[1688,5],[1690,5],[1692,5],[1694,5],[1696,5],[1698,5],[1701,5],[1703,5],[1705,5],[1708,5],[1710,5],[1713,5],[1715,5],[1717,5],[1719,5],[1722,5],[1724,5],[1726,5],[1729,5],[1731,5]];

export function multi(id, now = Date.now()) {
  const host = 'sim-' + id + '-1';
  const records = observations.map(([sec, source]) => row(host,
    now - (1800 - sec) * 1000, '', 'sshd: password authentication failed.', false, source));
  records.push(row(host, now, 'Multiple sources observed',
    '31 failed authentications from 5 source addresses in a 30-minute window.', true));
  return {records, key: {[host]: 'needs_review'}};
}

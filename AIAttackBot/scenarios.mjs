// Synthetic Wazuh-shaped records only. No network access or system commands.
const scenarios = [
  ['true_positive', 'SSH sign-in after failed attempts',
    'SSH: 34 failures in 90s, then a successful login from the same address.',
    'The account owner denied the login. Device is absent from inventory.'],
  ['true_positive', 'Unusual child process',
    'A document viewer launched an unsigned process from a temporary directory.',
    'Endpoint telemetry reports the same process reading a credential store outside its policy.'],
  ['true_positive', 'Outbound data volume',
    'A workstation sent 820 MB to a previously unseen destination.',
    'DLP confirmed restricted payroll data. Destination is outside the approved transfer list.'],
  ['false_positive', 'High connection fan-out',
    'A single source contacted 240 service endpoints in two minutes.',
    'Inventory identifies the source as a managed scanner. Job CHG-204 matches scope and time.'],
  ['false_positive', 'Geographically distant sign-ins',
    'Two logins appeared in different countries within three minutes.',
    'Both sessions used the same device certificate and MFA. The second IP is a corporate VPN exit.'],
  ['false_positive', 'Configuration file modified',
    'Integrity monitoring recorded an SSH configuration change.',
    'Only the idle timeout changed. Signed deployment and checksum match approved change CHG-307.']
];

export function generate(runId, now = Date.now(), random = Math.random) {
  const order = scenarios.slice();
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }
  const records = [], key = {};
  order.forEach(([expected, title, symptom, evidence], i) => {
    const host = 'sim-' + runId + '-' + (i + 1);
    key[host] = expected;
    const data = {srcip: '192.0.2.' + (i + 1), dstuser: 'lab' + (i + 1)};
    // Low-level context followed by one ticket-producing alert.
    [evidence, symptom].forEach((full_log, stage) => {
      const time = now - (11 - 2 * i - stage) * 1000;
      records.push({
        timestamp: new Date(time).toISOString().replace('Z', '+0000'),
        agent: {name: host}, data, full_log, synthetic: true,
        rule: {id: stage ? '110071' : '110070', level: stage ? 8 : 3,
               groups: ['lab_simulation'], description: stage ? title : 'Related observation'}
      });
    });
  });
  return {records, key};
}

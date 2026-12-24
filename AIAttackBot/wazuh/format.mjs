// Only the six-scenario replay. Never send answer keys or forged Wazuh metadata.
export function formatRun(id, records) {
  if (!/^[a-f0-9]{8}$/.test(id) || records.length !== 18) throw Error('Expected a replay run');
  const counts = new Map();
  const rows = records.map((r, n) => {
    const slot = r.agent.name.slice(-1);
    if (!r.synthetic || !/^[1-6]$/.test(slot) || r.agent.name !== 'sim-' + id + '-' + slot)
      throw Error('Unexpected host');
    const kind = r.rule.level === 8 ? 'ticket' : 'context';
    if (kind === 'ticket') counts.set(slot, 1 + (counts.get(slot) || 0));
    return {xs_source:'xs_lab_v1', xs_run:id, xs_case:'C' + slot,
      xs_message:r.full_log, xs_kind:kind, xs_seq:String(n + 1),
      xs_title:r.rule.description, xs_time:r.timestamp, xs_host:r.agent.name};
  });
  if (counts.size !== 6 || [...counts.values()].some(x => x !== 1)) throw Error('Expected six tickets');
  return rows;
}

// Check actual exported manager alerts, not the generator's own input.
export function verify(id, alerts) {
  const events = alerts.map(a => a._source || a)
    .filter(a => a.data?.xs_source === 'xs_lab_v1' && a.data.xs_run === id);
  const sequences = new Set(), tickets = new Set(), agents = new Set();
  for (const {agent, data, rule} of events) {
    if (!agent?.id || String(agent.id) === '000') throw Error('Expected a registered lab agent');
    agents.add(agent.id);
    const c = data.xs_case, seq = Number(data.xs_seq);
    if (!/^C[1-6]$/.test(c) || !Number.isInteger(seq) || seq < 1 || seq > 18 || sequences.has(seq))
      throw Error('Invalid or duplicate event');
    sequences.add(seq);
    const ticket = data.xs_kind === 'ticket';
    if ((!ticket && data.xs_kind !== 'context') ||
        Number(rule.level) !== (ticket ? 8 : 3) ||
        Number(rule.id) !== (ticket ? 110090 + Number(c[1]) : 110081))
      throw Error('Unexpected Wazuh rule for ' + c);
    if (ticket) tickets.add(c);
  }
  if (agents.size !== 1 || events.length !== 18 || tickets.size !== 6 ||
      events.filter(a => a.data.xs_kind === 'ticket').length !== 6 ||
      [...tickets].some(c => !events.some(a => a.data.xs_case === c && a.data.xs_kind === 'context')))
    throw Error('Expected 6 tickets and 12 context alerts for one lab agent. Found ' + events.length + ' records.');
  return 'OK: 6 tickets + 12 context alerts for ' + id;
}

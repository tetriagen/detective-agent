#!/bin/bash
# Порядок важен: сначала журнал (rsyslog), потом службы, которые в него пишут, потом агент Wazuh.
if [ ! -f /var/log/xs-lab/events.jsonl ]; then
  mkdir -p /var/log/xs-lab && touch /var/log/xs-lab/events.jsonl || echo "Training log unavailable" >&2
fi   # канал учебных событий XSSecured
rsyslogd
/usr/sbin/sshd
cron
/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log

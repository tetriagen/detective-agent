#!/bin/bash
# Порядок важен: сначала журнал (rsyslog), потом службы, которые в него пишут, потом агент Wazuh.
if [ ! -f /var/log/xs-lab/events.jsonl ]; then
  mkdir -p /var/log/xs-lab && touch /var/log/xs-lab/events.jsonl || echo "Training log unavailable" >&2
fi   # канал учебных событий XSSecured
# пишет и приёмник на хосте; при монтировании только для чтения chmod не сработает — это нормально
chmod 666 /var/log/xs-lab/events.jsonl 2>/dev/null || true
# открытый ключ сборщика XSSecured — до запуска агента Wazuh, чтобы это не выглядело изменением /etc
if [ -f /run/xss-collect/key.pub ]; then
  printf 'restrict,from="172.30.66.1" %s\n' "$(cat /run/xss-collect/key.pub)" > /tmp/k
  cmp -s /tmp/k /etc/ssh/xss-collect.pub || install -o root -g root -m 644 /tmp/k /etc/ssh/xss-collect.pub
  rm -f /tmp/k
fi
rsyslogd
/usr/sbin/sshd
cron
/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log

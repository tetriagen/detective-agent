#!/bin/bash
# Порядок важен: сначала журнал (rsyslog), потом службы, которые в него пишут, потом агент Wazuh.
rsyslogd
/usr/sbin/sshd
cron
/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log

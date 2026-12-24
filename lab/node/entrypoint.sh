#!/bin/bash
# Порядок как на веб-сервере: журнал, службы, агент Wazuh. На узле базы дополнительно поднимается PostgreSQL
# с выдуманными данными; подключаться по сети к нему может только веб-сервер и только с паролем.
# открытый ключ сборщика XSSecured — до запуска агента Wazuh, чтобы это не выглядело изменением /etc
if [ -f /run/xss-collect/key.pub ]; then
  printf 'restrict,from="172.30.66.1" %s\n' "$(cat /run/xss-collect/key.pub)" > /tmp/k
  cmp -s /tmp/k /etc/ssh/xss-collect.pub || install -o root -g root -m 644 /tmp/k /etc/ssh/xss-collect.pub
  rm -f /tmp/k
fi
rsyslogd
/usr/sbin/sshd
cron
if [ -d /etc/postgresql ]; then
  conf=$(echo /etc/postgresql/*/main)
  grep -q '^# xss-lab' "$conf/postgresql.conf" || {
    printf "# xss-lab\nlisten_addresses = '*'\nlog_connections = on\n" >> "$conf/postgresql.conf"
    echo "host shop shop_app 172.30.66.10/32 scram-sha-256" >> "$conf/pg_hba.conf"
  }
  service postgresql start
  su postgres -c "psql -tAc \"select 1 from pg_roles where rolname='shop_app'\"" | grep -q 1 || {
    su postgres -c psql <<SQL
create role shop_app login password '${DB_PASSWORD}';
create database shop owner shop_app;
\c shop
set role shop_app;
create table customers (id serial primary key, name text, email text);
insert into customers (name, email) select 'Клиент ' || n, 'client' || n || '@example.test' from generate_series(1, 200) n;
SQL
  }
  log=$(echo /var/log/postgresql/*.log)
  grep -q "$log" /var/ossec/etc/ossec.conf ||
    printf '<ossec_config><localfile><log_format>postgresql_log</log_format><location>%s</location></localfile></ossec_config>\n' "$log" >> /var/ossec/etc/ossec.conf
fi
/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log

# Жертва: Ubuntu с SSH, sudo и агентом Wazuh. Учебная машина, специально с ошибками настройки:
# системной учётке backup открыли вход по SSH, дали слабый пароль и лишний sudo.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
ARG WAZUH_VERSION=4.14.11-1
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-server rsyslog sudo cron curl gnupg ca-certificates lsb-release procps netcat-openbsd iproute2 \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=lab-web-01 apt-get install -y wazuh-agent=${WAZUH_VERSION} \
 && rm -rf /var/lib/apt/lists/*

ARG WEBADMIN_PASSWORD
ARG BACKUP_PASSWORD
RUN useradd -m -s /bin/bash -G sudo webadmin && echo "webadmin:${WEBADMIN_PASSWORD}" | chpasswd \
 && usermod -s /bin/bash -d /home/backup -m backup && chown -R backup:backup /home/backup \
 && echo "backup:${BACKUP_PASSWORD}" | chpasswd \
 && echo "backup ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/90-backup && chmod 440 /etc/sudoers.d/90-backup \
 && mkdir -p /run/sshd \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i '/imklog/s/^/#/' /etc/rsyslog.conf

# Сборщик XSSecured: вход только по ключу и только ради одного скрипта, который ничего не меняет
COPY xss-collect /usr/local/sbin/xss-collect
RUN useradd -r -m -d /var/lib/xsscollect -s /bin/sh xsscollect && chmod 755 /usr/local/sbin/xss-collect \
 && printf 'Defaults!/usr/local/sbin/xss-collect !syslog, !pam_session\nxsscollect ALL=(root) NOPASSWD: /usr/local/sbin/xss-collect ""\n' > /etc/sudoers.d/80-xsscollect \
 && chmod 440 /etc/sudoers.d/80-xsscollect && visudo -cq \
 && printf 'Match User xsscollect\n  AuthorizedKeysFile /etc/ssh/xss-collect.pub\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  DisableForwarding yes\n  PermitTTY no\n  ForceCommand sudo -n /usr/local/sbin/xss-collect\n' > /etc/ssh/sshd_config.d/80-xsscollect.conf

COPY ossec-extra.conf /tmp/ossec-extra.conf
RUN cat /tmp/ossec-extra.conf >> /var/ossec/etc/ossec.conf && rm /tmp/ossec-extra.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

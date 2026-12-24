# Машина атакующего: сюда по SSH заходят участники команды и отсюда атакуют машины стенда.
# Обычные учётки без sudo; root по SSH закрыт. Учебные инструменты — только для стенда.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-server openssh-client sshpass nmap hydra curl netcat-openbsd postgresql-client \
      iputils-ping dnsutils procps less nano ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd players && mkdir -p /run/sshd \
 && printf '%s\n' 'PermitRootLogin no' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' \
      'AllowGroups players' 'MaxAuthTries 3' 'X11Forwarding no' 'AllowTcpForwarding no' 'PermitTunnel no' \
      > /etc/ssh/sshd_config.d/10-lab.conf
COPY motd /etc/motd
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

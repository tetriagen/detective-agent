# Клиент стенда: SSH-клиент и sshpass. Из него ходят и администратор, и атакующий — отличаются только адресом и поведением.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client sshpass && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]

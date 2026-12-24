# Остальные машины стенда на той же основе, что и веб-сервер, но без слабых учёток.
#   NODE_NAME — имя узла в Wazuh; PACKAGES — что доставить сверху (для базы: postgresql).
FROM base
ARG NODE_NAME
ARG PACKAGES=""
RUN if [ -n "$PACKAGES" ]; then apt-get update && apt-get install -y --no-install-recommends $PACKAGES && rm -rf /var/lib/apt/lists/*; fi
# учётке backup здесь не нужны ни пароль, ни sudo
RUN rm /etc/sudoers.d/90-backup && usermod -L -s /usr/sbin/nologin backup \
 && sed -i "s#<agent_name>lab-web-01</agent_name>#<agent_name>${NODE_NAME}</agent_name>#" /var/ossec/etc/ossec.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

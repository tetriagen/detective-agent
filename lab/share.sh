#!/bin/bash
# Общий стенд для команды: Docker + Tailscale + стенд Wazuh + агент. Запускать обычным пользователем, не через sudo.
# Повторный запуск безопасен. Закрыть доступ: sudo tailscale serve reset
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" -ne 0 ] || { echo "запустите без sudo: пароль спросят сами команды" >&2; exit 1; }
WAZUH="${WAZUH_HOME:-$HOME/wazuh-runtime/single-node}"
[ -f "$WAZUH/docker-compose.yml" ] || { echo "нет $WAZUH — нужен wazuh-docker v4.14.11" >&2; exit 1; }
# порт без 127.0.0.1 был бы виден всей сети, а у Wazuh пароль по умолчанию
if grep -E '^\s+- "?[0-9]+:[0-9]+' "$WAZUH/docker-compose.yml"; then
  echo "эти порты Wazuh открыты наружу — допишите перед ними 127.0.0.1: в $WAZUH/docker-compose.yml" >&2; exit 1
fi
python3 -c "from detective import auth; import sys; sys.exit(not auth.has_users())" ||
  { echo "сначала создайте себе логин: python3 run.py --add-user ИМЯ --role analyst" >&2; exit 1; }

sudo pacman -S --needed docker docker-compose docker-buildx tailscale
sudo systemctl enable --now docker tailscaled
id -nG "$USER" | grep -qw docker || sudo usermod -aG docker "$USER"
tailscale status >/dev/null 2>&1 || sudo tailscale up      # покажет ссылку для входа

sudo -u "$USER" -H ./lab/lab.sh up                         # через sudo группа docker действует сразу, без перезахода
./start.sh
sudo tailscale serve --bg 8080
tailscale serve status

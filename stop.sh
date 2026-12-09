#!/usr/bin/env bash
# XSSecured — остановить агента и n8n, запущенных через ./start.sh (или вручную на тех же портах).
set -u
cd "$(dirname "$0")"

stop_port() {  # stop_port порт шаблон-команды название
  local pid
  pid=$(ss -ltnp 2>/dev/null | grep ":$1 " | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
  if [ -z "$pid" ]; then echo "  · $3 не запущен"; return; fi
  if ! ps -o args= -p "$pid" | grep -q "$2"; then echo "  ! на порту $1 чужая программа — не трогаю"; return; fi
  kill "$pid"
  for _ in $(seq 1 10); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
  echo "  ✓ $3 остановлен"
}

echo "XSSecured — остановка"
stop_port 8080 "run.py --serve" "Агент"
stop_port 5678 "n8n" "n8n"
rm -f logs/agent.pid logs/n8n.pid

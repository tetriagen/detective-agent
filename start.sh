#!/usr/bin/env bash
# XSSecured — запуск одной командой: агент с веб-интерфейсом + n8n, с проверкой готовности.
#   ./start.sh               — проверить и запустить всё
#   ./start.sh --skip-claude — не проверять Claude (не тратит запрос к модели)
# Остановить: ./stop.sh
set -u
cd "$(dirname "$0")"

AGENT_PORT=8080
N8N_PORT=5678
N8N_HOME="${N8N_HOME:-$HOME/n8n-runtime}"
NODE_BIN="${NODE_BIN:-$HOME/n8n-node22/node_modules/node/bin}"
LOG=logs
mkdir -p "$LOG"

ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$1"; }
fail() { printf '  \033[31m✗\033[0m %s\n' "$1"; }
busy() { ss -ltn 2>/dev/null | grep -q ":$1 "; }
pid_on() { ss -ltnp 2>/dev/null | grep ":$1 " | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2; }
wait_http() {  # wait_http URL секунд
  for _ in $(seq 1 "$2"); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 2 "$1")" = 200 ] && return 0
    sleep 1
  done
  return 1
}

echo "XSSecured — проверка и запуск"
problems=0

# 1. Python
if command -v python3 >/dev/null; then ok "Python $(python3 -V 2>&1 | cut -d' ' -f2)"; else fail "нет python3"; exit 1; fi

# 2. Данные
if [ -d datasets/raw ]; then ok "Настоящие логи атак на месте (datasets/raw)"
else warn "datasets/raw не найден — будут только демо-тикеты"; fi

# 3. Пользователи (без них в интерфейс не войти)
if python3 -c "from detective import auth; import sys; sys.exit(0 if auth.has_users() else 1)" 2>/dev/null; then
  ok "Пользователи заведены"
else
  fail "Нет пользователей — создайте: python3 run.py --add-user ИМЯ --role analyst"; problems=$((problems+1))
fi

# 4. Claude Code
if [ "${1:-}" = "--skip-claude" ]; then
  warn "Проверка Claude пропущена"
else
  CLAUDE=$(python3 -c "from detective.backends.claude_cli import find_claude; print(find_claude())" 2>/dev/null)
  if [ -z "$CLAUDE" ]; then
    fail "Claude Code не найден — агент будет разбирать тикеты правилами"; problems=$((problems+1))
  else
    R=$(cd /tmp && timeout 90 "$CLAUDE" -p "ok" --model sonnet --output-format json --no-session-persistence \
          --tools "" --strict-mcp-config --setting-sources "" 2>/dev/null)
    MSG=$(printf '%s' "$R" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin); print("" if not d.get("is_error") else d.get("result","ошибка"))
except Exception: print("нет ответа")' 2>/dev/null)
    if [ -z "$MSG" ]; then ok "Claude отвечает"
    else fail "Claude не отвечает: $MSG — агент будет разбирать тикеты правилами"; problems=$((problems+1)); fi
  fi
fi

# 5. Агент и веб-интерфейс
if busy $AGENT_PORT; then
  if ps -o args= -p "$(pid_on $AGENT_PORT)" 2>/dev/null | grep -q "run.py --serve"; then ok "Агент уже запущен"
  else fail "Порт $AGENT_PORT занят другой программой"; exit 1; fi
else
  nohup python3 run.py --serve $AGENT_PORT > "$LOG/agent.log" 2>&1 &
  echo $! > "$LOG/agent.pid"
  if wait_http "http://127.0.0.1:$AGENT_PORT/login" 20; then ok "Агент запущен (лог: $LOG/agent.log)"
  else fail "Агент не поднялся — смотрите $LOG/agent.log"; exit 1; fi
fi

# 6. n8n (необязателен: без него ответные действия выполняются на локальной заглушке)
if busy $N8N_PORT; then
  ok "n8n уже запущен"
elif [ -x "$NODE_BIN/node" ] && [ -f "$N8N_HOME/node_modules/n8n/bin/n8n" ]; then
  KEY=$(python3 -c "from detective import auth; print(auth.service_key())")
  ( cd "$N8N_HOME" && PATH="$NODE_BIN:$PATH" N8N_DIAGNOSTICS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false \
      N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_LISTEN_ADDRESS=127.0.0.1 \
      N8N_BLOCK_ENV_ACCESS_IN_NODE=false XSS_SERVICE_KEY="$KEY" nohup node node_modules/n8n/bin/n8n start > "$OLDPWD/$LOG/n8n.log" 2>&1 &
    echo $! > "$OLDPWD/$LOG/n8n.pid" )
  if wait_http "http://127.0.0.1:$N8N_PORT/healthz" 120; then
    for _ in $(seq 1 15); do  # workflow активируются через несколько секунд после старта
      n=$(grep -c "Activated workflow" "$LOG/n8n.log" 2>/dev/null)
      [ "${n:-0}" -ge 3 ] && break; sleep 1
    done
    ok "n8n запущен, активных workflow: ${n:-0} (лог: $LOG/n8n.log)"
  else
    warn "n8n не поднялся за 2 минуты — ответные действия пойдут на локальную заглушку"; problems=$((problems+1))
  fi
else
  warn "n8n не установлен — ответные действия пойдут на локальную заглушку"
fi

echo
echo "  Интерфейс:  http://127.0.0.1:$AGENT_PORT"
busy $N8N_PORT && echo "  n8n:        http://localhost:$N8N_PORT"
if [ "$problems" -gt 0 ]; then echo; warn "Есть предупреждения ($problems) — см. выше"; fi
echo "  Остановить: ./stop.sh"

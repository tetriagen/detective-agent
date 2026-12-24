#!/bin/bash
# Учётки участников — из /players/players.txt (имя:хеш пароля), его ведёт lab.sh player. Пароли там не лежат.
sync_players() {
  [ -f /players/players.txt ] || return 0
  while IFS=: read -r name hash; do
    [[ $name =~ ^[a-z][a-z0-9_-]{1,30}$ && -n $hash ]] || continue
    if ! id "$name" >/dev/null 2>&1; then
      useradd -m -s /bin/bash -G players "$name"
    elif ! id -nG "$name" | grep -qw players; then
      continue          # системную учётку не трогаем
    fi
    usermod -p "$hash" "$name"
  done < /players/players.txt
  # кого убрали из списка — блокируем
  for u in $(getent group players | cut -d: -f4 | tr , ' '); do
    grep -q "^$u:" /players/players.txt || usermod -L "$u"
  done
}
[ "${1:-}" = sync ] && { sync_players; exit 0; }
sync_players
exec /usr/sbin/sshd -D -e

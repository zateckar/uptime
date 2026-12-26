#!/usr/bin/env bash
# Runs an image as compose.yaml does and checks what only works in a container.
set -euo pipefail
image=$1
dir=$(mktemp -d)
name=uptime-smoke-$$
opts=(--read-only --cap-drop ALL --security-opt no-new-privileges -v "$name:/data" -v "$dir/key:/key:ro" -v "$dir/new:/new:ro"
  -e MONITOR_URL=http://localhost:8080 -e MONITOR_KEY_FILE=/key)
clean() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
openssl rand -base64 32 >"$dir/key"
openssl rand -base64 32 >"$dir/new"
chmod 755 "$dir" && chmod 644 "$dir/key" "$dir/new"

start() {
  docker run -d --name "$name" "${opts[@]}" -p 127.0.0.1::8080 --health-interval 1s "$image" >/dev/null
  for _ in $(seq 30); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$name")" = healthy ] && return
    sleep 1
  done
  docker logs "$name"
  echo "not healthy" >&2
  exit 1
}
page() { curl -sS -o "$dir/body" -w '%{http_code}' -H 'Host: localhost:8080' "$@"; }
expect() { [ "$2" = "$3" ] || { echo "$1: got $2, want $3" >&2; exit 1; }; echo "ok   $1"; }

start
url=http://$(docker port "$name" 8080 | head -1)
expect "runs as a user without rights" "$(docker inspect -f '{{.Config.User}}' "$name")" 65532:65532
expect "sign-in page" "$(page "$url/login")" 200
expect "another host name is refused" "$(curl -sS -o /dev/null -w '%{http_code}' "$url/login")" 421
token=$(docker logs "$name" 2>&1 | sed -n 's/.*token=\([A-Za-z0-9_-]*\).*/\1/p')
password=$(openssl rand -hex 16)
expect "first account" "$(page --data-urlencode "token=$token" -d name=T -d login=tester -d "password=$password" -d workspace=W "$url/setup")" 303
expect "setup is closed" "$(page "$url/setup?token=$token")" 404
if docker exec "$name" /bin/sh -c true 2>/dev/null; then echo "the image has a shell" >&2; exit 1; fi

docker exec "$name" /monitor backup - >"$dir/backup.db"
docker rm -f "$name" >/dev/null
docker run --rm -i "${opts[@]}" "$image" restore - <"$dir/backup.db"
docker run --rm "${opts[@]}" -e MONITOR_NEW_KEY_FILE=/new "$image" rotate-key
cp "$dir/new" "$dir/key"
start
url=http://$(docker port "$name" 8080 | head -1)
expect "sign-in after restore and key change" "$(page -d login=tester -d "password=$password" "$url/login")" 303
docker stop -t 15 "$name" >/dev/null
expect "stops cleanly" "$(docker inspect -f '{{.State.ExitCode}}' "$name")" 0

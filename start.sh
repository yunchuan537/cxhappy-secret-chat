#!/usr/bin/env sh
# 创想.密聊 一键启动（Linux / macOS，适合线上部署）
# 默认对外监听 0.0.0.0：网页 38601，网关 38602 / 38603；对端互联走本机回环。
# 可通过环境变量覆盖：HOST、PUBLIC_HOST、WEB_PORT、GW1_PORT、GW2_PORT
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="$ROOT/gateway/cxhappy-gateway"

HOST="${HOST:-0.0.0.0}"
PUBLIC_HOST="${PUBLIC_HOST:-183.129.231.254}"
WEB_PORT="${WEB_PORT:-38601}"
GW1_PORT="${GW1_PORT:-38602}"
GW2_PORT="${GW2_PORT:-38603}"

if [ ! -x "$BIN" ]; then
  echo "[1/3] 编译 Go 网关 ..."
  (cd "$ROOT/gateway" && go build -o cxhappy-gateway .)
fi

echo "[2/3] 启动转发网关 $GW1_PORT / $GW2_PORT（仅内存转发，零落盘）..."
(cd "$ROOT/gateway" && PORT="$GW1_PORT" HOST="$HOST" NAME=gw1 \
  PEERS="ws://127.0.0.1:$GW2_PORT" PUBLIC_URL="ws://$PUBLIC_HOST:$GW1_PORT" "$BIN") &
PID1=$!
(cd "$ROOT/gateway" && PORT="$GW2_PORT" HOST="$HOST" NAME=gw2 \
  PEERS="ws://127.0.0.1:$GW1_PORT" PUBLIC_URL="ws://$PUBLIC_HOST:$GW2_PORT" "$BIN") &
PID2=$!

echo "[3/3] 启动网页版 $WEB_PORT ..."
(cd "$ROOT/web" && PORT="$WEB_PORT" HOST="$HOST" node server.mjs) &
PID3=$!

trap 'kill $PID1 $PID2 $PID3 2>/dev/null' INT TERM
wait

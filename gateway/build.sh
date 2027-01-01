#!/usr/bin/env sh
# 编译 Go 网关（Linux / macOS）：产出 gateway/cxhappy-gateway
# 交叉编译示例： GOOS=linux GOARCH=amd64 sh build.sh   （在 Windows / macOS 上产出 Linux 可执行文件）
set -e
cd "$(dirname "$0")"
go build -o cxhappy-gateway .
echo "已生成：$(pwd)/cxhappy-gateway"

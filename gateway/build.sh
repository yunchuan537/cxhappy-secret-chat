#!/usr/bin/env sh
# 编译 Go 网关（Linux / macOS）：产出 gateway/cxhappy-gateway
# 交叉编译示例： GOOS=linux GOARCH=amd64 sh build.sh   （在 Windows / macOS 上产出 Linux 可执行文件）
# 版本号单一来源：version.go（--version 参数 / 启动日志 / GET /version）
set -e
cd "$(dirname "$0")"
APPVER=$(grep 'appVersion  =' version.go | sed 's/.*"\(.*\)".*/\1/')
go build -o cxhappy-gateway .
echo "已生成：$(pwd)/cxhappy-gateway（版本 $APPVER）"
echo "查看版本：./cxhappy-gateway --version"

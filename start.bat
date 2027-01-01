@echo off
rem 创想.密聊 一键本地启动（Windows）：单网关 38602 + 网页版 38601，仅本机可访问
rem 注意：本文件为 GBK + CRLF 编码（cmd 批处理要求），请勿用 UTF-8 工具直接改写
set ROOT=%~dp0
cd /d "%ROOT%"

if not exist "gateway\cxhappy-gateway.exe" (
  echo [1/3] 编译 Go 网关 ...
  pushd gateway
  call go build -o cxhappy-gateway.exe .
  popd
)
if not exist "gateway\cxhappy-gateway.exe" (
  echo 未找到 Go 工具链：请先安装 Go 1.22+ 并加入 PATH，再重新运行本脚本。
  pause
  exit /b 1
)

echo [2/3] 启动转发网关 38602 ...
start "CXK-GW1" /D "%ROOT%gateway" cmd /k "set PORT=38602& set HOST=127.0.0.1& set NAME=gw1& cxhappy-gateway.exe"

echo [3/3] 启动网页版 38601 ...
start "CXK-WEB" /D "%ROOT%web" cmd /k "set PORT=38601& set HOST=127.0.0.1& node server.mjs"

timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:38601/"
echo 已启动：网页 http://127.0.0.1:38601/  · 网关 ws://127.0.0.1:38602
echo 网关为纯内存转发，不存储任何用户数据；关闭窗口即退出。

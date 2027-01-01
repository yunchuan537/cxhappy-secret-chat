@echo off
rem 编译 Go 网关（Windows）：产出 gateway\cxhappy-gateway.exe
rem 版本号单一来源：version.go（--version 参数 / 启动日志 / Windows 文件属性 / GET /version）
rem 注意：本文件为 GBK + CRLF 编码（cmd 批处理要求），请勿用 UTF-8 工具直接改写
cd /d "%~dp0"
set APPVER=unknown
for /f "tokens=3 delims= " %%a in ('findstr /C:"appVersion" version.go') do set APPVER=%%~a
set APPVER=%APPVER:"=%
rem versioninfo.syso：Windows 文件属性里的版本号。版本升级后如需更新文件属性，先改 versioninfo.json，
rem 再用 goversioninfo 重新生成：go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest
go build -o cxhappy-gateway.exe .
if errorlevel 1 (
  echo 编译失败：请确认已安装 Go 1.22+ 并加入 PATH
  exit /b 1
)
echo 已生成：%cd%\cxhappy-gateway.exe（版本 %APPVER%）
echo 查看版本：cxhappy-gateway.exe --version

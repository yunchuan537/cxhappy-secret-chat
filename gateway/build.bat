@echo off
rem 编译 Go 网关（Windows）：产出 gateway\cxhappy-gateway.exe
chcp 65001 >nul
cd /d "%~dp0"
go build -o cxhappy-gateway.exe .
if errorlevel 1 (
  echo 编译失败：请确认已安装 Go 1.22+ 并加入 PATH
  exit /b 1
)
echo 已生成：%cd%\cxhappy-gateway.exe

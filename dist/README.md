# 构件库 · 创想.密聊（创想happy 第 001 款）v1.0.0

本目录存放**编译后可直接使用**的软件构件，与仓库源码同一提交、版本一致。

## 网关（cxhappy-gateway）

| 文件 | 平台 | 用法 |
| --- | --- | --- |
| `cxhappy-gateway-windows-amd64.exe` | Windows 64 位 | 直接双击或命令行运行 |
| `cxhappy-gateway-linux-amd64` | Linux x86_64 | `chmod +x` 后运行 |
| `cxhappy-gateway-linux-arm64` | Linux ARM64（树莓派 / ARM 云主机 / NAS） | `chmod +x` 后运行 |
| `cxhappy-gateway-macos-amd64` | macOS Intel | `chmod +x` 后运行 |
| `cxhappy-gateway-macos-arm64` | macOS Apple Silicon (M 系列) | `chmod +x` 后运行 |

首次运行 macOS / Linux 可能需要放行：`chmod +x cxhappy-gateway-*`；
macOS 如提示「无法验证开发者」：系统设置 → 隐私与安全性 → 仍要打开，或 `xattr -d com.apple.quarantine cxhappy-gateway-*`。

常用启动参数（全部可选）：

```bash
PORT=38602 NAME=gw1 PEERS=ws://127.0.0.1:38603 PUBLIC_URL=ws://你的公网IP:38602 ./cxhappy-gateway
```

- `PORT` 监听端口（默认 38602）；`HOST` 监听地址（默认 0.0.0.0）
- `PEERS` 互联的其他网关（逗号分隔，跨网关互通）
- `PUBLIC_URL` 对外公布的地址（进入客户端 Top5 推荐）
- `MAX_FILE_MB` 单文件上限（默认 20，1~200）；`LIMIT_REASON` 超限说明文案
- `ADMIN_PASS` / `ADMIN_PASS_HASH` 创世者配置口令（详见仓库 README）

健康检查：`curl http://127.0.0.1:38602/health`；版本与升级记录：`curl http://127.0.0.1:38602/version`。

## App / 网页版

| 文件 | 说明 |
| --- | --- |
| `cxhappy-web-v1.0.0.zip` | 网页在线版（PWA）静态文件，任何静态服务器解压即可用；也是 Capacitor App 的同源代码 |
| `cxhappy-app-debug-v1.0.0.apk` | Android 安装包（Debug 签名，直接安装） |

- 网页版本地运行：解压后 `node server.mjs`（需 Node 18+），或用任意静态服务器托管后用「我的 → 网关」连接任一网关。
- APK 为 Debug 签名：安装时允许「未知来源」即可；正式分发建议用仓库 `app/build-apk.bat` 以自己的签名重新打包。

## 版本

当前构件版本 **v1.0.0**（2027-01-01），升级记录见仓库根目录 `CHANGELOG.md`，或运行中的网关 `GET /version`。

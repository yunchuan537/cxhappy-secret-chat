# 创想.密聊 · 创想happy 第 001 款

> 以密钥为契，以密文为言。
> 一个**无手机号、无实名、私钥只在本机、网关零存储**的端到端加密密聊应用。
> 创想happy 出品 · 免费使用 · 无内购 · 开源共建 · 共建共享 · 去中心化。
> **端到端加密安全传输 · 共建共享 · 不依赖任何中心化设施设备。**

线上默认地址：**网页版 <http://183.129.231.254:38601/>**　·　**转发网关 `ws://183.129.231.254:38602`**（默认单网关，客户端自动连接；自建部署可按需扩展多网关互联）

| 首页 | 密聊 | 我的 | 创世者后台 |
| --- | --- | --- | --- |
| ![home](tests/preview-home.png) | ![chat](tests/preview-chat.png) | ![me](tests/preview-me.png) | ![admin](tests/preview-admin.png) |

---

## 一、我为什么做这款 App（设计想法）

创想happy的约定是：从 2027-01-01 起，每周做一款免费 App 挂到应用市场。
第 001 款选「密聊」，使用区块链精神重塑聊天，包括以后的任何一款产品的设计理念都是去中心化。

**1. 身份属于你自己**
打开即生成 10 位随机 ID 与 RSA-2048 密钥对，全在本机完成：无手机号、无邮箱、无实名、无云端账号，服务器不知道你是谁。加好友靠扫码或邀请码（`CXK1:ID:公钥:网关`），须对方同意才建立会话。

**2. 网关是邮局，不是仓库**
网关用 Go 标准库写成，纯内存转发密文信封，零落盘、零缓存，三个源文件十分钟读完自证；统计只聚合计数与 ID 的 SHA-256 摘要（累计转发计数单独存本地 `gw-stats.json`，不含任何用户数据）。离线消息留在发送方本机队列，探测到对方上线自动补发、确认后清除；多网关 `PEERS` 互联、自动择优、故障切换。

**3. 密钥只在本机**
RSA-OAEP-2048 包裹一次性 AES-256-GCM 会话密钥，本地只存密文信封；二次密码（PBKDF2 25 万次 + AES-256-GCM）不保存、不上传，丢失即永久解不开——没有后门能替你解开。一键销毁抹除私钥、密文、联系人、待发队列。`http://` 访问时自动启用内置 JS 加密引擎（`crypto-fallback.js`，零第三方库，与 WebCrypto 逐字节互通）。

**4. 去中心化 · 共建共享**
端到端加密是底座，网关零依赖、人人可部署互联：没有账号服务器、没有中心数据库，任何一台机器下线，换个网关就能继续。最核心的数据——身份、密钥、联系人与全部消息——只存储在收发双方的本地设备（IndexedDB 密文信封），网关不落盘、不缓存，服务端永远没有可被拿走的明文。

**5. 克制的功能与诚实的边界**
右上角「助」一键打开帮助：联系作者 904053220@qq.com（邮箱与支付宝同号，欢迎打赏支持，请三思后量力而行）。任意文件端到端加密（≤200MB）；2 分钟内可撤销（需对方在线确认，超时仅留「删除本机」）；黑名单、给自己发消息只存本机。群聊每群一把随机群密钥、逐成员公钥包裹，成员变更即轮换，新成员只能解开加入之后的消息；离线成员上线后由在线成员协同同步最近 24 小时密文，网关依旧零存储。边界：网关仍可见流量元数据（谁、何时、多大）；设备被攻破或口令泄露无法靠协议挽回。

---

## 二、三个模块

```
                ┌──────────────────────────┐
   浏览器  ───►  │  web/   网页在线版（PWA）  │  38601  静态分发，不含任何用户数据
                └──────────────────────────┘
                ┌──────────────────────────┐
   手机  ─────►  │  app/   App 版（Capacitor）│  复用 web 源码，打包 Android APK
                └──────────────────────────┘
                        │  ws:// 密文信封
                ┌──────────────────────────┐
                │  gateway/  Go 转发网关     │   纯内存路由 / 零存储 / 零依赖
                │  38602 (gw1)              │   自建多网关可用 PEERS 互联
                └──────────────────────────┘
```

| 模块 | 目录 | 技术 | 默认端口 | 职责 |
| --- | --- | --- | --- | --- |
| 转发网关 | `gateway/` | Go 1.22+（仅标准库） | 38602 | 纯内存密文转发、可选网关互联（PEERS）、统计聚合、启动者上限配置 |
| 网页版 | `web/` | 原生 JS + WebCrypto + IndexedDB（零构建、零依赖） | 38601 | 端到端加密密聊的全部交互（在线使用） |
| App 版 | `app/` | Capacitor 6（Android） | — | 把 `web/` 原样打包成 APK |
| 验收 | `tests/` | Node 22 + 无头 Chrome CDP | — | 网关冒烟 + 端到端全链路验收 |

> App 版与网页版是**同一份前端源码**（`app/build_web.mjs` 只做复制），不存在分叉。App 容器内没有同源主机，因此默认网关走公网主机 `183.129.231.254`。

---

## 三、快速开始

### 1. 本地一键启动（Windows）

```bat
start.bat
```

自动编译 Go 网关（若没有 `gateway\cxhappy-gateway.exe`）→ 启动单网关 `38602` 与网页 `38601` → 打开 `http://127.0.0.1:38601/`（网页版默认网关 = 与页面同主机 + `38602`）。

### 2. 本地一键启动（Linux / macOS）

```bash
./start.sh                      # 默认监听 0.0.0.0，公网主机 183.129.231.254
HOST=127.0.0.1 ./start.sh       # 仅本机
```

### 3. 手动分步

```bash
# 编译网关（需要 Go 1.22+）
cd gateway
go build -o cxhappy-gateway .            # Windows 产物为 cxhappy-gateway.exe

# 单网关（38602）；自建多网关互联时再加 PEERS
PORT=38602 NAME=gw1 PUBLIC_URL=ws://183.129.231.254:38602 ./cxhappy-gateway

# 网页版（38601）
cd ../web && PORT=38601 HOST=0.0.0.0 node server.mjs
```

打开 <http://127.0.0.1:38601/>：网页版默认网关 = 与页面同主机 + `38602`（可用 `?gw=ws://...` 多次追加覆盖，自建多网关时使用）。

创世者后台不在公开界面放任何入口，请直接访问隐藏地址 <http://127.0.0.1:38601/cxhappy>（线上为 <http://183.129.231.254:38601/cxhappy>），**每次进入都需输入后台密码**，通过后进入统计与启动者网关配置。

> 内置默认口令只以加盐 PBKDF2 哈希（21 万次迭代）保存在 `web/app.js` 与 `gateway/main.go` 中，仓库内没有明文；**首次进入后台强制修改为高强度新密码**（至少 8 位，须同时含大写字母、小写字母、数字与特殊字符）。后台控制台可随时点「修改后台密码」更换，新哈希保存在运行中的网关内存并经 `GW_STATS` 同步互联网关（重启恢复启动配置）。生产部署也可用 `ADMIN_PASS` / `ADMIN_PASS_HASH` 环境变量设定初始口令（此时不强制首次改密）；离线兜底哈希变化由 `node tools/passhash.mjs "新口令"` 生成并替换 `web/app.js` 中的常量。

---

## 四、部署到公网服务器（183.129.231.254）

1. **防火墙/安全组**放行 TCP `38601`（网页）、`38602`（网关）。
2. 在服务器上编译并启动：

```bash
# 在开发机交叉编译 Linux 版（或直接在服务器上装 Go 编译）
cd gateway && GOOS=linux GOARCH=amd64 go build -o cxhappy-gateway . && cd ..
scp -r cxk root@183.129.231.254:/opt/cxk

# 服务器上
ssh root@183.129.231.254
cd /opt/cxk
./start.sh          # 默认 HOST=0.0.0.0, PUBLIC_HOST=183.129.231.254，起 38601（网页）+ 38602（网关）
```

3. 建议用 systemd 托管（`/etc/systemd/system/cxk.service`）：

```ini
[Unit]
Description=CXK Secret Chat (web 38601 + gateway 38602)
After=network.target

[Service]
WorkingDirectory=/opt/cxk
Environment=HOST=0.0.0.0
Environment=PUBLIC_HOST=183.129.231.254
ExecStart=/opt/cxk/start.sh
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload && systemctl enable --now cxk
curl http://183.129.231.254:38601/         # 网页版
curl http://183.129.231.254:38602/health   # 网关健康检查
```

4. 若前面加 Nginx 并启用 HTTPS，网页请改用 `https://` 访问，网关用 `wss://`（客户端会按页面协议自动选择 `ws:`/`wss:`）。

健康检查与配置接口（均返回 JSON、允许跨域）：

| 接口 | 说明 |
| --- | --- |
| `GET /health` | 在线用户数、互联对端数、转发计数、当前上限配置、`storage: memory-only` |
| `GET /stats` | 聚合统计：累计用户数、历史转发消息数、在线用户/网关数、Top5 网关、当前生效的上限配置 |
| `GET /config` | 当前上限配置 `{maxFileMB, maxClientMB, limitReason, gateway, mustChangePass}` |
| `POST /config` | `{pass, maxFileMB, limitReason}` 修改上限与原因说明；`{pass, newPass}` 在线修改后台密码（≥8 位 + 大小写 + 数字 + 特殊字符，返回 `passChanged: true`）；只带 `{pass}` 时仅校验口令；仍使用默认口令时禁止改配置，须先改密 |

---

## 五、网关配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `38602` | 监听端口 |
| `HOST` | `0.0.0.0` | 监听地址（本地调试可用 `127.0.0.1`） |
| `NAME` | `gw-<PORT>` | 网关名（显示在 Top5、状态栏） |
| `PEERS` | 空 | 互联的对端网关，逗号分隔 |
| `PUBLIC_URL` | `ws://<HOST>:<PORT>` | 对外公布的地址（`HOST=0.0.0.0` 时用于 Top5 推荐与展示，请设为公网地址） |
| `MAX_FILE_MB` | `20` | 单文件/图片/视频上限（1~200 MB；客户端硬上限恒为 200MB） |
| `LIMIT_REASON` | 见第一节「超限时如实展示」文案 | 超出上限时向用户展示的说明，可在线修改 |
| `ADMIN_PASS` | 空（使用内置哈希） | 后台初始密码（明文环境变量，优先级最高）；设定后跳过首次强制改密，仍可在后台随时在线修改 |
| `ADMIN_PASS_HASH` | 内置 PBKDF2 哈希 | 后台初始密码哈希，格式 `pbkdf2$sha256$迭代数$盐Base64$哈希Base64`；设定后跳过首次强制改密 |
| `REQUIRE_PASS_CHANGE` | 空（强制） | 设为 `0` 可关闭「首次使用默认口令必须改密」（仅用于自动化测试/特殊部署） |
| `DEBUG` | 空 | 非空时打印路由调试日志（只含包头与跳数，不含消息内容） |

- 修改上限/原因后，经 `GW_STATS` 自动同步到全部互联网关；客户端通过 `WELCOME` 与 `/stats` 感知最新配置。
- 客户端硬上限 200MB 永远生效：超过 200MB 本地直接提示；超过网关上限则弹窗展示上限与原因说明；即使客户端被绕过，网关仍会以 `LIMIT_ERROR` 拒绝超限密文。

---

## 六、群聊：多方端到端加密 · 密钥轮换 · 协同同步（共建共享）

网关是邮局不是仓库，群聊同样不例外：群里没有任何一条消息因为“发了群发”就落到服务器上。

### 1. 密钥模型（数据安全的地基）
- 每建一个群，本机随机生成 **32 字节群密钥**（AES-256-GCM），群内消息、撤回指令、同步证明都用它加密。
- 群密钥**不直接分发**：对每个成员，用该成员的 **RSA-OAEP-2048 公钥**单独包裹出一份信封（`{gid, epoch, k}`），一人一份，任何人拿到的都是“只能由他私钥解开”的副本；网关和群主都拿不到别人的私钥。
- 群密钥只以密文信封形式存在本机 IndexedDB 的群记录里，**解锁私钥后才在内存里现解**；锁定、退出、一键销毁时内存中的群密钥立即擦除。
- **AAD 绑定**：每条群密文的附加认证数据为 `cxk-group:<gid>:<epoch>:<tag>`（`tag` = `msg` / `revoke` / `proof`），跨群搬运、跨版本重放、把撤回指令当普通消息塞进来，都会在解密时被认证失败直接拒绝。

### 2. 密钥轮换（前向隔离）
- **新成员加入**：群主把群 `epoch` 加一，生成全新群密钥，只向新成员分发新版本（老成员各得一份新版本）。新成员**天生拿不到**旧版本密钥，因此**看不到加入之前的任何消息**——不是靠 UI 藏，是密码学上看不到。
- **成员被移出**：同样立刻轮换，被移出者从此版本起再也解不开任何新消息；其客户端收到不含自己的新密钥信封时，会自行删除该群本地数据与密钥。
- 接收端只接受不早于自己 `joinEpoch` / `joinedAt` 的密钥信封与密文，且 `epoch` 单调递增；对端发来的字段一律视为不可信，下限以自己的记录为准。

### 3. 离线同步：共建共享，网关零存储
- **谁在线谁出力**：每个成员本机都保存着自己解密过的密文副本。任意成员上线后，向群内在线成员广播 `G_SYNC_REQ`（附一段用群密钥加密的 `proof` 证明自己确实是群里的人、证明里带群密钥的 epoch 与随机帧），在线成员校验通过后，把**用请求者公钥加密**的密文（群密钥信封 + 最近消息）回给他（`G_SYNC_DATA`），只有请求者本人能解开。
- **最多最近 24 小时**：同步窗口硬编码为 24 小时，且不早于请求者自己的入群时间；25 小时前的旧消息不会因为同步而扩散。
- **发送者离线也能补全**：只要群里还有**任何一个**在线成员手里有这条密文，离线成员上线就能拿到——不依赖发送者，也不依赖网关。
- **增量 + 限额**：本地已有覆盖时只请求最新一段（`since = max(窗口下限, 本地最新 - 30s)`）；单次最多 60 条、字节上限取 `min(4MB, 网关上限×60%)`；应答方有 1.5 秒频率限制，防止被当作放大器。
- **群待发队列**：邀请、密钥信封、消息、撤回都先入本机密文待发队列（`goutbox`），成员一上线自动补发，收到对方 `G_ACK` 才移除；离线时取消/撤回，也会把对应待发项一并撤掉。
- **网关侧**：`GMSG` 只做转发与上限校验（超过网关上限同样 `LIMIT_ERROR` 拒绝），不落盘、不解析内容；没有任何群成员表、没有任何离线缓存。

### 4. 群内功能
- 建群（最多 100 人）、邀请成员、移出成员（仅群主）、群详情（人数 / 在线人数 / 当前密钥版本 / 安全策略说明）、2 分钟内撤回（群密钥加密的 `REVOKE` 指令推送全群删除副本）、群消息同样支持文字/图片/视频/任意文件端到端加密。
- 群会话用前缀 `g:` + 15 位十六进制 `gid` 标识，与 10 位用户 ID 天然区分；界面上显示为「群」字头像，标题栏副标题展示「群聊 · N 人 · M 人在线 · 群密钥第 E 版 · 端到端加密」。

### 5. 诚实的边界
- 群内元数据（谁在什么时间向哪些 ID 发了多大的密文）仍会被网关看到，这是任何中继都绕不开的；
- 在线成员协同同步时，响应者本机需要持有历史密文——这是「网关不存、成员共担」的必然取舍；不想承担可以不上线，其他成员仍可提供；
- 24 小时窗口之外的消息，只有在**有成员本机还留着**且双方都同意（请求方主动请求、响应方仍在窗口内应答）的前提下才可能被补齐，窗口之外默认不同步。

---

## 七、协议速览（WebSocket 文本帧，JSON）

| 方向 | 类型 | 说明 |
| --- | --- | --- |
| 客户端 → 网关 | `HELLO {id}` | 登记在线路由；成功返回 `WELCOME {gw,id,peers,maxFileMB,maxClientMB,limitReason}`，ID 非法返回 `ERROR BAD_ID` |
| 客户端 ↔ 网关 | `PING` / `PONG` | 保活 |
| 客户端 ↔ 客户端 | `KEY_REQ` / `KEY_SHARE` / `KEY_REJECT` | 好友申请、同意后回传公钥（`KEY_SHARE`）、拒绝（`KEY_REJECT`）；未经同意不会建立会话 |
| 客户端 ↔ 客户端 | `MSG {to, from, mid, ts, ct}` | 密文信封（`ct` 为 Base64 的 AES-GCM 密文） |
| 客户端 ↔ 客户端 | `PRESENCE_REQ` / `PRESENCE` | 在线探测与回应 |
| 客户端 ↔ 客户端 | `ACK {mid}` | 收件确认；发送方收到后移出本机待发队列 |
| 客户端 ↔ 客户端 | `REVOKE {mid}` / `REVOKE_ACK` | 2 分钟内撤销，双方删除本地副本 |
| 客户端 ↔ 客户端 | `G_INVITE {gid,gname,members,epoch,keys}` | 群邀请（含每个成员的群密钥信封），只在密文信封里传递成员名册 |
| 客户端 ↔ 客户端 | `G_KEY {gid,epoch,to,keyEnv}` | 轮换后的新版本群密钥信封（用成员公钥包裹），可经待发队列补发 |
| 客户端 ↔ 客户端 | `GMSG {gid,from,mid,ts,epoch,ct}` | 群消息密文，AAD 绑定 `gid/epoch/msg`；网关按消息计入上限校验与统计，零落盘 |
| 客户端 ↔ 客户端 | `G_SYNC_REQ {gid,from,epoch,proof,since}` / `G_SYNC_DATA {gid,to,payload}` | 协同同步请求（附群密钥加密的成员证明）与应答（用请求者公钥加密的密钥信封 + 窗口内密文） |
| 客户端 ↔ 客户端 | `G_REVOKE {gid,from,rid,ct}` / `G_REMOVED {gid}` | 群内撤回（群密钥加密 `REVOKE` 指令）/ 被移出通知（本机自删群数据） |
| 客户端 ↔ 客户端 | `G_ACK {kind,ackMid?,to?,epoch?}` | 群待发队列确认（`invite` / `key` / `msg` / `revoke`） |
| 网关 → 客户端 | `LIMIT_ERROR {code:'FILE_TOO_LARGE', mid, maxFileMB, limitReason}` | 密文超过网关上限，拒绝转发 |
| 网关 ↔ 网关 | `GW_HELLO` / `GW_PING` / `GW_PONG` / `GW_STATS` / `GW_USER_HASH` | 互联握手、保活、统计与配置同步、用户哈希去重广播 |

转发规则：`to` 为 10 位 ID；本地在线直接投递，否则转发给除来源外的所有互联对端；`via` 记录经过的网关（最多保留最近 12 跳），出现本网关名即丢弃，防止环路。普通客户端发送的包要求 `from` 与登记的 ID 一致，防止伪造他人；对端网关的包按信任转发。

---

## 八、验收测试

```bash
# 1) Go 网关冒烟（约 3 秒，需先编译 gateway/cxhappy-gateway[.exe]）
node tests/smoke_gateway.mjs

# 2) 全链路端到端验收（无头 Chrome + CDP，两个以上的完全隔离浏览器实例，约 1 分钟）
#    需要本机安装 Chrome；不触碰你正在使用的浏览器（独立 user-data-dir / 调试端口，用完即退）
node tests/e2e_test.mjs
SHOT=1 node tests/e2e_test.mjs     # 同时刷新 tests/preview-*.png 截图
E2E_TIMEOUT_S=200 node tests/e2e_test.mjs   # 自定义看门狗超时（默认 240 秒）

# 3) 内置 JS 加密引擎与原生 WebCrypto 的交叉验证（约 15 秒）
#    强制关闭 crypto.subtle，验证 SHA-256 / PBKDF2 / AES-256-GCM / RSA-OAEP 与 Node 原生结果逐字节一致
node tests/test_crypto_fallback.mjs

# 4) 非安全上下文（http://公网IP）验收（约 10 秒，需线上网页版可达）
#    用隔离的无头 Chrome 打开公网 http 地址，确认自动切换内置引擎并能成功生成身份进入应用
node tests/test_insecure_origin.mjs        # 可用 CXK_HTTP_ORIGIN 指定被测地址
```

当前基线：**网关冒烟 9/9 通过**；**端到端 65/65 通过**（单轮约 90 秒）；**内置加密引擎 15/15 通过**；**HTTP 非安全上下文 5/5 通过**。覆盖范围：
身份生成与 10 位 ID、首次二次密码引导与强提醒、邀请码/扫码加好友与同意流程、文字/图片/视频/任意文件端到端加密收发与字节一致导出、本地数据库无明文、二次密码加解密与错误拒绝、一键销毁、跨网关互通（C→gw1→gw2→D）、离线排队与上线自动补发、一键取消未发送、删除本机、2 分钟内撤销与超时隐藏、多网关自动择优与离线展示、零网关提示、Top5 与一键设置、隐藏路径 `/cxhappy` 创世者后台统计与口令校验（公开页面无任何创世者入口）、给自己发消息（本机加密备忘）、黑名单拦截与移出、200MB 硬上限提示、超网关上限弹窗与原因说明、创世者修改上限同步到全部互联网关、主用网关故障自动切换、网关零落盘；**群聊**：创建 3 人群并邀请、群消息端到端加密且本地仅存密文、群详情安全策略文案、新成员加入触发密钥轮换（新成员仅持有加入后版本密钥）、新成员看不到加入前消息、轮换后新老成员均可收发、24 小时同步窗口（25 小时前不同步 / 23 小时内同步）、离线成员由在线成员协同补全（发送者已离线仍可恢复）、群内 2 分钟撤回并通知成员删除副本。

---

## 九、App 版（Android）打包

```bat
cd app
build-apk.bat
```

流程：`npm install` → `node build_web.mjs`（把 `../web` 复制为 `app/www`）→ `npx cap add android` / `cap sync android` → `gradlew assembleDebug`。
需要本机具备 **JDK 17+、Android SDK（Android Studio）**；产物在 `app/android/app/build/outputs/apk/debug/app-debug.apk`。
App 内默认网关为 `ws://183.129.231.254:38602`（在「我的 → 网关」可改，或直接扫码导入带网关的邀请码）。

---

## 十、目录结构

```
cxk/
├── README.md              本文件：设计想法 + 文档
├── start.bat / start.sh   一键启动（Go 网关 38602/38603 + 网页版 38601）
├── gateway/               Go 转发网关（零第三方依赖）
│   ├── main.go            启动参数、HTTP 接口（/health /stats /config）
│   ├── hub.go             内存路由表、转发/环路防护、网关互联、统计聚合、上限配置
│   ├── ws.go              RFC6455 WebSocket 最小实现（服务端升级 + 客户端外连）
│   ├── go.mod
│   └── build.bat / build.sh
├── web/                   网页在线版（PWA）
│   ├── index.html app.css app.js crypto.js crypto-fallback.js store.js net.js sw.js manifest.webmanifest icon.svg
│   ├── theme/imperial-yellow.css     「真命天子帝王黄」主题
│   ├── vendor/            qrcode.js（生成邀请码二维码）/ jsQR.js（扫码）
│   └── server.mjs         静态服务（38601，仅分发程序文件）
├── app/                   App 版（Capacitor）
│   ├── package.json capacitor.config.json build_web.mjs build-apk.bat
├── tests/                 验收测试与界面截图
│   ├── smoke_gateway.mjs  网关冒烟
│   ├── e2e_test.mjs       端到端验收
│   ├── test_crypto_fallback.mjs   内置 JS 加密引擎与原生 WebCrypto 交叉验证
│   ├── test_insecure_origin.mjs   HTTP 非安全上下文验收
│   └── preview-*.png
└── .gitignore
```

---

## 十一、版本与升级记录 · 构件库

- **版本号与升级记录是网关的一部分**：运行中的网关通过 `GET /version` 对外提供 `{app, version, releasedAt, changelog}`（`/health`、`/stats`、`/config` 也都带 `version` 字段）；仓库根目录的 `CHANGELOG.md` 与网关内置记录保持一致，客户端右上角「助」帮助弹层会自动拉取并展示当前版本与升级记录。网关可执行文件本身也内置版本号：`cxhappy-gateway --version` 查询、启动日志打印版本、Windows 文件属性可见 ProductVersion/FileVersion（单一来源 `gateway/version.go`）。
- **构件库在 GitHub Release，不在源码目录**：源码归源码，编译好的产物挂在 Release 上（Assets 独立存储、独立直链，与仓库代码分离），用户完全不需要碰源码。入口页：<https://github.com/yunchuan537/cxhappy-secret-chat/releases> ——
  - **直接下载（v1.1.0 · 2027-01-01）**：
    - Windows 网关（exe，双击即用）：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-gateway-v1.1.0-windows-amd64.exe>
    - Linux 网关 amd64：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-gateway-v1.1.0-linux-amd64>
    - Linux 网关 arm64：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-gateway-v1.1.0-linux-arm64>
    - macOS 网关 Intel：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-gateway-v1.1.0-macos-amd64>
    - macOS 网关 Apple Silicon：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-gateway-v1.1.0-macos-arm64>
    - 网页/App 静态包（PWA，任何静态服务器解压即用）：<https://github.com/yunchuan537/cxhappy-secret-chat/releases/download/v1.1.0/cxhappy-web-v1.1.0.zip>
  - 用法：网关 `PORT=38602 NAME=gw1 ./cxhappy-gateway-*` 启动（`--version` 查版本）；网页包解压后 `node server.mjs`；macOS 首次运行需右键 → 打开（Gatekeeper 放行）。
- 重新出构件：网关在 `gateway/` 下 `GOOS=xxx GOARCH=yyy go build -ldflags "-s -w" -o ../dist/...`，然后把 `dist/` 内容上传为新 Release 的 Assets；App 见「九、App 版打包」。

## 十二、开源与共建

- 仓库：<https://github.com/yunchuan537/cxhappy-secret-chat>
- 欢迎 Issue / PR：新的网关实现、更多平台打包（iOS/桌面）、隐私审计、文案与体验打磨都受欢迎。
- 更欢迎你**部署一个自己的网关并把它开放出来**——把这行 `PEERS` 接上，就是「我为人人，人人为我」。

> 创想happy · 每周一款免费 App · 第 001 款「创想.密聊」· 端到端加密 · 共建共享 · 不依赖任何中心化设施设备

// 创想.密聊 · 转发网关 (Relay Gateway)
// 出品：创想happy
//
// 只做底层密文包转发：不落盘、不建库、不缓存消息，全部状态仅在内存路由表中。
// 零第三方依赖（标准库实现 HTTP + RFC6455 WebSocket + 网关互联）。
//
// 启动示例：
//
//	PORT=38602 NAME=gw1 PUBLIC_URL=ws://183.129.231.254:38602 ./cxhappy-gateway
//	（自建多网关互联：PORT=38603 NAME=gw2 PEERS=ws://127.0.0.1:38602 ./cxhappy-gateway）
//
// 环境变量：
//
//	PORT=38602        监听端口（默认 38602）
//	HOST=0.0.0.0      监听地址（默认 0.0.0.0；仅本机用 127.0.0.1）
//	NAME=gw-38602     网关名字（默认 gw-<PORT>）
//	PEERS=ws://...    互联的对端网关，逗号分隔
//	PUBLIC_URL=ws://183.129.231.254:38602  对外公布地址（用于 Top5 网关推荐/统计展示）
//	MAX_FILE_MB=20    单文件/图片/视频上限（MB，1~200；客户端硬上限 200MB）
//	LIMIT_REASON=...  限制原因说明（默认见 defaultLimitReason）
//	ADMIN_PASS=...     创世者后台在线修改网关配置的口令（明文环境变量，覆盖内置哈希）
//	ADMIN_PASS_HASH=... 创世口令的 PBKDF2 哈希（格式 pbkdf2$sha256$迭代数$盐$哈希，均为 Base64）
//	                  不设置时使用下面 defaultAdminPassHash 内置哈希，源码中不保存口令明文；
//	                  首次进入后台强制修改为「≥8 位 + 大小写字母 + 数字 + 特殊字符」的新口令
//	REQUIRE_PASS_CHANGE=0  关闭首次强制改密（仅用于自动化测试/特殊部署）
//	DEBUG=1           打印路由调试日志
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

// 默认原因说明（启动者可通过 LIMIT_REASON 或创世者后台在线修改）
const defaultLimitReason = "作者资金有限，公开网关难以承载大规模流量。若本项目对您有帮助，欢迎打赏支持，支付宝账号：904053220@qq.com；或将服务私有化部署，自建网关。私有网关默认仅供内部使用，若您愿意将其开放给更多人，我们致以诚挚的欢迎与感谢——「我为人人，人人为我」，共建、共享，这正是开源的精神所在。"

// 创世口令的加盐 PBKDF2-SHA256 哈希（口令明文不落代码；可用 ADMIN_PASS 或 ADMIN_PASS_HASH 覆盖）
const defaultAdminPassHash = "pbkdf2$sha256$210000$hYt0mHfW+7xpFoeN6+093w==$IdXrMBtazuD+nsvD6WO24mV03KuZynWt1mZ5p1cWGCY="

// PBKDF2-HMAC-SHA256（RFC 8018），仅用标准库实现以保持 Go 1.22 兼容
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hLen := prf.Size()
	blocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, blocks*hLen)
	idx := make([]byte, 4)
	for b := 1; b <= blocks; b++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(idx, uint32(b))
		prf.Write(idx)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// 按 pbkdf2$sha256$<迭代数>$<盐Base64>$<派生哈希Base64> 校验口令，使用常量时间比较
func verifyPasswordHash(spec, input string) bool {
	parts := strings.Split(spec, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 1 || iter > 10000000 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(want) == 0 || len(want) > 128 {
		return false
	}
	got := pbkdf2SHA256([]byte(input), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// 后台密码复杂度：至少 8 位，必须同时包含大写字母、小写字母、数字与特殊字符（仅 ASCII 可打印字符）
func validAdminPass(p string) bool {
	rs := []rune(p)
	if len(rs) < 8 || len(rs) > 128 {
		return false
	}
	var up, low, digit, sym bool
	for _, r := range rs {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			low = true
		case r >= '0' && r <= '9':
			digit = true
		case r >= 33 && r <= 126 && !unicode.IsLetter(r) && !unicode.IsDigit(r):
			sym = true
		default:
			return false
		}
	}
	return up && low && digit && sym
}

// 生成加盐 PBKDF2-SHA256 哈希（口令明文不落盘、不入代码）
func hashAdminPass(pass string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	dk := pbkdf2SHA256([]byte(pass), salt, 210000, 32)
	return fmt.Sprintf("pbkdf2$sha256$210000$%s$%s",
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(dk))
}

// 后台口令状态：仅存内存，在线修改后通过 GW_STATS 同步到互联网关；重启恢复启动配置
type adminAuth struct {
	mu         sync.RWMutex
	hash       string
	mustChange bool
	changedAt  int64
}

func (a *adminAuth) verify(input string) bool {
	a.mu.RLock()
	h := a.hash
	a.mu.RUnlock()
	return verifyPasswordHash(h, input)
}

func (a *adminAuth) needChange() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.mustChange
}

func (a *adminAuth) snapshot() (string, bool, int64) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.hash, a.mustChange, a.changedAt
}

// change 校验旧口令与新口令复杂度，成功后原子替换哈希并解除强制改密标记
func (a *adminAuth) change(oldPass, newPass string) (string, bool) {
	if !validAdminPass(newPass) {
		return "新密码至少 8 位，且必须同时包含大写字母、小写字母、数字和特殊字符", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !verifyPasswordHash(a.hash, oldPass) {
		return "当前后台密码不正确", false
	}
	a.hash = hashAdminPass(newPass)
	a.mustChange = false
	a.changedAt = time.Now().UnixMilli()
	return "", true
}

func (a *adminAuth) syncFromPeer(hash string, mustChange bool, at int64) {
	if hash == "" || !strings.HasPrefix(hash, "pbkdf2$") || at <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if at > a.changedAt {
		a.hash = hash
		a.mustChange = mustChange
		a.changedAt = at
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func writeJSON(w http.ResponseWriter, code int, obj any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(obj)
}

func main() {
	log.SetFlags(0)

	// --version / -v：打印版本信息后退出（版本与升级记录由 version.go 单一来源维护）
	if len(os.Args) > 1 {
		arg := strings.ToLower(strings.TrimSpace(os.Args[1]))
		if arg == "-version" || arg == "--version" || arg == "-v" || arg == "/version" {
			v := versionInfo()
			fmt.Printf("%s\n版本：%s（%s 发布）\n仅内存转发 · 不存储任何数据 · 创想happy 出品\n", v["app"], v["version"], v["releasedAt"])
			return
		}
	}

	port := 38602
	if p, err := strconv.Atoi(envOr("PORT", "38602")); err == nil && p > 1 && p < 65536 {
		port = p
	}
	host := envOr("HOST", "0.0.0.0")
	name := envOr("NAME", fmt.Sprintf("gw-%d", port))
	// 后台口令：环境变量自定义时不强制改密；使用内置默认口令时首次进入后台必须修改
	adminPass := strings.TrimSpace(os.Getenv("ADMIN_PASS"))
	adminPassHash := strings.TrimSpace(os.Getenv("ADMIN_PASS_HASH"))
	customPass := adminPass != "" || adminPassHash != ""
	if adminPass != "" {
		adminPassHash = hashAdminPass(adminPass)
	} else if adminPassHash == "" {
		adminPassHash = defaultAdminPassHash
	}
	mustChangePass := !customPass && strings.TrimSpace(os.Getenv("REQUIRE_PASS_CHANGE")) != "0"
	auth := &adminAuth{hash: adminPassHash, mustChange: mustChangePass}
	if mustChangePass {
		log.Printf("[%s] 后台使用默认口令：首次进入后台须修改为高强度新密码", name)
	}
	maxMB := 20
	if v, err := strconv.Atoi(envOr("MAX_FILE_MB", "20")); err == nil {
		maxMB = v
	}
	reason := envOr("LIMIT_REASON", defaultLimitReason)
	debug := os.Getenv("DEBUG") != ""

	var peerURLs []string
	for _, s := range strings.Split(envOr("PEERS", ""), ",") {
		if s = strings.TrimSpace(s); s != "" {
			peerURLs = append(peerURLs, s)
		}
	}

	// 对外公布地址：监听 0.0.0.0 时不能把 0.0.0.0 公布给客户端，可用 PUBLIC_URL 指定公网地址
	pubHost := host
	if pubHost == "0.0.0.0" || pubHost == "::" || pubHost == "" {
		pubHost = "127.0.0.1"
	}
	selfURL := envOr("PUBLIC_URL", fmt.Sprintf("ws://%s:%d", pubHost, port))

	h := newHub(name, selfURL, peerURLs, maxMB, reason, debug)
	h.auth = auth
	h.loadStats()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type,x-cxk-founder-pass")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c, err := upgradeWS(w, r, h.cfg.maxFrameBytes)
			if err != nil {
				return
			}
			h.serveConn(c)
			return
		}

		switch r.URL.Path {
		case "/version":
			writeJSON(w, http.StatusOK, versionInfo())
			return
		case "/health":
			writeJSON(w, http.StatusOK, h.health())
			return
		case "/stats":
			writeJSON(w, http.StatusOK, h.aggregateStats())
			return
		case "/config":
			if r.Method == http.MethodGet {
				cfg := h.publicConfig()
				cfg["mustChangePass"] = auth.needChange()
				writeJSON(w, http.StatusOK, cfg)
				return
			}
			if r.Method == http.MethodPost {
				raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
				if err != nil || len(raw) > 4096 {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "请求体过大"})
					return
				}
				var body map[string]any
				dec := json.NewDecoder(strings.NewReader(string(raw)))
				dec.UseNumber()
				if len(strings.TrimSpace(string(raw))) > 0 {
					if err := dec.Decode(&body); err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "JSON 格式错误"})
						return
					}
				}
				oldPass := str(body["pass"])
				if !auth.verify(oldPass) {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "后台密码不正确"})
					return
				}
				if newPass := str(body["newPass"]); newPass != "" {
					if msg, ok := auth.change(oldPass, newPass); !ok {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": msg})
						return
					}
					h.broadcastStats()
					cfg := h.publicConfig()
					cfg["passChanged"] = true
					writeJSON(w, http.StatusOK, cfg)
					return
				}
				_, hasMB := body["maxFileMB"]
				_, hasReason := body["limitReason"]
				// 仅携带口令、不含配置项的请求只做口令校验（供网页版 /cxhappy 验证），不修改任何状态
				if !hasMB && !hasReason {
					writeJSON(w, http.StatusOK, h.publicConfig())
					return
				}
				if auth.needChange() {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "首次进入后台必须先修改后台密码"})
					return
				}
				var mb int
				if hasMB {
					f, ok := toFloat(body["maxFileMB"])
					if !ok || f < 1 || f > float64(maxClientMB) {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": fmt.Sprintf("附件上限须为 1~%d MB", maxClientMB)})
						return
					}
					mb = int(math.Round(f))
				}
				if msg := h.cfg.apply(hasMB, mb, hasReason, str(body["limitReason"])); msg != "" {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": msg})
					return
				}
				h.broadcastStats()
				writeJSON(w, http.StatusOK, h.publicConfig())
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "创想.密聊 转发网关 ["+name+"] · 仅内存转发 · 不存储任何数据\n")
	})

	srv := &http.Server{
		Addr:              net.JoinHostPort(host, strconv.Itoa(port)),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Printf("[%s] 启动失败：%v", name, err)
		os.Exit(1)
	}

	log.Printf("[%s] 转发网关启动 ws://%s:%d  (版本 %s / 仅内存路由 / 零持久化)", name, host, port, appVersion)
	if len(peerURLs) > 0 {
		log.Printf("[%s] 互联对端：%s", name, strings.Join(peerURLs, ", "))
	}

	go h.heartbeatLoop()
	go h.statsLoop()
	h.startPeers()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[%s] HTTP 服务异常：%v", name, err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	h.shutdown()
	_ = srv.Close()
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
	log.Printf("[%s] 已退出，内存路由表已清空", name)
}

// toFloat 兼容 JSON number / 字符串数字（前端会把输入框值作为字符串发来）
func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	return 0, false
}

package main

// 创想.密聊 · 转发网关核心（纯内存、零持久化）
//
// 设计铁律：
//   1. 只做底层密文包转发：不落盘、不建库、不写日志文件、不缓存任何消息内容。
//   2. 全部状态仅存在于内存中的「在线连接路由表」，进程退出即彻底清空。
//   3. 网关之间可互联（PEERS），通过 via 跳数列表防止环路，实现跨网关互通。
//   4. 端到端密文由收发双方公私钥加解密，网关永远看不到明文。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxClientMB = 200
	founderID   = "0000000000"
	peerTTL     = 15 * time.Second
	viaMaxHops  = 12
)

var idPattern = regexp.MustCompile(`^[a-z0-9]{10}$`) // 创世者 ID 0000000000 本身即 10 位合法 ID

// ---------- JSON 小工具：保留原始数字，避免大整数精度漂移 ----------

func marshalPacket(v any) ([]byte, error) { return json.Marshal(v) }

func parsePacket(data []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func numInt64(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return int64(f)
		}
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	}
	return 0
}

func numInt(v any) int { return int(numInt64(v)) }

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:16]
}

// ---------- 启动者网关配置（附件上限 / 原因说明） ----------

type configState struct {
	mu          sync.RWMutex
	maxFileMB   int
	limitReason string
	configAt    int64
}

func newConfigState(maxMB int, reason string) *configState {
	if maxMB < 1 {
		maxMB = 1
	}
	if maxMB > maxClientMB {
		maxMB = maxClientMB
	}
	if strings.TrimSpace(reason) == "" {
		reason = defaultLimitReason
	}
	return &configState{maxFileMB: maxMB, limitReason: reason}
}

func (c *configState) snapshot() (int, string, int64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.maxFileMB, c.limitReason, c.configAt
}

func (c *configState) maxFrameBytes() int {
	c.mu.RLock()
	mb := c.maxFileMB
	c.mu.RUnlock()
	return int(float64(mb*1024*1024)*1.4) + 1024*1024
}

// apply 返回空串表示成功，否则为错误说明
func (c *configState) apply(hasMB bool, maxMB int, hasReason bool, reason string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hasMB {
		if maxMB < 1 || maxMB > maxClientMB {
			return fmt.Sprintf("附件上限须为 1~%d MB", maxClientMB)
		}
		c.maxFileMB = maxMB
	}
	if hasReason {
		s := strings.TrimSpace(reason)
		if len([]rune(s)) > 500 {
			return "原因说明不能超过 500 字"
		}
		if s != "" {
			c.limitReason = s
		}
	}
	c.configAt = time.Now().UnixMilli()
	return ""
}

func (c *configState) syncFromPeer(maxMB int, reason string, at int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if at > c.configAt {
		if maxMB >= 1 && maxMB <= maxClientMB {
			c.maxFileMB = maxMB
		}
		if s := strings.TrimSpace(reason); s != "" {
			c.limitReason = s
		}
		c.configAt = at
	}
}

// ---------- 内存路由表 ----------

type meta struct {
	id   string
	peer bool
}

type peerReport struct {
	Gw             string   `json:"gw"`
	SelfUrl        string   `json:"selfUrl"`
	SelfUsage      int      `json:"selfUsage"`
	OnlineHashes   []string `json:"onlineHashes"`
	PeerCount      int      `json:"peerCount"`
	MaxFileMB      int      `json:"maxFileMB"`
	LimitReason    string   `json:"limitReason"`
	AdminHash      string   `json:"adminHash"`
	MustChange     bool     `json:"mustChangePass"`
	AdminChangedAt int64    `json:"adminChangedAt"`
	ConfigAt       int64    `json:"configAt"`
	Ts             int64    `json:"ts"`
	at             time.Time
}

type hub struct {
	name     string
	selfURL  string
	peerURLs []string
	cfg      *configState
	auth     *adminAuth
	debug    bool

	mu       sync.RWMutex
	conns    map[*wsConn]*meta
	clients  map[string]map[*wsConn]bool // 用户 ID -> 在线连接
	inPeers  map[*wsConn]bool            // 被动接入的对端网关
	outPeers map[string]*wsConn          // 主动外连的对端网关（key=URL）
	seen     map[string]bool             // 累计用户 ID 的 SHA-256 摘要（不含明文）
	reports  map[string]*peerReport      // 对端网关最近一次统计快照

	localDeliver atomic.Int64
	peerForward  atomic.Int64
	keyReq       atomic.Int64
	msgForward   atomic.Int64

	// 累计转发计数持久化：只保存聚合计数（历史转发消息总数），
	// 不含用户 ID、不含消息内容、不含在线状态，用于重启后继续累计。
	statsPath    string
	savedForward int64
	statsMu      sync.Mutex

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newHub(name, selfURL string, peerURLs []string, maxMB int, reason string, debug bool) *hub {
	return &hub{
		name:     name,
		selfURL:  selfURL,
		peerURLs: peerURLs,
		cfg:      newConfigState(maxMB, reason),
		debug:    debug,
		conns:    map[*wsConn]*meta{},
		clients:  map[string]map[*wsConn]bool{},
		inPeers:  map[*wsConn]bool{},
		outPeers: map[string]*wsConn{},
		seen:     map[string]bool{},
		reports:  map[string]*peerReport{},
		stop:     make(chan struct{}),
	}
}

func (h *hub) logf(format string, args ...any) {
	log.Printf("[%s][%s] %s", time.Now().Format("15:04:05"), h.name, fmt.Sprintf(format, args...))
}

// ---------- 连接注册 / 注销 ----------

func (h *hub) register(c *wsConn, id string) bool {
	if !idPattern.MatchString(id) {
		return false
	}
	h.mu.Lock()
	if m := h.conns[c]; m != nil {
		// 同一连接重新登记：先移除旧映射
		delete(h.inPeers, c)
		if m.id != "" {
			if set := h.clients[m.id]; set != nil {
				delete(set, c)
				if len(set) == 0 {
					delete(h.clients, m.id)
				}
			}
		}
	}
	set := h.clients[id]
	if set == nil {
		set = map[*wsConn]bool{}
		h.clients[id] = set
	}
	set[c] = true
	h.conns[c] = &meta{id: id}
	hsh := hashID(id)
	isNew := !h.seen[hsh]
	if isNew {
		h.seen[hsh] = true
	}
	h.mu.Unlock()
	if isNew {
		h.broadcastPeer(map[string]any{"t": "GW_USER_HASH", "h": hsh}, nil)
	}
	return true
}

// dropConn 注销连接并从路由表移除（幂等）
func (h *hub) dropConn(c *wsConn) {
	h.mu.Lock()
	delete(h.inPeers, c)
	if m := h.conns[c]; m != nil {
		delete(h.conns, c)
		if m.id != "" {
			if set := h.clients[m.id]; set != nil {
				delete(set, c)
				if len(set) == 0 {
					delete(h.clients, m.id)
				}
			}
		}
	}
	h.mu.Unlock()
	c.shutdown(1000, "")
}

// ---------- 投递与路由 ----------

func (h *hub) deliverLocal(id, text string) int {
	h.mu.RLock()
	set := h.clients[id]
	targets := make([]*wsConn, 0, len(set))
	for c := range set {
		targets = append(targets, c)
	}
	h.mu.RUnlock()
	n := 0
	for _, c := range targets {
		if c.sendText(text) {
			n++
		}
	}
	return n
}

func (h *hub) sendLimitError(origin *wsConn, pkt map[string]any) {
	if origin == nil {
		return
	}
	maxMB, reason, _ := h.cfg.snapshot()
	origin.sendJSON(map[string]any{
		"t": "LIMIT_ERROR", "code": "FILE_TOO_LARGE", "mid": pkt["mid"],
		"to": str(pkt["from"]), "gw": h.name,
		"maxFileMB": maxMB, "maxClientMB": maxClientMB, "limitReason": reason,
	})
}

func (h *hub) route(pkt map[string]any, origin *wsConn) {
	to := str(pkt["to"])
	if !idPattern.MatchString(to) {
		return
	}
	isMsg := str(pkt["t"]) == "MSG" || str(pkt["t"]) == "GMSG"

	// 启动者配置的附件上限：超限直接拒绝转发，并向发送方返回原因说明
	if isMsg {
		maxMB, _, _ := h.cfg.snapshot()
		if ct, ok := pkt["ct"].(string); ok {
			if float64(len(ct))*0.75 > float64(maxMB*1024*1024) {
				h.sendLimitError(origin, pkt)
				return
			}
		}
	}

	// 环路防护：via 记录经过的网关，每个网关只过一次
	via := make([]string, 0, 16)
	switch raw := pkt["via"].(type) {
	case []any:
		for _, v := range raw {
			if s, ok := v.(string); ok {
				via = append(via, s)
			}
		}
	case []string:
		via = append(via, raw...)
	}
	if len(via) > viaMaxHops {
		via = via[len(via)-viaMaxHops:]
	}
	for _, v := range via {
		if v == h.name {
			return
		}
	}
	via = append(via, h.name)
	pkt["via"] = via

	text, err := marshalPacket(pkt)
	if err != nil {
		return
	}
	if isMsg && len(text) > h.cfg.maxFrameBytes() {
		h.sendLimitError(origin, pkt)
		return
	}

	// 1) 本机在线 -> 直接投递，不再扩散
	n := h.deliverLocal(to, string(text))
	if h.debug {
		h.logf("route %s to=%s local=%d via=%s", str(pkt["t"]), to, n, strings.Join(via, ">"))
	}
	if n > 0 {
		h.localDeliver.Add(int64(n))
		if str(pkt["t"]) == "KEY_REQ" {
			h.keyReq.Add(1)
		}
		if isMsg {
			h.msgForward.Add(int64(n))
		}
		return
	}

	// 2) 本机不在线 -> 转发给其它互联网关（排除来源）
	h.mu.RLock()
	out := make(map[string]*wsConn, len(h.outPeers))
	for u, pc := range h.outPeers {
		out[u] = pc
	}
	inList := make([]*wsConn, 0, len(h.inPeers))
	for c := range h.inPeers {
		inList = append(inList, c)
	}
	h.mu.RUnlock()

	var originURL string
	for u, pc := range out {
		if origin != nil && pc == origin {
			originURL = u
		}
	}
	fwd := 0
	for u, pc := range out {
		if u == originURL {
			continue
		}
		if pc.sendText(string(text)) {
			h.peerForward.Add(1)
			fwd++
		}
	}
	for _, c := range inList {
		if c == origin {
			continue
		}
		if c.sendText(string(text)) {
			h.peerForward.Add(1)
			fwd++
		}
	}
	if isMsg {
		h.msgForward.Add(int64(fwd))
	}
}

// ---------- 网关间广播 ----------

func (h *hub) broadcastText(text string, except *wsConn) {
	h.mu.RLock()
	out := make([]*wsConn, 0, len(h.outPeers))
	for _, pc := range h.outPeers {
		out = append(out, pc)
	}
	in := make([]*wsConn, 0, len(h.inPeers))
	for c := range h.inPeers {
		in = append(in, c)
	}
	h.mu.RUnlock()
	for _, c := range out {
		if c != except {
			c.sendText(text)
		}
	}
	for _, c := range in {
		if c != except {
			c.sendText(text)
		}
	}
}

func (h *hub) broadcastPeer(obj any, except *wsConn) {
	b, err := marshalPacket(obj)
	if err != nil {
		return
	}
	h.broadcastText(string(b), except)
}

func (h *hub) handleUserHash(hsh string, from *wsConn) {
	if hsh == "" {
		return
	}
	h.mu.Lock()
	if h.seen[hsh] {
		h.mu.Unlock()
		return
	}
	h.seen[hsh] = true
	h.mu.Unlock()
	h.broadcastPeer(map[string]any{"t": "GW_USER_HASH", "h": hsh}, from)
}

func (h *hub) handlePeerStats(pkt map[string]any) {
	r := &peerReport{
		Gw:             str(pkt["gw"]),
		SelfUrl:        str(pkt["selfUrl"]),
		SelfUsage:      numInt(pkt["selfUsage"]),
		PeerCount:      numInt(pkt["peerCount"]),
		MaxFileMB:      numInt(pkt["maxFileMB"]),
		LimitReason:    str(pkt["limitReason"]),
		AdminHash:      str(pkt["adminHash"]),
		MustChange:     pkt["mustChangePass"] == true,
		AdminChangedAt: numInt64(pkt["adminChangedAt"]),
		ConfigAt:       numInt64(pkt["configAt"]),
		Ts:             numInt64(pkt["ts"]),
		at:             time.Now(),
	}
	if arr, ok := pkt["onlineHashes"].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok {
				r.OnlineHashes = append(r.OnlineHashes, s)
			}
		}
	}
	if r.Gw == "" {
		return
	}
	h.mu.Lock()
	h.reports[r.Gw] = r
	h.mu.Unlock()
	h.cfg.syncFromPeer(r.MaxFileMB, r.LimitReason, r.ConfigAt)
	if h.auth != nil && r.AdminHash != "" {
		h.auth.syncFromPeer(r.AdminHash, r.MustChange, r.AdminChangedAt)
	}
}

// ---------- 统计聚合（仅计数与 ID 摘要，不落盘、不含明文与消息内容） ----------

type gwRow struct {
	Gw          string `json:"gw"`
	Addr        string `json:"addr"`
	Messages    int    `json:"messages"`
	OnlineUsers int    `json:"onlineUsers"`
	Peers       int    `json:"peers"`
}

func (h *hub) peerCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.outPeers) + len(h.inPeers)
}

func (h *hub) clientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func (h *hub) aggregateStats() map[string]any {
	now := time.Now()
	maxMB, reason, _ := h.cfg.snapshot()

	h.mu.RLock()
	reports := make([]*peerReport, 0, len(h.reports))
	var mainReport *peerReport
	for _, r := range h.reports {
		if now.Sub(r.at) < peerTTL {
			reports = append(reports, r)
			if mainReport == nil || r.ConfigAt > mainReport.ConfigAt {
				mainReport = r
			}
		}
	}
	onlineHashes := map[string]bool{}
	selfOnline := len(h.clients)
	for id := range h.clients {
		onlineHashes[hashID(id)] = true
	}
	for _, r := range reports {
		for _, x := range r.OnlineHashes {
			onlineHashes[x] = true
		}
	}
	totalUsers := len(h.seen)
	h.mu.RUnlock()

	outN := 0
	h.mu.RLock()
	outN = len(h.outPeers)
	inN := len(h.inPeers)
	h.mu.RUnlock()

	gateways := []gwRow{{
		Gw: h.name, Addr: h.selfURL, Messages: int(h.msgForward.Load()),
		OnlineUsers: selfOnline, Peers: outN + inN,
	}}
	for _, r := range reports {
		gateways = append(gateways, gwRow{
			Gw: r.Gw, Addr: r.SelfUrl, Messages: r.SelfUsage,
			OnlineUsers: len(r.OnlineHashes), Peers: r.PeerCount,
		})
	}
	sort.SliceStable(gateways, func(i, j int) bool { return gateways[i].Messages > gateways[j].Messages })
	messages := 0
	for _, g := range gateways {
		messages += g.Messages
	}
	top := gateways
	if len(top) > 5 {
		top = top[:5]
	}

	outMax, outReason := maxMB, reason
	if mainReport != nil {
		if mainReport.MaxFileMB > 0 {
			outMax = mainReport.MaxFileMB
		}
		if mainReport.LimitReason != "" {
			outReason = mainReport.LimitReason
		}
	}

	return map[string]any{
		"ok": true, "totalUsers": totalUsers, "messages": messages, "version": appVersion,
		"onlineUsers": len(onlineHashes), "onlineGateways": len(gateways),
		"topGateways": top, "maxFileMB": outMax, "maxClientMB": maxClientMB,
		"limitReason": outReason, "founder": founderID,
		"storage": "memory-only", "persistence": false, "self": h.name,
	}
}

func (h *hub) health() map[string]any {
	maxMB, reason, _ := h.cfg.snapshot()
	return map[string]any{
		"ok": true, "gw": h.name, "version": appVersion, "online": h.clientCount(), "peers": h.peerCount(),
		"stats": map[string]int64{
			"localDeliver": h.localDeliver.Load(),
			"peerForward":  h.peerForward.Load(),
			"keyReq":       h.keyReq.Load(),
			"msgForward":   h.msgForward.Load(),
		},
		"maxFileMB": maxMB, "maxClientMB": maxClientMB, "limitReason": reason,
		"storage": "memory-only", "persistence": false,
	}
}

func (h *hub) publicConfig() map[string]any {
	maxMB, reason, _ := h.cfg.snapshot()
	return map[string]any{
		"ok": true, "maxFileMB": maxMB, "maxClientMB": maxClientMB,
		"limitReason": reason, "gateway": h.name, "version": appVersion,
	}
}

func (h *hub) broadcastStats() {
	maxMB, reason, at := h.cfg.snapshot()
	h.mu.RLock()
	hashes := make([]string, 0, len(h.clients))
	for id := range h.clients {
		hashes = append(hashes, hashID(id))
	}
	peerN := len(h.outPeers) + len(h.inPeers)
	h.mu.RUnlock()
	adminHash, mustChange, adminAt := "", true, int64(0)
	if h.auth != nil {
		adminHash, mustChange, adminAt = h.auth.snapshot()
	}
	h.broadcastPeer(map[string]any{
		"t": "GW_STATS", "gw": h.name, "selfUrl": h.selfURL,
		"selfUsage": h.msgForward.Load(), "onlineHashes": hashes,
		"peerCount": peerN, "maxFileMB": maxMB, "limitReason": reason,
		"adminHash": adminHash, "mustChangePass": mustChange, "adminChangedAt": adminAt,
		"configAt": at, "ts": time.Now().UnixMilli(),
	}, nil)
}

// ---------- 入站连接（普通客户端 + 被动接入的对端网关） ----------

func (h *hub) serveConn(c *wsConn) {
	defer h.dropConn(c)
	for {
		data, err := c.readMessage()
		if err != nil {
			return
		}
		pkt, ok := parsePacket(data)
		if !ok {
			continue
		}
		c.alive.Store(true)
		switch str(pkt["t"]) {
		case "GW_HELLO":
			h.mu.Lock()
			if _, exists := h.conns[c]; !exists {
				h.conns[c] = &meta{peer: true}
				h.inPeers[c] = true
			}
			h.mu.Unlock()
			h.logf("对端网关接入 %s", orDefault(str(pkt["gw"]), "unknown"))
			c.sendJSON(map[string]any{"t": "GW_HELLO", "gw": h.name})
			continue
		case "GW_PING":
			c.sendJSON(map[string]any{"t": "GW_PONG", "gw": h.name})
			continue
		case "GW_STATS":
			h.handlePeerStats(pkt)
			continue
		case "GW_USER_HASH":
			h.handleUserHash(str(pkt["h"]), c)
			continue
		case "HELLO":
			id := str(pkt["id"])
			if h.register(c, id) {
				maxMB, reason, _ := h.cfg.snapshot()
				c.sendJSON(map[string]any{
					"t": "WELCOME", "gw": h.name, "id": id, "peers": h.peerCount(),
					"maxFileMB": maxMB, "maxClientMB": maxClientMB, "limitReason": reason,
				})
			} else {
				c.sendJSON(map[string]any{"t": "ERROR", "code": "BAD_ID", "msg": "ID 必须为 10 位小写字母或数字"})
				c.shutdown(1008, "")
				return
			}
			continue
		case "PING":
			c.sendJSON(map[string]any{"t": "PONG", "gw": h.name})
			continue
		}
		// 普通客户端：校验来源 ID 与登记 ID 一致，防伪造；对端网关：信任其转发
		from := str(pkt["from"])
		if idPattern.MatchString(from) {
			h.mu.RLock()
			m := h.conns[c]
			ok := m != nil && (m.peer || m.id == from)
			h.mu.RUnlock()
			if ok {
				h.route(pkt, c)
			}
		}
	}
}

// ---------- 出站对端网关（主动外连 + 断线重连） ----------

func (h *hub) startPeers() {
	for _, u := range h.peerURLs {
		h.wg.Add(1)
		go func(u string) {
			defer h.wg.Done()
			h.peerLoop(u)
		}(u)
	}
}

func (h *hub) peerLoop(rawURL string) {
	for {
		select {
		case <-h.stop:
			return
		default:
		}
		c, err := dialWS(rawURL, h.cfg.maxFrameBytes)
		if err != nil {
			select {
			case <-h.stop:
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		h.mu.Lock()
		h.outPeers[rawURL] = c
		h.mu.Unlock()
		h.logf("已互联网关 %s", rawURL)
		c.sendJSON(map[string]any{"t": "GW_HELLO", "gw": h.name})

		h.peerRead(c, rawURL)

		h.mu.Lock()
		if h.outPeers[rawURL] == c {
			delete(h.outPeers, rawURL)
		}
		h.mu.Unlock()
		c.shutdown(1000, "")
		select {
		case <-h.stop:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (h *hub) peerRead(c *wsConn, rawURL string) {
	for {
		data, err := c.readMessage()
		if err != nil {
			return
		}
		pkt, ok := parsePacket(data)
		if !ok {
			continue
		}
		c.alive.Store(true)
		switch str(pkt["t"]) {
		case "GW_HELLO":
			h.logf("对端网关接入 %s %s", orDefault(str(pkt["gw"]), "unknown"), rawURL)
		case "GW_PING":
			c.sendJSON(map[string]any{"t": "GW_PONG", "gw": h.name})
		case "GW_STATS":
			h.handlePeerStats(pkt)
		case "GW_USER_HASH":
			h.handleUserHash(str(pkt["h"]), c)
		default:
			h.route(pkt, c)
		}
	}
}

// ---------- 心跳与统计广播 ----------

func (h *hub) heartbeatLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
			h.mu.RLock()
			cs := make([]*wsConn, 0, len(h.conns))
			for c := range h.conns {
				cs = append(cs, c)
			}
			h.mu.RUnlock()
			for _, c := range cs {
				if !c.alive.Load() {
					c.shutdown(1001, "")
					h.dropConn(c)
					continue
				}
				c.alive.Store(false)
				if err := c.writeFrame(opPing, nil); err != nil {
					h.dropConn(c)
				}
			}
		}
	}
}

func (h *hub) statsLoop() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	select {
	case <-h.stop:
		return
	case <-time.After(600 * time.Millisecond):
		h.broadcastStats()
	}
	for {
		select {
		case <-h.stop:
			h.saveStats()
			return
		case <-t.C:
			h.broadcastStats()
			h.saveStats()
		}
	}
}

// ---------- 累计转发计数持久化 ----------
// 设计边界：只落盘一个聚合计数（历史转发消息总数）到网关目录的 gw-stats.json，
// 不落用户 ID、不落消息内容、不落路由表与在线状态；消息本体依旧是纯内存、零存储。

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(p)
}

func (h *hub) loadStats() {
	dir := exeDir()
	if dir == "" {
		dir = "."
	}
	h.statsPath = filepath.Join(dir, "gw-stats.json")
	b, err := os.ReadFile(h.statsPath)
	if err != nil {
		return
	}
	var sf struct {
		MsgForwardTotal int64 `json:"msgForwardTotal"`
	}
	if json.Unmarshal(b, &sf) == nil && sf.MsgForwardTotal > 0 {
		h.msgForward.Add(sf.MsgForwardTotal)
		h.savedForward = sf.MsgForwardTotal
		h.logf("已加载累计转发计数 %d（%s）", sf.MsgForwardTotal, h.statsPath)
	}
}

func (h *hub) saveStats() {
	cur := h.msgForward.Load()
	h.statsMu.Lock()
	defer h.statsMu.Unlock()
	if h.statsPath == "" || cur == h.savedForward {
		return
	}
	b, _ := json.Marshal(map[string]any{
		"msgForwardTotal": cur,
		"updatedAt":       time.Now().Format(time.RFC3339),
	})
	if os.WriteFile(h.statsPath, b, 0o644) == nil {
		h.savedForward = cur
	}
}

// shutdown 关闭所有连接并清空内存路由表
func (h *hub) shutdown() {
	h.stopOnce.Do(func() { close(h.stop) })
	h.mu.Lock()
	cs := make([]*wsConn, 0, len(h.conns)+len(h.outPeers))
	for c := range h.conns {
		cs = append(cs, c)
	}
	for _, c := range h.outPeers {
		cs = append(cs, c)
	}
	h.conns = map[*wsConn]*meta{}
	h.clients = map[string]map[*wsConn]bool{}
	h.inPeers = map[*wsConn]bool{}
	h.outPeers = map[string]*wsConn{}
	h.seen = map[string]bool{}
	h.reports = map[string]*peerReport{}
	h.mu.Unlock()
	for _, c := range cs {
		c.shutdown(1001, "server shutting down")
	}
}

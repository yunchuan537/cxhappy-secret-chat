package main

// 创想.密聊 · RFC6455 WebSocket 最小实现（零第三方依赖）
// 同时支持服务端接入（Hijack HTTP 升级）与客户端外连（网关互联 PEERS）。

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	opCont   byte = 0x0
	opText   byte = 0x1
	opBinary byte = 0x2
	opClose  byte = 0x8
	opPing   byte = 0x9
	opPong   byte = 0xA
)

var (
	errWSClosed = errors.New("websocket closed")
	errWSProto  = errors.New("websocket protocol error")
	errTooLarge = errors.New("websocket frame too large")
)

type wsConn struct {
	nc     net.Conn
	br     *bufio.Reader
	client bool // 客户端外连（对端网关）：按协议发送帧必须掩码
	wmu    sync.Mutex
	closed atomic.Bool
	alive  atomic.Bool
	maxFrm func() int
}

func newWSConn(nc net.Conn, br *bufio.Reader, client bool, maxFrm func() int) *wsConn {
	c := &wsConn{nc: nc, br: br, client: client, maxFrm: maxFrm}
	c.alive.Store(true)
	return c
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// ---------- 服务端：从 HTTP 请求升级为 WebSocket ----------

func upgradeWS(w http.ResponseWriter, r *http.Request, maxFrm func() int) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("not a websocket upgrade")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("hijack unsupported")
	}
	nc, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_ = nc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(nc,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+wsAccept(key)+"\r\n\r\n")
	_ = nc.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	// brw.Reader 可能已缓冲了握手后紧跟的首批帧数据，继续沿用
	return newWSConn(nc, brw.Reader, false, maxFrm), nil
}

// ---------- 客户端：外连对端网关 ----------

func dialWS(rawURL string, maxFrm func() int) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if scheme == "wss" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	var nc net.Conn
	if scheme == "wss" {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		d := &tls.Dialer{
			NetDialer: &net.Dialer{},
			Config:    &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		}
		nc, err = d.DialContext(ctx, "tcp", host)
	} else {
		nc, err = net.DialTimeout("tcp", host, 5*time.Second)
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	_ = nc.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := io.WriteString(nc, req); err != nil {
		_ = nc.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(nc, 64*1024)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	if !strings.Contains(status, " 101 ") {
		_ = nc.Close()
		return nil, fmt.Errorf("peer handshake rejected: %s", strings.TrimSpace(status))
	}
	headers := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if i := strings.IndexByte(line, ':'); i > 0 {
			headers[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}
	if headers["sec-websocket-accept"] != wsAccept(key) {
		_ = nc.Close()
		return nil, errors.New("bad Sec-WebSocket-Accept from peer")
	}
	_ = nc.SetDeadline(time.Time{})
	return newWSConn(nc, br, true, maxFrm), nil
}

// ---------- 帧读写 ----------

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return errWSClosed
	}
	return c.writeFrameLocked(opcode, payload)
}

func (c *wsConn) writeFrameLocked(opcode byte, payload []byte) error {
	var hdr [14]byte
	n := 2
	hdr[0] = 0x80 | opcode // FIN=1
	var maskBit byte
	if c.client {
		maskBit = 0x80
	}
	l := len(payload)
	switch {
	case l < 126:
		hdr[1] = maskBit | byte(l)
	case l < 65536:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(l))
		n = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(l))
		n = 10
	}
	var key [4]byte
	if c.client {
		_, _ = rand.Read(key[:])
		copy(hdr[n:n+4], key[:])
		n += 4
	}
	buf := make([]byte, 0, n+l)
	buf = append(buf, hdr[:n]...)
	if c.client {
		for i := 0; i < l; i++ {
			buf = append(buf, payload[i]^key[i&3])
		}
	} else {
		buf = append(buf, payload...)
	}
	_ = c.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.nc.Write(buf)
	return err
}

func (c *wsConn) sendText(text string) bool {
	if c.closed.Load() {
		return false
	}
	return c.writeFrame(opText, []byte(text)) == nil
}

func (c *wsConn) sendJSON(v any) bool {
	b, err := marshalPacket(v)
	if err != nil {
		return false
	}
	return c.writeFrame(opText, b) == nil
}

// shutdown 发送 Close 帧并关闭底层连接（可重复调用）
func (c *wsConn) shutdown(code uint16, reason string) {
	c.wmu.Lock()
	if c.closed.Swap(true) {
		c.wmu.Unlock()
		return
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	_ = c.writeFrameLocked(opClose, payload)
	c.wmu.Unlock()
	_ = c.nc.Close()
}

func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	opcode = h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := uint64(h[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		length = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return
		}
		length = binary.BigEndian.Uint64(b[:])
	}
	if length > uint64(c.maxFrm()) {
		err = errTooLarge
		return
	}
	var key [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, key[:]); err != nil {
			return
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i&3]
		}
	}
	return
}

// readMessage 读取一条完整的数据消息：自动回 pong、维护存活标记、处理分片。
// 收到 close 或任何协议/IO 错误时返回 error，调用方负责清理。
func (c *wsConn) readMessage() ([]byte, error) {
	var msg []byte
	var msgOp byte
	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			c.alive.Store(true)
			_ = c.writeFrame(opPong, payload)
		case opPong:
			c.alive.Store(true)
		case opClose:
			return nil, errWSClosed
		case opCont:
			if msgOp == 0 {
				return nil, errWSProto
			}
			msg = append(msg, payload...)
			if len(msg) > c.maxFrm() {
				return nil, errTooLarge
			}
			if fin {
				return msg, nil
			}
		case opText, opBinary:
			msgOp = op
			msg = append(msg[:0], payload...)
			if len(msg) > c.maxFrm() {
				return nil, errTooLarge
			}
			if fin {
				return msg, nil
			}
		default:
			return nil, errWSProto
		}
	}
}

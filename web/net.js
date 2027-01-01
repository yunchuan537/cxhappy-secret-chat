/**
 * 创想.密聊 · 网关连接层
 * 只负责把密文信封投递给转发网关；网关之间可自由互联。
 * 多个网关时自动优选延迟最低的可用网关，主用断线自动切换，并实时上报每个网关状态。
 */
window.CXKNet = class CXKNet {
  constructor({ id, gateways, onPacket, onStatus }) {
    this.id = id;
    this.gateways = gateways.slice();
    this.onPacket = onPacket || (() => {});
    this.onStatus = onStatus || (() => {});
    this.conns = new Map(); // url -> { ws, ok, gw, latency, closedByUser }
    this.activeUrl = '';    // 当前自动选中的主用网关
    this.stopped = false;
    this.timers = new Map();
    this.helloAt = new Map();
  }

  get connectedUrls() {
    return [...this.conns.entries()].filter(([, c]) => c.ok).map(([u]) => u);
  }

  get online() { return !!this.activeUrl; }

  get activeGateway() {
    return this.activeUrl && this.conns.get(this.activeUrl) ? this.conns.get(this.activeUrl) : null;
  }

  start() {
    this.stopped = false;
    for (const url of this.gateways) this._connect(url);
    this._pickActive();
    this._notify();
  }

  stop() {
    this.stopped = true;
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
    for (const c of this.conns.values()) {
      try { c.ws.close(); } catch (_) {}
    }
    this.conns.clear();
    this.activeUrl = '';
    this.helloAt.clear();
    this._notify();
  }

  setGateways(list) {
    const next = [...new Set(list.filter(Boolean).map(s => s.trim()))];
    const removed = this.gateways.filter(u => !next.includes(u));
    const added = next.filter(u => !this.gateways.includes(u));
    this.gateways = next;
    for (const u of removed) {
      const c = this.conns.get(u);
      if (c) { c.closedByUser = true; try { c.ws.close(); } catch (_) {} this.conns.delete(u); }
      const t = this.timers.get(u); if (t) clearTimeout(t); this.timers.delete(u);
      this.helloAt.delete(u);
    }
    if (this.activeUrl && !next.includes(this.activeUrl)) this.activeUrl = '';
    for (const u of added) this._connect(u);
    this._pickActive();
    this._notify();
  }

  /** 按配置优先级（网关列表顺序）择优：主用仍在线则保持稳定，否则选优先级最高的在线网关，同优先级按延迟 */
  _pickActive() {
    const order = new Map(this.gateways.map((u, i) => [u, i]));
    const online = [...this.conns.entries()].filter(([, c]) =>
      c.ok && c.ws.readyState === WebSocket.OPEN
    );
    if (this.activeUrl && online.some(([u]) => u === this.activeUrl)) return;
    online.sort((a, b) => (order.get(a[0]) ?? 99999) - (order.get(b[0]) ?? 99999) ||
      (a[1].latency || 99999) - (b[1].latency || 99999));
    this.activeUrl = online.length ? online[0][0] : '';
  }

  _notify() {
    // 已停止的实例不再上报状态：避免旧实例的迟到回调覆盖当前网关状态（如误显示「全部网关离线」）
    if (this.stopped) return;
    const list = this.gateways.map(u => {
      const c = this.conns.get(u);
      return {
        url: u,
        ok: !!(c && c.ok),
        gw: c ? (c.gw || '') : '',
        latency: c && c.latency ? c.latency : 0,
        maxFileMB: c ? (c.maxFileMB || 0) : 0,
        limitReason: c ? (c.limitReason || '') : '',
        active: u === this.activeUrl
      };
    });
    this.onStatus(list);
  }

  _connect(url) {
    if (this.stopped || !this.gateways.includes(url)) return;
    let ws;
    try { ws = new WebSocket(url); } catch (_) { this._retry(url); return; }
    const entry = { ws, ok: false, gw: '', latency: 0, maxFileMB: 0, limitReason: '', closedByUser: false };
    this.conns.set(url, entry);
    this.helloAt.set(url, Date.now());

    ws.onopen = () => {
      if (this.stopped || !this.gateways.includes(url)) { ws.close(); return; }
      this.helloAt.set(url, Date.now());
      ws.send(JSON.stringify({ t: 'HELLO', id: this.id }));
    };
    ws.onmessage = (ev) => {
      if (this.stopped || this.conns.get(url) !== entry) return;
      let p;
      try { p = JSON.parse(ev.data); } catch (_) { return; }
      if (p.t === 'WELCOME') {
        entry.ok = true;
        entry.gw = p.gw || '';
        entry.maxFileMB = Number(p.maxFileMB) > 0 ? Number(p.maxFileMB) : 0;
        entry.limitReason = p.limitReason || '';
        entry.latency = Math.max(1, Date.now() - (this.helloAt.get(url) || Date.now()));
        this._pickActive();
        this._notify();
        return;
      }
      if (p.t === 'GW_HELLO' || p.t === 'GW_PONG' || p.t === 'PONG') return;
      this.onPacket(p, url);
    };
    ws.onerror = () => { /* onclose 处理重连 */ };
    ws.onclose = () => {
      entry.ok = false;
      entry.latency = 0;
      this.helloAt.delete(url);
      if (this.activeUrl === url) this.activeUrl = '';
      if (this.stopped || this.conns.get(url) !== entry) return; // 旧实例/已被替换的连接不再上报
      this._pickActive();
      this._notify();
      if (!entry.closedByUser && this.gateways.includes(url)) this._retry(url);
    };
  }

  _retry(url) {
    if (this.timers.has(url)) return;
    const t = setTimeout(() => {
      this.timers.delete(url);
      this._connect(url);
    }, 3000);
    this.timers.set(url, t);
  }

  /**
   * 只投递给自动选中的主用网关；主用发送异常时快速故障切换到下一个在线网关。
   * 网关之间由 PEERS 互联负责跨网关路由，客户端不重复广播。
   */
  send(packet) {
    const text = JSON.stringify(packet);
    const online = this.connectedUrls;
    if (this.activeUrl && !online.includes(this.activeUrl)) {
      this.activeUrl = '';
      this._pickActive();
      this._notify();
    }
    const first = online.includes(this.activeUrl) ? this.activeUrl : online[0];
    const order = first ? [first, ...online.filter(u => u !== first)] : [];
    for (const url of order) {
      const c = this.conns.get(url);
      if (c && c.ok && c.ws.readyState === WebSocket.OPEN) {
        try {
          c.ws.send(text);
          if (url !== this.activeUrl) {
            this.activeUrl = url;
            this._notify();
          }
          return 1;
        } catch (_) {
          c.ok = false;
          if (this.activeUrl === url) this.activeUrl = '';
          this._pickActive();
          this._notify();
        }
      }
    }
    return 0;
  }
};

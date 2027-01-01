/**
 * 创想.密聊 · 主程序
 * 创想happy出品 / 第 001 款
 * 原则：明文永不落盘、私钥永不离开本机、网关零存储
 */
(() => {
  const C = window.CXKCrypto;
  const DB = window.CXKStore;
  const $ = id => document.getElementById(id);
  const RECALL_WINDOW = 2 * 60 * 1000; // 已发送消息 2 分钟内可撤销
  const PRESENCE_TTL = 12000;          // 最近一次收到对方数据包的有效期
  const PROBE_TIMEOUT = 4000;          // 主动探测无回应即判定离线
  const FOUNDER_ID = '0000000000';
  // 创世口令不保存明文：仅保存加盐 PBKDF2-SHA256 哈希（pbkdf2$sha256$迭代$盐$哈希）。
  // 校验时先请求网关做权威判断（服务端持有 ADMIN_PASS / 哈希），全部网关不可达时才回退到本地哈希比对。
  const FOUNDER_PASS_HASH = 'pbkdf2$sha256$210000$hYt0mHfW+7xpFoeN6+093w==$IdXrMBtazuD+nsvD6WO24mV03KuZynWt1mZ5p1cWGCY=';
  function ctEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  // 本地哈希校验（仅在全部网关不可达时作为回退）
  async function verifyFounderHash(pass) {
    try {
      const parts = FOUNDER_PASS_HASH.split('$');
      if (parts.length !== 5 || parts[0] !== 'pbkdf2' || parts[1] !== 'sha256') return false;
      const iter = Number(parts[2]);
      const salt = C.unb64(parts[3]);
      const want = C.unb64(parts[4]);
      const key = await C.subtle.importKey('raw', C.utf8(pass), 'PBKDF2', false, ['deriveBits']);
      const bits = await C.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, key, want.length * 8
      );
      return ctEqual(new Uint8Array(bits), want);
    } catch (_) { return false; }
  }

  // 校验创世口令：网关可达时由网关校验（支持服务端 ADMIN_PASS 覆盖），否则回退本地哈希
  async function verifyFounderPass(pass) {
    if (!pass) return false;
    const list = (S.settings && Array.isArray(S.settings.gateways) && S.settings.gateways.length)
      ? S.settings.gateways : defaultGateways();
    const urls = [...new Set(list.map(statsUrl).filter(Boolean))];
    const rs = await Promise.all(urls.map(async base => {
      try {
        const r = await fetch(base.replace(/\/stats$/, '/config'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pass }),
          signal: AbortSignal.timeout(3000)
        });
        return r.ok;
      } catch (_) { return null; }
    }));
    if (rs.some(x => x === true)) return true;
    if (rs.some(x => x === false)) return false;
    return verifyFounderHash(pass);
  }

  // 创世者入口不展示在公开页面，只能通过隐藏地址 /cxhappy（或 #cxhappy）进入
  const FOUNDER_ROUTE = (() => {
    const p = location.pathname.replace(/\/+$/, '');
    return /^\/cxhappy$/i.test(p) || location.hash.toLowerCase() === '#cxhappy' ||
      new URLSearchParams(location.search).get('founder') === '1';
  })();
  const SELF_NAME = '我自己';
  const MAX_ATTACHMENT = 200 * 1024 * 1024; // 文件/图片/视频应用硬上限 200MB
  const DEFAULT_LIMIT_REASON = '作者资金有限，公开网关难以承载大规模流量。若本项目对您有帮助，欢迎打赏支持，支付宝账号：904053220@qq.com；或将服务私有化部署，自建网关。私有网关默认仅供内部使用，若您愿意将其开放给更多人，我们致以诚挚的欢迎与感谢——「我为人人，人人为我」，共建、共享，这正是开源的精神所在。';
  const GROUP_SYNC_WINDOW = 24 * 60 * 60 * 1000; // 离线成员上线后最多同步最近 24 小时的消息
  const GROUP_SYNC_INTERVAL = 12000;             // 周期协同同步间隔
  const GROUP_SYNC_MIN_GAP = 2500;               // 强制同步最小间隔
  const GROUP_SYNC_MAX_MSGS = 60;                // 单次同步最多条数
  const GROUP_SYNC_MAX_MB = 4;                   // 单次同步密文上限（MB，另按当前网关上限折半保护）
  const GROUP_MEMBER_LIMIT = 100;

  // 群聊目标用 'g:' 前缀与 10 位用户 ID 区分，避免命名冲突
  const isGroupTarget = id => typeof id === 'string' && id.startsWith('g:');
  const targetGid = target => target.slice(2);
  function groupOf(target) {
    return isGroupTarget(target) ? S.groups.get(targetGid(target)) : null;
  }

  const S = {
    ident: null,        // { id, pubB64, privStore, createdAt }
    privRaw: null,      // Uint8Array，仅内存，锁定/销毁时覆写
    privKey: null,      // CryptoKey，仅内存
    settings: { gateways: [] },
    contacts: new Map(),
    messages: [],
    plainCache: new Map(),
    seenMids: new Set(),
    unread: new Map(),
    presence: new Map(),  // peerId -> 最近在线时间戳
    probeAt: new Map(),   // peerId -> 尚未回应的 PRESENCE_REQ 发出时间
    uiSig: '',
    retryTimer: null,
    net: null,
    activePeer: null,
    tab: 'chats',
    detailContact: null,
    detailGroup: null,
    export: null,
    pendingPwd: null,
    requests: [],       // 待审批好友申请（仅存对方公开 ID/公钥，不存私钥/明文）
    blacklist: [],      // 本机黑名单（防骚扰，不上传网关）
    groups: new Map(),  // gid -> 群记录（含成员列表、各版本群密钥的本地密封副本）
    groupKeys: new Map(), // `${gid}:${epoch}` -> Uint8Array 群密钥（仅内存，锁定/销毁清空）
    goutbox: [],        // 群聊待发队列：邀请/密钥轮换/群消息/撤回（密文，网关零存储，上线自动补发）
    groupSyncAt: new Map(), // gid -> 上次发起协同同步时间
    groupOrigin: new Map(), // gid -> 上次同步来源时间（仅用于展示）
    stickers: [],       // 本机自定义表情包（IndexedDB kv 'stickers'，只存本机，不经过网关上传）
    netWasOnline: false,
    gwLimit: { maxFileMB: 20, maxClientMB: 200, limitReason: DEFAULT_LIMIT_REASON },
    adminStats: null,
    adminTimer: null,
    statsTimer: null,
    founderUnlocked: false, // 仅 /cxhappy 路径通过后台密码后为 true
    founderPassVerified: false, // 内存态：每次重新进入后台都必须重新输入密码
    founderGuest: false,    // 本机已有普通身份时，以访客控制台进入后台（不覆盖原身份）
    scan: { stream: null, timer: null, running: false }
  };

  // ---------- 通用 UI ----------
  let toastTimer;
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
  }

  // 复制文本：安全上下文优先 navigator.clipboard；否则（或失败时）退回隐藏 textarea + execCommand('copy')
  async function copyText(text) {
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      try { await navigator.clipboard.writeText(text); return; } catch (e) { /* 退回 execCommand */ }
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '0';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.focus();
    ta.select();
    try { ta.setSelectionRange(0, text.length); } catch (e) { /* 忽略 */ }
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    if (!ok) throw new Error('copy failed');
  }
  function showView(name) {
    for (const v of ['setup', 'unlock', 'destroyed', 'main', 'admin', 'founder']) {
      $('view-' + v).classList.toggle('hidden', v !== name);
    }
  }
  function modal(id, open) { $(id).classList.toggle('hidden', !open); }

  // ---------- 自定义消息框（替代浏览器原生 confirm/prompt，统一品牌风格） ----------
  // uiConfirm(text, opts) -> Promise<boolean>；uiPrompt(text, default) -> Promise<string|null>
  // opts: { title, danger（红色危险样式）, okText, cancelText }
  let dlgResolve = null;
  function showDialog({ title = '确认', text = '', danger = false, okText = '确定', cancelText = '取消', input = null }) {
    return new Promise(resolve => {
      dlgResolve = resolve;
      $('dlg-title').textContent = title;
      $('dlg-text').textContent = text;
      $('dlg-text').classList.toggle('hidden', !text);
      const inp = $('dlg-input');
      inp.classList.toggle('hidden', input === null);
      if (input !== null) inp.value = input;
      document.querySelector('#modal-dialog .cxk-modal').classList.toggle('danger', !!danger);
      $('dlg-ok').textContent = okText;
      $('dlg-cancel').textContent = cancelText;
      $('dlg-cancel').classList.toggle('hidden', !cancelText);
      modal('modal-dialog', true);
      if (input !== null) { inp.focus(); inp.select(); }
      else $('dlg-ok').focus();
    });
  }
  function settleDialog(value) {
    if (!dlgResolve) return;
    const r = dlgResolve; dlgResolve = null;
    modal('modal-dialog', false);
    r(value);
  }
  function uiConfirm(text, opts = {}) { return showDialog({ text, ...opts }); }
  function uiPrompt(text, defaultValue = '', opts = {}) { return showDialog({ input: defaultValue, ...opts }); }

  // ---------- 图片查看器：点击消息图片查看大图 ----------
  function openImageViewer(src, name) {
    $('iv-img').src = src;
    $('iv-name').textContent = name || '加密图片';
    $('img-viewer').classList.remove('hidden');
  }
  function closeImageViewer() {
    $('img-viewer').classList.add('hidden');
    $('iv-img').src = '';
    $('iv-name').textContent = '';
  }
  function bindImageViewer() {
    $('iv-close').onclick = closeImageViewer;
    $('img-viewer').onclick = e => { if (e.target === $('img-viewer') || e.target === $('iv-img')) closeImageViewer(); };
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && !$('img-viewer').classList.contains('hidden')) closeImageViewer();
    });
  }
  function bindDialog() {
    $('dlg-ok').onclick = () => {
      const inp = $('dlg-input');
      settleDialog(inp.classList.contains('hidden') ? true : inp.value);
    };
    $('dlg-cancel').onclick = () => settleDialog(null);
    $('dlg-input').onkeydown = e => { if (e.key === 'Enter') $('dlg-ok').click(); };
    document.addEventListener('keydown', e => { if (dlgResolve && e.key === 'Escape') settleDialog(null); });
    $('modal-dialog').addEventListener('click', e => { if (e.target === $('modal-dialog')) settleDialog(null); });
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function timeStr(ts) {
    const d = new Date(ts);
    return `${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}`;
  }
  function dateStr(ts) {
    return new Date(ts).toLocaleString('zh-CN', { hour12: false });
  }
  function countdown(ms) {
    const s = Math.max(0, Math.ceil(ms / 1000));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }
  /** 仅本机可见的系统提示（不加密传输、不占网关） */
  async function addLocalNotice(peerId, text, revokedMid = '') {
    const rec = { msgId: C.uuid(), peerId, dir: 'sys', text, revokedMid, ts: Date.now(), status: 'local' };
    S.messages.push(rec);
    try { await DB.putMessage(rec); } catch (_) {}
    return rec;
  }
  async function dropMessage(msgId) {
    S.messages = S.messages.filter(m => m.msgId !== msgId);
    S.plainCache.delete(msgId);
    try { await DB.delMessage(msgId); } catch (_) {}
    // 取消/撤回群消息时同步移除本机待发队列中的该条密文，避免继续补发
    const before = S.goutbox.length;
    if (before) {
      S.goutbox = S.goutbox.filter(it => it.mid !== msgId);
      if (S.goutbox.length !== before) { try { await DB.setKV('goutbox', S.goutbox); } catch (_) {} }
    }
  }
  function isRevoked(mid) {
    return mid && S.messages.some(m => m.dir === 'sys' && m.revokedMid === mid);
  }
  // 公网默认部署地址：网页 http://183.129.231.254:38601/  默认网关 38602（可自行添加更多，降低默认复杂度）
  const DEFAULT_GATEWAY_HOST = '183.129.231.254';
  const DEFAULT_GATEWAY_PORTS = [38602];
  // 默认网关别名：ws://183.129.231.254:38602 显示为「创世者」
  const DEFAULT_GW_ALIASES = { 'ws://183.129.231.254:38602': '创世者' };
  function normalizeSettings(st) {
    const s = (st && Array.isArray(st.gateways)) ? st : { gateways: defaultGateways() };
    s.gwAliases = { ...DEFAULT_GW_ALIASES, ...(s.gwAliases || {}) };
    return s;
  }
  function gwAlias(url) {
    const a = S.settings && S.settings.gwAliases && S.settings.gwAliases[url];
    if (typeof a === 'string' && a.trim()) return a.trim();
    return DEFAULT_GW_ALIASES[url] || '';
  }
  function defaultGateways() {
    // 支持通过 ?gw=ws://host:port 预设网关，便于自定义/多网关部署
    const custom = [...new Set(new URLSearchParams(location.search).getAll('gw').filter(Boolean))];
    if (custom.length) return custom;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    // 网页在线版：与页面同主机（http://183.129.231.254:38601 → ws://183.129.231.254:38602；本地 127.0.0.1 同理）
    // App 容器（file:// 或 localhost）没有同源主机：使用公网默认网关主机
    const h = location.hostname;
    const sameHost = (location.protocol === 'http:' || location.protocol === 'https:') && h;
    const host = sameHost ? h : DEFAULT_GATEWAY_HOST;
    return DEFAULT_GATEWAY_PORTS.map(p => `${proto}//${host}:${p}`);
  }

  // ---------- 身份与启动 ----------
  function isFounderIdent(ident) {
    return !!(ident && (ident.founder || ident.id === FOUNDER_ID));
  }
  function isSelfId(id) {
    return !!(S.ident && id === S.ident.id);
  }

  async function createIdentity(founder = false) {
    const btnId = founder ? 'btn-founder-create' : 'btn-create-id';
    const label = founder ? '进入后台' : '生成我的密聊身份';
    const btn = $(btnId);
    btn.disabled = true; btn.textContent = '本机生成 RSA-2048 密钥对中…';
    try {
      const ident = await C.generateIdentity(founder ? FOUNDER_ID : undefined);
      const rec = {
        id: ident.id,
        pubB64: ident.pubB64,
        privStore: { mode: 'plain', rawB64: C.b64(ident.privRaw) },
        createdAt: Date.now(),
        founder: !!founder
      };
      await DB.setKV('identity', rec);
      await DB.setKV('settings', normalizeSettings());
      ident.privRaw.fill(0);
      if (founder) {
        $('founder-pass').value = '';
        $('founder-msg').textContent = '';
      }
      toast(founder ? '创世者身份已生成：' + FOUNDER_ID : '身份已生成：' + rec.id);
      btn.disabled = false; btn.textContent = label;
      await boot();
    } catch (e) {
      toast('生成失败：' + e.message);
      btn.disabled = false; btn.textContent = label;
    }
  }

  async function initPrivKey(raw) {
    S.privRaw = new Uint8Array(raw);
    S.privKey = await C.importPrivateKey(S.privRaw);
  }

  // 串行化启动流程：页面初次加载的 boot() 与创建身份/解锁后的 boot() 必须排队执行，
  // 否则两次 enterApp 并发会创建两个网络实例，旧实例的迟到回调会把状态写成「全部网关离线」。
  let bootChain = Promise.resolve();
  function boot() {
    bootChain = bootChain.then(runBoot, runBoot);
    return bootChain;
  }
  async function runBoot() {
    await DB.open();
    const ident = await DB.getKV('identity');
    const st = await DB.getKV('settings');
    S.settings = normalizeSettings(st);
    const stickers = await DB.getKV('stickers');
    S.stickers = Array.isArray(stickers) ? stickers : [];
    S.founderGuest = false;

    if (FOUNDER_ROUTE) {
      // 每次进入后台（含刷新/重开）都必须重新输入后台密码；校验态只保存在内存
      if (!S.founderPassVerified) {
        S.ident = null;
        S.founderUnlocked = false;
        $('founder-pass').value = '';
        $('founder-msg').textContent = '';
        $('founder-first-change').classList.add('hidden');
        $('btn-founder-create').classList.remove('hidden');
        $('btn-founder-create').textContent = '进入后台';
        showView('founder');
        checkFounderMustChange().then(need => {
          if (!S.founderPassVerified && $('btn-founder-create')) {
            $('btn-founder-create').textContent = need ? '下一步：设置新密码' : '进入后台';
          }
        }).catch(() => {});
        $('founder-pass').focus();
        return;
      }
      // 创世者后台仅通过隐藏路径 /cxhappy 打开；口令校验在页面内完成（网关写配置另有服务端口令校验）
      if (isFounderIdent(ident)) {
        if (ident.id !== FOUNDER_ID) {
          // 自愈：早期版本生成的创世者身份位数不符（如 8 位 0），自动重建为当前固定创世者 ID
          await DB.delKV('identity');
          await createIdentity(true);
          return;
        }
        S.ident = ident;
        S.founderUnlocked = true;
        if (ident.privStore.mode === 'locked') {
          $('unlock-pwd').value = '';
          $('unlock-err').textContent = '';
          showView('unlock');
          $('unlock-pwd').focus();
          return;
        }
        await initPrivKey(C.unb64(ident.privStore.rawB64));
        await enterApp();
        openAdmin();
        return;
      }
      S.ident = null;
      S.founderUnlocked = false;
      $('founder-pass').value = '';
      $('founder-msg').textContent = '';
      showView('founder');
      $('founder-pass').focus();
      return;
    }

    if (await DB.getKV('destroyed')) { showView('destroyed'); return; }
    if (!ident) { showView('setup'); return; }
    S.ident = ident;

    if (ident.privStore.mode === 'locked') {
      $('unlock-pwd').value = '';
      $('unlock-err').textContent = '';
      showView('unlock');
      $('unlock-pwd').focus();
      return;
    }
    await initPrivKey(C.unb64(ident.privStore.rawB64));
    await enterApp();
  }

  async function unlock() {
    const pwd = $('unlock-pwd').value;
    if (!pwd) { $('unlock-err').textContent = '请输入二次密码'; return; }
    try {
      const raw = await C.decryptPrivateKeyRaw(S.ident.privStore.blob, pwd);
      await initPrivKey(raw);
      raw.fill(0);
      $('unlock-err').textContent = '';
      await enterApp();
      if (FOUNDER_ROUTE) openAdmin();
    } catch (_) {
      $('unlock-err').textContent = '密码错误，无法解密本地私钥';
    }
  }

  async function enterApp() {
    showView('main');
    const cs = await DB.allContacts();
    S.contacts.clear();
    for (const c of cs) S.contacts.set(c.id, c);
    S.messages = await DB.allMessages();
    S.messages.sort((a, b) => a.ts - b.ts);
    S.plainCache.clear();
    S.unread.clear();
    S.presence.clear();
    S.probeAt.clear();
    S.uiSig = '';
    // 群聊数据：群记录（含密封的群密钥副本）与待发队列恢复；群密钥本身只在解锁后按需解封
    S.groups.clear();
    S.groupKeys.clear();
    S.groupSyncAt.clear();
    S.groupOrigin.clear();
    for (const g of ((await DB.getKV('groups')) || [])) {
      if (g && typeof g.gid === 'string' && Array.isArray(g.members) && Array.isArray(g.keys)) S.groups.set(g.gid, g);
    }
    S.goutbox = (await DB.getKV('goutbox')) || [];
    S.netWasOnline = false;
    // 旧版本遗留的 sent/unconfirmed 消息统一纳入本机待发队列
    for (const m of S.messages) {
      if (m.dir === 'out' && !m.gid && (m.status === 'sent' || m.status === 'unconfirmed' || m.status === 'pending')) {
        m.status = 'pending';
        await DB.putMessage(m);
      }
    }

    S.requests = (await DB.getKV('requests')) || [];
    S.blacklist = (await DB.getKV('blacklist')) || [];
    renderMe();
    renderContacts();
    renderGateways();
    renderRequests();
    renderBlacklist();
    setTab('chats');

    if (S.net) S.net.stop();
    S.net = new window.CXKNet({
      id: S.ident.id,
      gateways: S.settings.gateways,
      onPacket: handlePacket,
      onStatus: renderNetStatus
    });
    S.net.start();
    startRetryLoop();
    startStatsLoop();
    // 首次使用且未设二次密码时主动建议设置，防止设备丢失泄露
    if (!FOUNDER_ROUTE && S.ident.privStore.mode !== 'locked' && !S.settings.pwdAdviceShown) {
      setTimeout(() => {
        if (S.ident && S.ident.privStore.mode !== 'locked' && !S.settings.pwdAdviceShown) {
          modal('modal-pwd-advice', true);
        }
      }, 500);
    }
  }

  function renderNetStatus(list) {
    const ok = list.filter(x => x.ok);
    const active = list.find(x => x.active && x.ok);
    const badge = $('badge-net');
    badge.classList.toggle('off', ok.length === 0);
    badge.classList.add('clickable');
    badge.title = '点击查看网关状态 · 添加/移除网关';
    badge.innerHTML = '';
    badge.append(el('span', 'cxk-dot'));
    let text;
    if (list.length === 0) text = '未配置网关';
    else if (ok.length === 0) text = `全部网关离线 (0/${list.length})`;
    else text = `已连 ${ok.length}/${list.length} · 主用 ${gwAlias(active.url) || active.gw || active.url.replace(/^wss?:\/\//, '')}`;
    badge.append(document.createTextNode(text));
    $('net-warning').classList.toggle('hidden', list.length > 0);
    renderGateways();
    if (ok.length > 0) {
      retryPending();
      flushGroupOutbox();
      if (!S.netWasOnline) {
        S.netWasOnline = true;
        requestGroupSync(true); // 重新上线：向在线群成员发起协同同步（最近 24 小时）
      }
    } else {
      S.netWasOnline = false;
    }
  }

  function isOnline(peerId) {
    if (isSelfId(peerId)) return true; // 自己给自己发消息无需在线探测
    return Date.now() - (S.presence.get(peerId) || 0) < PRESENCE_TTL;
  }
  /** 等待对方在线：主动探测并轮询 presence，超时判定离线（加好友必须对方在线） */
  function waitPresence(peerId, timeoutMs = 5000) {
    if (isOnline(peerId)) return Promise.resolve(true);
    return new Promise(resolve => {
      const t0 = Date.now();
      probePeer(peerId);
      const timer = setInterval(() => {
        if (isOnline(peerId)) { clearInterval(timer); resolve(true); }
        else if (Date.now() - t0 > timeoutMs) { clearInterval(timer); resolve(false); }
        else probePeer(peerId);
      }, 300);
    });
  }
  function refreshPresence(peerId, ts = Date.now()) {
    if (!C.validId(peerId)) return;
    S.presence.set(peerId, ts);
    S.probeAt.delete(peerId);
  }
  /** 主动探测：同一时刻只保留一个未回应探测，超时由轮询判定离线 */
  function probePeer(peerId) {
    if (isSelfId(peerId)) return; // 给自己发消息为本机加密备忘，不经过网关
    if (!S.net || !S.net.online || !S.ident || !C.validId(peerId)) return;
    const at = S.probeAt.get(peerId);
    if (at && Date.now() - at < PROBE_TIMEOUT) return;
    const sent = S.net.send({ t: 'PRESENCE_REQ', from: S.ident.id, to: peerId, mid: C.uuid(), ts: Date.now() });
    if (sent) S.probeAt.set(peerId, Date.now());
  }

  /** 发送方本机重发队列：网关零存储，未确认的密文与撤销指令只在自己设备排队，上线自动送达 */
  function retryPending() {
    if (!S.net || !S.net.online || !S.ident) return;
    const pending = S.messages.filter(m => m.dir === 'out' && (m.status === 'pending' || m.status === 'revoking'));
    if (!pending.length) return;
    const peers = [...new Set(pending.map(m => m.peerId))];
    for (const peerId of peers) {
      probePeer(peerId);
      for (const rec of pending.filter(m => m.peerId === peerId)) {
        if (rec.status === 'revoking') {
          S.net.send({ t: 'REVOKE', from: S.ident.id, to: peerId, mid: rec.revokeMid, ts: rec.revokedAt, ct: rec.revokeEnv });
        } else {
          S.net.send({ t: 'MSG', from: S.ident.id, to: peerId, mid: rec.msgId, ts: rec.ts, ct: rec.sendEnv || rec.env });
        }
      }
    }
  }

  /** 在线状态与消息状态由同一套探测结果驱动，避免「显示在线却提示不在线」 */
  function probePeerIds() {
    const ids = new Set(S.contacts.keys());
    for (const g of S.groups.values()) {
      for (const m of g.members) {
        if (m && m.id && m.id !== S.ident.id && C.validId(m.id)) ids.add(m.id);
      }
    }
    return [...ids];
  }

  function uiSignature() {
    const presence = probePeerIds().sort().map(id => `${id}:${isOnline(id) ? 1 : 0}`).join(',');
    const pend = S.messages.filter(m => m.dir === 'out' && m.status === 'pending')
      .map(m => `${m.msgId}:${m.status}:${(m.await || []).length}`).join(',');
    const groups = [...S.groups.values()].map(g => `${g.gid}:${g.epoch}:${g.members.length}`).join(',');
    const recallTick = S.messages.some(m => m.dir === 'out' && m.status !== 'revoking' && Date.now() - m.ts < RECALL_WINDOW)
      ? Math.floor(Date.now() / 5000) : '';
    return presence + '|' + pend + '|' + groups + '|' + recallTick;
  }

  function startRetryLoop() {
    if (S.retryTimer) clearInterval(S.retryTimer);
    S.retryTimer = setInterval(() => {
      const now = Date.now();
      // 探测超时且期间没收到对方任何包 -> 明确判定离线，同步刷新头像状态
      for (const [peerId, at] of [...S.probeAt.entries()]) {
        if (now - at >= PROBE_TIMEOUT && now - (S.presence.get(peerId) || 0) >= PROBE_TIMEOUT) {
          S.probeAt.delete(peerId);
          S.presence.delete(peerId);
        }
      }
      for (const id of probePeerIds()) probePeer(id);
      retryPending();
      flushGroupOutbox();
      requestGroupSync(false);
      const sig = uiSignature();
      if (sig !== S.uiSig) {
        S.uiSig = sig;
        renderContacts();
        if (S.activePeer && !$('chat-view').classList.contains('hidden')) renderMessages();
      }
    }, 2000);
  }

  function stopRetryLoop() {
    if (S.retryTimer) { clearInterval(S.retryTimer); S.retryTimer = null; }
  }

  // ---------- 黑名单（本机防骚扰，不上传网关） ----------
  function isBlacklisted(id) {
    return !!id && S.blacklist.some(b => b.id === id);
  }
  async function persistBlacklist() {
    try { await DB.setKV('blacklist', S.blacklist); } catch (_) {}
    renderBlacklist();
  }
  function renderBlacklist() {
    const box = $('blacklist-list');
    if (!box) return;
    box.innerHTML = '';
    if (!S.blacklist.length) { box.append(el('div', 'blacklist-empty', '暂无黑名单 ID')); return; }
    for (const b of S.blacklist) {
      const row = el('div', 'blacklist-item');
      row.append(el('span', 'bid', b.id));
      row.append(el('span', 'bmeta', (b.name && b.name !== b.id ? b.name + ' · ' : '') + dateStr(b.ts)));
      const un = el('button', 'cxk-btn cxk-btn-ghost cxk-btn-sm', '移出');
      un.onclick = () => unblockId(b.id);
      row.append(un);
      box.append(row);
    }
  }
  async function blockId(id, name = '') {
    if (!C.validId(id)) { toast('ID 必须为 10 位小写字母或数字'); return false; }
    if (id === S.ident.id) { toast('不能拉黑自己'); return false; }
    if (isBlacklisted(id)) { toast('该 ID 已在黑名单中'); return false; }
    const c = S.contacts.get(id);
    S.blacklist.unshift({ id, name: name || (c && c.name) || id, ts: Date.now() });
    await persistBlacklist();
    // 清除好友关系、聊天记录、待处理申请与在线状态，彻底阻断骚扰
    if (c) { await DB.delContact(id); S.contacts.delete(id); }
    const msgs = S.messages.filter(m => m.peerId === id);
    for (const m of msgs) await dropMessage(m.msgId);
    const before = S.requests.length;
    S.requests = S.requests.filter(r => r.id !== id);
    if (before !== S.requests.length) await persistRequests();
    S.unread.delete(id); S.presence.delete(id); S.probeAt.delete(id);
    if (S.activePeer === id) backFromChat();
    renderContacts();
    renderMessages();
    renderRequests();
    toast('已拉黑 ' + id + '，其消息与申请将被本机忽略');
    return true;
  }
  async function unblockId(id) {
    S.blacklist = S.blacklist.filter(b => b.id !== id);
    await persistBlacklist();
    toast('已将 ' + id + ' 移出黑名单；需重新发起好友申请');
  }

  /** 给自己发消息：使用自己的公钥加密的「本机备忘 / 文件传输助手」，不经过网关，可随时离线读写 */
  async function ensureSelfContact(open = false) {
    if (!S.ident) return null;
    let c = S.contacts.get(S.ident.id);
    if (!c) {
      const fp = await C.fingerprint(S.ident.pubB64);
      c = { id: S.ident.id, pubB64: S.ident.pubB64, name: SELF_NAME, gateway: '', fp, addedAt: Date.now() };
      await DB.putContact(c);
      S.contacts.set(c.id, c);
      toast('已开启「给自己发消息」：本机加密存储，不经过网关');
    }
    renderContacts();
    if (open) {
      setTab('chats');
      openChat(S.ident.id);
    }
    return c;
  }

  // ---------- 群聊：创建、邀请、群密钥轮换、成员协同同步（网关零存储） ----------
  // 安全模型：
  //   1) 每个群使用随机 AES-256-GCM 群密钥；每个成员各自用自身 RSA 公钥包裹保存一份群密钥，
  //      解锁私钥后才能解封，且 AAD 绑定 gid+epoch，防止跨群/跨版本重放。
  //   2) 新成员加入或成员被移出时，群主轮换群密钥（epoch+1），新成员只拿到新版本密钥，
  //      因此即使拿到旧密文也无法解密——新成员只能看到加入之后的消息。
  //   3) 网关只转发密文、不存储；每个成员本地保存密文副本，其他成员上线时可向任一在线成员
  //      请求协同同步（共建共享），同步范围最多最近 24 小时，且不早于请求者加入时间。
  //   4) 同步请求必须携带群密钥加密的成员证明；同步内容用请求者公钥加密，仅其本人可解。
  const gSyncRate = new Map(); // 同步应答频率限制：`${gid}:${requester}` -> 最近应答时间

  function groupKeyId(gid, epoch) { return gid + ':' + epoch; }
  function groupMember(g, id) {
    return g && Array.isArray(g.members) ? g.members.find(m => m.id === id) : null;
  }
  function memberDisplayName(g, id) {
    if (!S.ident || id === S.ident.id) return '我';
    const m = groupMember(g, id);
    return (m && m.name) || id;
  }
  async function persistGroups() {
    try { await DB.setKV('groups', [...S.groups.values()]); } catch (_) {}
    renderContacts();
  }
  async function persistGoutbox() {
    try { await DB.setKV('goutbox', S.goutbox); } catch (_) {}
  }
  async function unwrapGroupKey(g, keyRec) {
    if (!g || !keyRec) return null;
    const kid = groupKeyId(g.gid, keyRec.epoch);
    if (S.groupKeys.has(kid)) return S.groupKeys.get(kid);
    if (!S.privKey) return null;
    try {
      const j = await C.openJSON(keyRec.keyEnv, S.privKey);
      if (!j || typeof j.k !== 'string') return null;
      const raw = C.unb64(j.k);
      if (raw.length !== 32) return null;
      S.groupKeys.set(kid, raw);
      return raw;
    } catch (_) { return null; }
  }
  async function getGroupKey(g, epoch) {
    if (!g) return null;
    const rec = g.keys.find(k => Number(k.epoch) === Number(epoch));
    if (!rec) return null;
    return unwrapGroupKey(g, rec);
  }
  async function addGroupKey(g, epoch, rawKey) {
    if (!g || !rawKey || rawKey.length !== 32) return;
    S.groupKeys.set(groupKeyId(g.gid, epoch), new Uint8Array(rawKey));
    if (g.keys.some(k => Number(k.epoch) === Number(epoch))) return;
    const keyEnv = await C.sealJSON({ gid: g.gid, epoch, k: C.b64(rawKey) }, S.ident.pubB64);
    g.keys.push({ epoch, keyEnv });
  }
  function sanitizeMembers(arr) {
    if (!Array.isArray(arr) || arr.length < 1 || arr.length > GROUP_MEMBER_LIMIT) return null;
    const out = [], seen = new Set();
    for (const m of arr) {
      if (!m || !C.validId(m.id) || seen.has(m.id)) return null;
      if (typeof m.pubB64 !== 'string' || m.pubB64.length < 100 || m.pubB64.length > 2000) return null;
      const joinedAt = Number(m.joinedAt), joinEpoch = Number(m.joinEpoch);
      if (!Number.isFinite(joinedAt) || joinedAt <= 0 || !Number.isFinite(joinEpoch) || joinEpoch < 1) return null;
      seen.add(m.id);
      out.push({
        id: m.id,
        pubB64: m.pubB64,
        fp: typeof m.fp === 'string' ? m.fp.slice(0, 32) : '',
        name: typeof m.name === 'string' ? m.name.slice(0, 40) : m.id,
        role: m.role === 'owner' ? 'owner' : 'member',
        joinedAt,
        joinEpoch
      });
    }
    return out;
  }

  async function queueGroupInvite(g, member, rawKey) {
    const payload = {
      gid: g.gid, name: g.name, owner: g.owner, epoch: g.epoch, key: C.b64(rawKey),
      createdAt: g.createdAt, members: g.members
    };
    const env = await C.sealJSON(payload, member.pubB64);
    S.goutbox.push({ oid: C.uuid(), kind: 'invite', gid: g.gid, to: member.id, env, ts: Date.now() });
    await persistGoutbox();
  }
  async function distributeGroupKey(g, targets) {
    const rawKey = await getGroupKey(g, g.epoch);
    if (!rawKey) return;
    for (const m of targets) {
      if (!m || m.id === S.ident.id) continue;
      const payload = { gid: g.gid, name: g.name, owner: g.owner, epoch: g.epoch, key: C.b64(rawKey), members: g.members };
      const env = await C.sealJSON(payload, m.pubB64);
      S.goutbox.push({ oid: C.uuid(), kind: 'key', gid: g.gid, to: m.id, epoch: g.epoch, env, ts: Date.now() });
    }
    await persistGoutbox();
  }

  async function createGroup(name, memberIds) {
    if (!S.ident || !S.privKey) { toast('请先生成身份'); return null; }
    const cleanName = String(name || '').trim().slice(0, 30) || '未命名群聊';
    const ids = [...new Set((memberIds || []).filter(id => id && id !== S.ident.id && S.contacts.has(id)))];
    if (!ids.length) { toast('请至少选择一位好友加入群聊'); return null; }
    if (ids.length + 1 > GROUP_MEMBER_LIMIT) { toast('群成员数量已达上限'); return null; }
    const now = Date.now();
    const gid = 'g' + C.uuid().replace(/-/g, '').slice(0, 15);
    const rawKey = C.generateGroupKey();
    const myFp = await C.fingerprint(S.ident.pubB64);
    const members = [{
      id: S.ident.id, pubB64: S.ident.pubB64, fp: myFp, name: '群主', role: 'owner',
      joinedAt: now, joinEpoch: 1
    }];
    for (const id of ids) {
      const c = S.contacts.get(id);
      members.push({ id: c.id, pubB64: c.pubB64, fp: c.fp || '', name: c.name || c.id, role: 'member', joinedAt: now, joinEpoch: 1 });
    }
    const g = { gid, name: cleanName, owner: S.ident.id, epoch: 1, members, keys: [], joinAt: now, createdAt: now };
    await addGroupKey(g, 1, rawKey);
    S.groups.set(gid, g);
    await persistGroups();
    await addLocalNotice('g:' + gid, `你创建了群聊「${cleanName}」：群密钥第 1 版 · 消息端到端加密 · 新成员仅可见加入之后的消息 · 离线成员上线后最多同步最近 24 小时`);
    for (const m of members) {
      if (m.id === S.ident.id) continue;
      await queueGroupInvite(g, m, rawKey);
    }
    flushGroupOutbox();
    return g;
  }

  async function addGroupMember(gid, contactId) {
    const g = S.groups.get(gid);
    if (!g) return false;
    if (g.owner !== S.ident.id) { toast('仅群主可邀请新成员'); return false; }
    if (groupMember(g, contactId)) { toast('该成员已在群中'); return false; }
    const c = S.contacts.get(contactId);
    if (!c) { toast('请先添加对方为好友'); return false; }
    if (g.members.length >= GROUP_MEMBER_LIMIT) { toast('群成员数量已达上限'); return false; }
    const now = Date.now();
    const newEpoch = g.epoch + 1;
    const rawKey = C.generateGroupKey();
    const newMember = {
      id: c.id, pubB64: c.pubB64, fp: c.fp || '', name: c.name || c.id, role: 'member',
      joinedAt: now, joinEpoch: newEpoch
    };
    g.epoch = newEpoch;
    g.members.push(newMember);
    await addGroupKey(g, newEpoch, rawKey);
    await persistGroups();
    // 先给原有成员轮换新密钥，再用新密钥邀请新成员：新成员永远拿不到旧版本群密钥
    await distributeGroupKey(g, g.members.filter(m => m.id !== S.ident.id && m.id !== c.id));
    await queueGroupInvite(g, newMember, rawKey);
    await addLocalNotice('g:' + gid, `你邀请 ${c.name || c.id} 加入群聊；群密钥已轮换至第 ${newEpoch} 版，新成员只能看到加入之后的消息`);
    flushGroupOutbox();
    renderContacts();
    if (S.activePeer === 'g:' + gid) renderMessages();
    toast(`已邀请 ${c.name || c.id}；群密钥轮换到第 ${newEpoch} 版`);
    return true;
  }

  async function removeGroupMember(gid, memberId) {
    const g = S.groups.get(gid);
    if (!g) return false;
    if (g.owner !== S.ident.id) { toast('仅群主可移出成员'); return false; }
    if (memberId === S.ident.id) { toast('群主不能移出自己'); return false; }
    const idx = g.members.findIndex(m => m.id === memberId);
    if (idx < 0) return false;
    const removed = g.members[idx];
    const newEpoch = g.epoch + 1;
    const rawKey = C.generateGroupKey();
    g.members.splice(idx, 1);
    g.epoch = newEpoch;
    await addGroupKey(g, newEpoch, rawKey);
    await persistGroups();
    await distributeGroupKey(g, g.members.filter(m => m.id !== S.ident.id));
    if (S.net && S.net.online) {
      S.net.send({ t: 'G_REMOVED', from: S.ident.id, to: memberId, mid: C.uuid(), ts: Date.now(), gid, epoch: newEpoch });
    }
    await addLocalNotice('g:' + gid, `你将 ${removed.name || removed.id} 移出群聊；群密钥已轮换至第 ${newEpoch} 版，被移出成员无法读取之后的新消息`);
    flushGroupOutbox();
    renderContacts();
    if (S.activePeer === 'g:' + gid) renderMessages();
    toast('已移出成员并轮换群密钥');
    return true;
  }

  /** 群主修改群名：广播 G_RENAME 给全部在线成员，名称仅作展示，不影响群密钥与密文解密 */
  async function renameGroup(gid, name) {
    const g = S.groups.get(gid);
    if (!g) return false;
    if (g.owner !== S.ident.id) { toast('仅群主可修改群名'); return false; }
    const clean = String(name || '').trim().slice(0, 24);
    if (!clean) { toast('群名不能为空'); return false; }
    const old = g.name;
    g.name = clean;
    await persistGroups();
    if (S.net && S.net.online) {
      for (const m of g.members) {
        if (m.id === S.ident.id) continue;
        S.net.send({ t: 'G_RENAME', from: S.ident.id, to: m.id, mid: C.uuid(), ts: Date.now(), gid, name: clean });
      }
    }
    await addLocalNotice('g:' + gid, `群名已由「${old}」修改为「${clean}」`);
    if (S.activePeer === 'g:' + gid) renderMessages();
    toast('群聊已改名为「' + clean + '」');
    return true;
  }

  async function removeGroupLocal(gid, noticeText = '') {
    const g = S.groups.get(gid);
    S.groups.delete(gid);
    for (const k of [...S.groupKeys.keys()]) if (k.startsWith(gid + ':')) S.groupKeys.delete(k);
    // 解散通知（disband）继续保留在待发队列：本群已销毁，但解散包仍需送达其他成员
    S.goutbox = S.goutbox.filter(it => it.gid !== gid || it.kind === 'disband');
    const target = 'g:' + gid;
    S.unread.delete(target);
    const msgs = S.messages.filter(m => m.gid === gid);
    for (const m of msgs) {
      S.messages = S.messages.filter(x => x.msgId !== m.msgId);
      S.plainCache.delete(m.msgId);
      try { await DB.delMessage(m.msgId); } catch (_) {}
    }
    await persistGroups();
    await persistGoutbox();
    if (S.activePeer === target) backFromChat();
    renderContacts();
    if (noticeText) toast(noticeText);
    return g;
  }

  /** 清空当前会话内容：仅删除该会话的全部本机消息记录，好友关系/群成员身份与群密钥全部保留 */
  async function clearPeerRecords(peerId) {
    const msgs = S.messages.filter(m => m.peerId === peerId);
    for (const m of msgs) {
      S.plainCache.delete(m.msgId);
      try { await DB.delMessage(m.msgId); } catch (_) {}
    }
    S.messages = S.messages.filter(m => m.peerId !== peerId);
    S.unread.delete(peerId);
    if (S.activePeer === peerId) renderMessages();
    renderContacts();
  }

  /** 群主解散群聊：向全部其他成员发出 G_DISBAND（走待发队列，离线成员上线后补发），随后销毁本群 */
  async function dissolveGroup(gid) {
    const g = S.groups.get(gid);
    if (!g) return false;
    if (g.owner !== S.ident.id) { toast('仅群主可解散群聊'); return false; }
    const name = g.name;
    await removeGroupLocal(gid, ''); // disband 包不受本群清理影响
    for (const m of g.members) {
      if (m.id === S.ident.id) continue;
      S.goutbox.push({ kind: 'disband', to: m.id, gid, oid: C.uuid(), lastSentAt: 0 });
    }
    await persistGoutbox();
    await flushGroupOutbox();
    toast('已解散群聊「' + name + '」：解散通知将送达全部成员，各自销毁本群记录');
    return true;
  }

  /** 普通成员销毁会话 = 主动退群：尽力发出 G_LEAVE，随后销毁本群全部记录 */
  async function leaveGroup(gid) {
    const g = S.groups.get(gid);
    if (!g) return false;
    if (g.owner === S.ident.id) return dissolveGroup(gid);
    const name = g.name;
    if (S.net && S.net.online) {
      S.net.send({ t: 'G_LEAVE', from: S.ident.id, mid: C.uuid(), ts: Date.now(), gid });
    }
    await removeGroupLocal(gid, '已退出群聊「' + name + '」并销毁本群全部记录');
    return true;
  }

  /** 群主收到成员退群：移出成员并轮换群密钥，退群者无法读取之后的新消息 */
  async function handleMemberLeave(gid, memberId) {
    const g = S.groups.get(gid);
    if (!g || g.owner !== S.ident.id) return;
    const idx = g.members.findIndex(m => m.id === memberId);
    if (idx < 0) return;
    const left = g.members[idx];
    const newEpoch = g.epoch + 1;
    const rawKey = C.generateGroupKey();
    g.members.splice(idx, 1);
    g.epoch = newEpoch;
    await addGroupKey(g, newEpoch, rawKey);
    await persistGroups();
    await distributeGroupKey(g, g.members.filter(m => m.id !== S.ident.id));
    await addLocalNotice('g:' + gid, `${left.name || left.id} 已退出群聊；群密钥已轮换至第 ${newEpoch} 版，退群成员无法读取之后的新消息`);
    flushGroupOutbox();
    renderContacts();
    if (S.detailGroup && S.detailGroup.gid === gid) renderGroupInfo();
    if (S.activePeer === 'g:' + gid) renderMessages();
  }

  /** 群聊待发队列：只存密文/密封信封，目标成员在线时自动补发并等待确认 */
  async function flushGroupOutbox() {
    if (!S.net || !S.net.online || !S.ident || !S.goutbox.length) return;
    const now = Date.now();
    for (const item of S.goutbox) {
      const online = isOnline(item.to);
      const control = item.kind === 'invite' || item.kind === 'key' || item.kind === 'disband';
      // 控制类（邀请/密钥轮换）首次即使对端状态未明也尝试发出；其余仅在对方在线时发送
      if (!online && !(control && !item.lastSentAt)) continue;
      if (item.lastSentAt && now - item.lastSentAt < 5000) continue;
      item.lastSentAt = now;
      let pkt = null;
      if (item.kind === 'invite') pkt = { t: 'G_INVITE', from: S.ident.id, to: item.to, mid: item.oid, ts: now, gid: item.gid, ct: item.env };
      else if (item.kind === 'key') pkt = { t: 'G_KEY', from: S.ident.id, to: item.to, mid: item.oid, gid: item.gid, epoch: item.epoch, ct: item.env };
      else if (item.kind === 'msg') pkt = { t: 'GMSG', from: S.ident.id, to: item.to, gid: item.gid, epoch: item.epoch, mid: item.mid, ts: item.ts, ct: item.ct };
      else if (item.kind === 'revoke') pkt = { t: 'G_REVOKE', from: S.ident.id, to: item.to, gid: item.gid, epoch: item.epoch, mid: item.rid, ts: item.ts, ct: item.ct };
      else if (item.kind === 'disband') pkt = { t: 'G_DISBAND', from: S.ident.id, to: item.to, mid: item.oid, gid: item.gid };
      if (pkt) S.net.send(pkt);
    }
  }

  async function dropOutbox(pred) {
    const before = S.goutbox.length;
    S.goutbox = S.goutbox.filter(it => !pred(it));
    if (S.goutbox.length !== before) { await persistGoutbox(); return true; }
    return false;
  }

  async function sendGroupSyncRequest(g, target, now, full = false) {
    const rawKey = await getGroupKey(g, g.epoch);
    if (!rawKey) return false;
    try {
      const proof = await C.sealJSONWithKey(
        { gid: g.gid, from: S.ident.id, nonce: C.uuid(), ts: now },
        rawKey, C.groupAad(g.gid, g.epoch, 'proof')
      );
      // 增量同步：从本地最新消息往前留 30 秒重叠，避免时钟偏差漏消息；离线超过 24 小时仍以 24 小时窗口为上限
      let newest = 0;
      for (const m of S.messages) {
        if (m.gid === g.gid && m.dir !== 'sys' && Number(m.ts) > newest) newest = Number(m.ts);
      }
      const floor = Math.max(Number(g.joinAt) || 0, now - GROUP_SYNC_WINDOW);
      const since = full || !newest ? floor : Math.max(floor, newest - 30000);
      return S.net.send({ t: 'G_SYNC_REQ', from: S.ident.id, to: target.id, mid: C.uuid(), ts: now, gid: g.gid, since, proof }) > 0;
    } catch (_) { return false; }
  }

  /** 向在线群成员发起协同同步：所有成员都保存密文副本，任一在线成员都能为他人补全（共建共享） */
  async function requestGroupSync(force = false, onlyGid = '', onlyPeer = '', full = false) {
    if (!S.net || !S.net.online || !S.ident || !S.privKey || !S.groups.size) return;
    const now = Date.now();
    for (const g of S.groups.values()) {
      if (onlyGid && g.gid !== onlyGid) continue;
      if (!onlyPeer) {
        const last = S.groupSyncAt.get(g.gid) || 0;
        const gap = force ? GROUP_SYNC_MIN_GAP : GROUP_SYNC_INTERVAL;
        if (now - last < gap) continue;
      }
      const peers = g.members.filter(m => m.id !== S.ident.id && C.validId(m.id) && isOnline(m.id) && !isBlacklisted(m.id));
      if (!peers.length) continue;
      let targets;
      if (onlyPeer) targets = peers.filter(m => m.id === onlyPeer);
      else {
        const shuffled = peers.slice().sort(() => Math.random() - 0.5);
        targets = shuffled.slice(0, Math.min(2, shuffled.length));
      }
      if (!targets.length) continue;
      S.groupSyncAt.set(g.gid, now);
      for (const t of targets) await sendGroupSyncRequest(g, t, now, full);
    }
  }

  async function sendGroupPayload(g, plainObj) {
    const now = Date.now();
    const epoch = g.epoch;
    const rawKey = await getGroupKey(g, epoch);
    if (!rawKey) { toast('群密钥尚未就绪，无法加密发送'); return; }
    const targets = g.members.filter(m => m.id !== S.ident.id).map(m => m.id);
    const mid = C.uuid();
    const full = { ...plainObj, gid: g.gid, from: S.ident.id, ts: now, epoch };
    try {
      const ct = await C.sealJSONWithKey(full, rawKey, C.groupAad(g.gid, epoch, 'msg'));
      const rec = {
        msgId: mid, peerId: 'g:' + g.gid, gid: g.gid, dir: 'out', sender: S.ident.id,
        env: ct, epoch, ts: now, status: targets.length ? 'pending' : 'acked'
      };
      if (targets.length) rec.await = targets.slice();
      S.messages.push(rec);
      S.plainCache.set(mid, full);
      for (const to of targets) {
        S.goutbox.push({ oid: C.uuid(), kind: 'msg', gid: g.gid, to, mid, epoch, ct, ts: now });
      }
      await DB.putMessage(rec);
      await persistGoutbox();
      renderMessages();
      renderContacts();
      flushGroupOutbox();
    } catch (e) { toast('群聊加密失败：' + e.message); }
  }

  // ---- 群聊协议包处理 ----
  async function handleGroupInvite(p) {
    let pl;
    try { pl = await C.openJSON(p.ct, S.privKey); } catch (_) { return; }
    if (!pl || typeof pl.gid !== 'string' || !/^g[a-f0-9]{8,31}$/.test(pl.gid) || typeof pl.name !== 'string') return;
    if (pl.owner !== p.from) return; // 仅群主可发出邀请
    const members = sanitizeMembers(pl.members);
    if (!members) return;
    const me = members.find(m => m.id === S.ident.id);
    const owner = members.find(m => m.id === pl.owner);
    if (!me || !owner || owner.role !== 'owner') return;
    const epoch = Number(pl.epoch);
    if (!Number.isFinite(epoch) || epoch < 1 || epoch !== Number(me.joinEpoch)) return;
    const raw = C.unb64(String(pl.key || ''));
    if (raw.length !== 32) return;
    let g = S.groups.get(pl.gid);
    if (!g) {
      g = {
        gid: pl.gid,
        name: pl.name.trim().slice(0, 30) || '群聊',
        owner: pl.owner,
        epoch,
        members,
        keys: [],
        joinAt: me.joinedAt,
        createdAt: Number(pl.createdAt) || Date.now()
      };
      S.groups.set(g.gid, g);
      await addGroupKey(g, epoch, raw);
      await persistGroups();
      await addLocalNotice('g:' + g.gid, `你已加入群聊「${g.name}」：群密钥第 ${epoch} 版 · 仅同步加入之后的消息 · 离线重连最多同步最近 24 小时`);
      if (S.activePeer === 'g:' + g.gid) renderMessages();
      requestGroupSync(true, g.gid);
    } else if (epoch > g.epoch && members.some(m => m.id === S.ident.id)) {
      g.epoch = epoch;
      g.members = members;
      await addGroupKey(g, epoch, raw);
      await persistGroups();
    }
    if (S.net) S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'invite', ts: Date.now() });
    toast('你已加入群聊：' + g.name);
  }

  async function handleGroupKey(p) {
    const g = S.groups.get(p.gid);
    if (!g || !p.ct) return;
    let pl;
    try { pl = await C.openJSON(p.ct, S.privKey); } catch (_) { return; }
    if (!pl || pl.gid !== p.gid || pl.owner !== g.owner || p.from !== g.owner) return;
    const members = sanitizeMembers(pl.members);
    if (!members) return;
    const epoch = Number(pl.epoch);
    const raw = C.unb64(String(pl.key || ''));
    if (!Number.isFinite(epoch) || epoch < 1 || raw.length !== 32) return;
    if (!members.some(m => m.id === S.ident.id)) { await removeGroupLocal(g.gid, '你已被移出群聊'); return; }
    if (epoch > g.epoch) {
      const localMe = groupMember(g, S.ident.id);
      const nm = members.find(m => m.id === S.ident.id);
      // 自己的加入时间与加入版本不可被改写，确保不会获得加入之前的旧密钥
      if (localMe && nm) { nm.joinedAt = localMe.joinedAt; nm.joinEpoch = localMe.joinEpoch; }
      g.epoch = epoch;
      g.members = members;
      if (typeof pl.name === 'string' && pl.name.trim()) g.name = pl.name.trim().slice(0, 30);
      await addGroupKey(g, epoch, raw);
      await persistGroups();
      if (S.activePeer === 'g:' + g.gid) renderMessages();
      toast(`群「${g.name}」密钥已轮换到第 ${epoch} 版`);
    }
    if (S.net) S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'key', epoch, ts: Date.now() });
  }

  async function handleGroupSyncReq(p) {
    const g = S.groups.get(p.gid);
    if (!g || !p.proof) return;
    const requester = groupMember(g, p.from);
    if (!requester) return;
    const now = Date.now();
    const rl = gSyncRate.get(p.gid + ':' + p.from) || 0;
    if (now - rl < 1500) return;
    // 证明校验：请求者必须持有某版权限内的群密钥（非成员无法伪造）
    let proofOk = false;
    const keysDesc = g.keys.slice().sort((a, b) => Number(b.epoch) - Number(a.epoch));
    for (const kr of keysDesc) {
      if (Number(kr.epoch) < (Number(requester.joinEpoch) || 1)) continue;
      const raw = await unwrapGroupKey(g, kr);
      if (!raw) continue;
      try {
        const pl = await C.openJSONWithKey(p.proof, raw, C.groupAad(g.gid, kr.epoch, 'proof'));
        if (pl && pl.gid === g.gid && pl.from === p.from) { proofOk = true; break; }
      } catch (_) {}
    }
    if (!proofOk) return;
    gSyncRate.set(p.gid + ':' + p.from, now);
    // 只提供：最近 24 小时内、不早于请求者加入时间、且密钥版本不早于其加入版本的消息
    const cutoff = Math.max(now - GROUP_SYNC_WINDOW, Number(requester.joinedAt) || 0, Number(p.since) || 0);
    const reqEpoch = Number(requester.joinEpoch) || 1;
    const maxMB = Math.max(1, Math.min(Number(S.gwLimit.maxFileMB) || 20, 200));
    const byteCap = Math.min(GROUP_SYNC_MAX_MB, Math.max(0.5, maxMB * 0.6)) * 1024 * 1024;
    const candidates = S.messages
      .filter(m => m.gid === g.gid && m.dir !== 'sys' && m.env && typeof m.env.iv === 'string' && Number(m.ts) >= cutoff &&
        Number(m.epoch) >= reqEpoch && groupMember(g, m.sender || S.ident.id))
      .sort((a, b) => b.ts - a.ts);
    const msgs = [];
    let bytes = 0;
    for (const m of candidates) {
      if (msgs.length >= GROUP_SYNC_MAX_MSGS) break;
      const size = (m.env && m.env.ct ? String(m.env.ct).length : 0) + 64;
      if (msgs.length && bytes + size > byteCap) break;
      bytes += size;
      msgs.push({ mid: m.msgId, from: m.sender || S.ident.id, ts: m.ts, epoch: m.epoch, ct: m.env });
    }
    msgs.reverse();
    const keys = [];
    for (const kr of g.keys) {
      if (Number(kr.epoch) < reqEpoch) continue; // 新成员拿不到加入前版本的密钥
      const raw = await unwrapGroupKey(g, kr);
      if (raw) keys.push({ epoch: Number(kr.epoch), key: C.b64(raw) });
    }
    const payload = {
      gid: g.gid, name: g.name, owner: g.owner, epoch: g.epoch, members: g.members,
      keys, messages: msgs
    };
    try {
      const env = await C.sealJSON(payload, requester.pubB64); // 仅请求者本人私钥可解
      S.net.send({ t: 'G_SYNC_DATA', from: S.ident.id, to: requester.id, mid: C.uuid(), ts: now, gid: g.gid, ct: env });
    } catch (_) {}
  }

  async function handleGroupSyncData(p) {
    const g = S.groups.get(p.gid);
    if (!g || !p.ct || !groupMember(g, p.from)) return;
    let pl;
    try { pl = await C.openJSON(p.ct, S.privKey); } catch (_) { return; }
    if (!pl || pl.gid !== g.gid) return;
    const myM = groupMember(g, S.ident.id);
    if (!myM) return;
    const myJoinAt = Number(myM.joinedAt) || 0;
    const myJoinEpoch = Number(myM.joinEpoch) || 1;
    let changed = false;
    const inEpoch = Number(pl.epoch) || 0;
    if (inEpoch > g.epoch && pl.owner === g.owner) {
      const incoming = sanitizeMembers(pl.members);
      if (incoming && incoming.some(m => m.id === S.ident.id)) {
        const nm = incoming.find(m => m.id === S.ident.id);
        nm.joinedAt = myJoinAt;       // 自己的加入时间与版本不可被改写
        nm.joinEpoch = myJoinEpoch;
        g.epoch = inEpoch;
        g.members = incoming;
        if (typeof pl.name === 'string' && pl.name.trim()) g.name = pl.name.trim().slice(0, 30);
        changed = true;
      }
    }
    if (Array.isArray(pl.keys)) {
      for (const k of pl.keys) {
        if (!k || !Number.isFinite(Number(k.epoch))) continue;
        const ep = Number(k.epoch);
        if (ep < myJoinEpoch) continue;   // 加入前版本的密钥一律拒收
        if (g.keys.some(x => Number(x.epoch) === ep)) continue;
        const raw = C.unb64(String(k.key || ''));
        if (raw.length !== 32) continue;
        await addGroupKey(g, ep, raw);
        changed = true;
      }
    }
    const cutoff = Math.max(Date.now() - GROUP_SYNC_WINDOW, myJoinAt);
    const existing = new Set(S.messages.map(m => m.msgId));
    let added = 0;
    for (const m of (Array.isArray(pl.messages) ? pl.messages : [])) {
      if (!m || typeof m.mid !== 'string' || !m.ct || typeof m.ct.iv !== 'string' || typeof m.ct.ct !== 'string') continue;
      if (existing.has(m.mid)) continue;
      if (!C.validId(m.from) || !groupMember(g, m.from)) continue;
      const ts = Number(m.ts) || 0;
      const epoch = Number(m.epoch) || 0;
      if (ts < cutoff) continue;          // 离线重连最多同步最近 24 小时，且不早于本人加入
      if (epoch < myJoinEpoch) continue;  // 加入前版本密钥的密文一律拒收
      const rec = {
        msgId: m.mid, peerId: 'g:' + g.gid, gid: g.gid,
        dir: m.from === S.ident.id ? 'out' : 'in',
        sender: m.from, env: m.ct, epoch, ts,
        status: m.from === S.ident.id ? 'acked' : 'ok', synced: true
      };
      S.messages.push(rec);
      existing.add(m.mid);
      try { await DB.putMessage(rec); } catch (_) {}
      const raw = await getGroupKey(g, epoch);
      if (raw) {
        try { S.plainCache.set(m.mid, await C.openJSONWithKey(m.ct, raw, C.groupAad(g.gid, epoch, 'msg'))); } catch (_) {}
      }
      added++;
    }
    if (changed || added) {
      S.messages.sort((a, b) => a.ts - b.ts);
      await persistGroups();
      if (S.activePeer === 'g:' + g.gid) renderMessages();
      else if (added) S.unread.set('g:' + g.gid, (S.unread.get('g:' + g.gid) || 0) + added);
      renderContacts();
      if (added) toast(`已通过成员协同同步 ${added} 条群消息`);
    }
  }

  async function handleGroupMsg(p) {
    const g = S.groups.get(p.gid);
    if (!g || !p.ct || typeof p.ct.iv !== 'string' || typeof p.ct.ct !== 'string') return;
    if (!groupMember(g, p.from)) return; // 只接受当前群成员的群消息
    const ack = () => S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'msg', ts: Date.now() });
    if (S.messages.some(m => m.msgId === p.mid)) { ack(); return; }
    const meM = groupMember(g, S.ident.id);
    const epoch = Number(p.epoch) || 0;
    if (meM && epoch < (Number(meM.joinEpoch) || 1)) { ack(); return; }
    const rec = {
      msgId: p.mid, peerId: 'g:' + g.gid, gid: g.gid, dir: 'in', sender: p.from,
      env: p.ct, epoch, ts: Number(p.ts) || Date.now(), status: 'ok'
    };
    try { await DB.putMessage(rec); } catch (_) { return; }
    S.messages.push(rec);
    const rawKey = await getGroupKey(g, epoch);
    if (rawKey) {
      try { S.plainCache.set(p.mid, await C.openJSONWithKey(p.ct, rawKey, C.groupAad(g.gid, epoch, 'msg'))); } catch (_) {}
    }
    ack();
    const target = 'g:' + g.gid;
    if (S.activePeer === target) { renderMessages(); renderContacts(); }
    else {
      S.unread.set(target, (S.unread.get(target) || 0) + 1);
      renderContacts();
      toast(`群「${g.name}」收到加密消息`);
    }
  }

  async function handleGroupRevoke(p) {
    const g = S.groups.get(p.gid);
    if (!g || !p.ct || !groupMember(g, p.from)) return;
    const epoch = Number(p.epoch) || 0;
    const rawKey = await getGroupKey(g, epoch);
    if (!rawKey) return;
    let pl;
    try { pl = await C.openJSONWithKey(p.ct, rawKey, C.groupAad(g.gid, epoch, 'revoke')); } catch (_) { return; }
    if (!pl || typeof pl.targetMid !== 'string' || pl.targetMid.length < 16) return;
    const rec = S.messages.find(m => m.msgId === pl.targetMid && m.gid === g.gid);
    if (rec) {
      const nm = memberDisplayName(g, rec.sender || p.from);
      await dropMessage(pl.targetMid);
      await addLocalNotice('g:' + g.gid, `${nm} 撤回了一条消息`);
      if (S.activePeer === 'g:' + g.gid) renderMessages();
      renderContacts();
    }
    S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'revoke', ts: Date.now() });
  }

  // ---- 群聊界面 ----
  function openNewGroup() {
    const box = $('group-member-pick');
    if (!box) return;
    box.innerHTML = '';
    const list = [...S.contacts.values()].filter(c => c.id !== S.ident.id && !isBlacklisted(c.id));
    if (!list.length) box.append(el('div', 'muted', '还没有好友，请先添加好友再建群'));
    for (const c of list) {
      const row = el('label', 'group-pick-item');
      const cb = el('input');
      cb.type = 'checkbox'; cb.value = c.id; cb.className = 'group-pick-cb';
      row.append(cb, document.createTextNode(` ${c.name} · ${c.id}`));
      box.append(row);
    }
    $('group-name-input').value = '';
    $('group-new-msg').textContent = '';
    modal('modal-group-new', true);
  }

  function openGroupInfo() {
    const g = groupOf(S.activePeer);
    if (!g) return;
    S.detailGroup = g;
    renderGroupInfo();
    modal('modal-group', true);
  }

  function renderGroupInfo() {
    const g = S.detailGroup;
    if (!g || !S.groups.has(g.gid)) return;
    $('gi-name').textContent = g.name;
    $('gi-meta').textContent = `群 ID ${g.gid} · ${g.members.length} 人 · 群密钥第 ${g.epoch} 版 · 我加入于 ${dateStr(g.joinAt)}`;
    const isOwner = g.owner === S.ident.id;
    const box = $('gi-members');
    box.innerHTML = '';
    for (const m of g.members) {
      const row = el('div', 'group-member-row');
      const label = m.id === S.ident.id ? '我' : (m.name || m.id);
      row.append(el('span', 'gm-name', label));
      row.append(el('span', 'gm-id cxk-mono', m.id));
      if (m.role === 'owner') row.append(el('span', 'cxk-badge on', '群主'));
      else if (m.id === S.ident.id) row.append(el('span', 'cxk-badge on', '我'));
      if (m.id !== S.ident.id) {
        row.append(el('span', 'gm-state', isOnline(m.id) ? '在线' : '离线'));
        if (isOwner) {
          const rm = el('button', 'msg-act cancel', '移出');
          rm.onclick = async () => { if (await removeGroupMember(g.gid, m.id)) renderGroupInfo(); };
          row.append(rm);
        }
      }
      box.append(row);
    }
    $('gi-owner-tools').classList.toggle('hidden', !isOwner);
    $('btn-gi-rename').classList.toggle('hidden', !isOwner);
    $('btn-gi-destroy').textContent = isOwner ? '解散群聊' : '退出群聊';
    if (isOwner) {
      const sel = $('group-invite-select');
      const prev = sel.value;
      sel.innerHTML = '';
      const candidates = [...S.contacts.values()].filter(c => !groupMember(g, c.id));
      if (!candidates.length) sel.append(new Option('暂无可邀请的好友', ''));
      for (const c of candidates) sel.append(new Option(`${c.name} · ${c.id}`, c.id));
      if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
    }
    $('gi-policy').textContent = '端到端安全：仅群成员持有群密钥（各自用公钥密封保存，网关不可见）。新成员加入即轮换群密钥，只能解密加入之后的消息；离线成员重新上线后最多同步最近 24 小时的消息；任一在线成员都可为其他成员协同补全密文（共建共享），转发网关始终零存储。';
  }

  // ---------- 联系人 ----------
  async function saveContact({ id, pubB64, name, gateway }) {
    if (isBlacklisted(id)) throw new Error('对方已在本机黑名单中');
    if (!C.validId(id)) throw new Error('ID 格式不正确');
    if (id === S.ident.id) throw new Error('不能添加自己');
    if (!pubB64 || typeof pubB64 !== 'string') throw new Error('缺少对方公钥');
    await C.importPublicKey(pubB64); // 校验公钥有效性
    const fp = await C.fingerprint(pubB64);
    const old = S.contacts.get(id);
    const c = {
      id,
      pubB64,
      name: (old && old.name && old.name !== id && !name) ? old.name : (name || (old && old.name) || id),
      gateway: gateway || (old && old.gateway) || '',
      fp,
      addedAt: (old && old.addedAt) || Date.now()
    };
    await DB.putContact(c);
    S.contacts.set(id, c);
    toast('已保存好友公钥：' + c.name);
    renderContacts();
    return c;
  }

  // ---------- 好友申请审批 ----------
  async function persistRequests() {
    try { await DB.setKV('requests', S.requests); } catch (_) {}
    renderRequests();
  }
  function renderRequests() {
    const dot = $('req-count');
    if (dot) {
      dot.textContent = String(S.requests.length);
      dot.classList.toggle('hidden', S.requests.length === 0);
    }
    const box = $('request-list');
    if (!box) return;
    box.innerHTML = '';
    if (!S.requests.length) { box.append(el('div', 'muted', '暂无待处理的好友申请')); return; }
    for (const r of S.requests) {
      const item = el('div', 'request-item');
      const head = el('div');
      head.append(el('span', 'rid', r.id));
      head.append(document.createTextNode(' · 指纹 ' + (r.fp || '').slice(0, 8) + ' · ' + timeStr(r.ts)));
      item.append(head);
      const acts = el('div', 'request-actions');
      const yes = el('button', 'cxk-btn cxk-btn-primary cxk-btn-sm', '同意');
      yes.onclick = () => approveRequest(r.mid);
      const no = el('button', 'cxk-btn cxk-btn-ghost cxk-btn-sm', '拒绝');
      no.onclick = () => rejectRequest(r.mid);
      const blk = el('button', 'cxk-btn cxk-btn-danger cxk-btn-sm', '拉黑');
      blk.onclick = () => { S.requests = S.requests.filter(x => x.mid !== r.mid); persistRequests(); blockId(r.id); if (!S.requests.length) modal('modal-requests', false); };
      acts.append(yes, no, blk);
      item.append(acts);
      box.append(item);
    }
  }
  async function approveRequest(mid) {
    const i = S.requests.findIndex(r => r.mid === mid);
    if (i < 0) return;
    const r = S.requests[i];
    S.requests.splice(i, 1);
    try {
      const c = await saveContact({ id: r.id, pubB64: r.pubB64, gateway: r.gwFrom });
      if (S.net) S.net.send({
        t: 'KEY_RES', from: S.ident.id, to: r.id, mid: C.uuid(), ts: Date.now(),
        pubB64: S.ident.pubB64, gwFrom: S.net.activeUrl || ''
      });
      await persistRequests();
      toast(`已同意 ${c.name} 的好友申请`);
    } catch (e) {
      S.requests.splice(i, 0, r);
      await persistRequests();
      toast('同意失败：' + e.message);
    }
    if (!S.requests.length) modal('modal-requests', false);
  }
  async function rejectRequest(mid) {
    const i = S.requests.findIndex(r => r.mid === mid);
    if (i < 0) return;
    const r = S.requests[i];
    S.requests.splice(i, 1);
    if (S.net) S.net.send({ t: 'KEY_REJECT', from: S.ident.id, to: r.id, mid: C.uuid(), ts: Date.now() });
    await persistRequests();
    toast('已拒绝 ' + r.id + ' 的好友申请');
    if (!S.requests.length) modal('modal-requests', false);
  }
  /** 扫码/邀请码：对方主动出示名片，导入后回传自己的公钥完成双向绑定 */
  async function importInvite(info) {
    // 加好友必须对方在线：不在线则提醒，不保存联系人、不发密钥握手
    if (S.net && S.net.online && info && info.id && !isSelfId(info.id)) {
      if (!(await waitPresence(info.id))) {
        throw new Error('对方当前不在线，无法添加。好友添加需要双方都在线（对方上线后再试）；本应用不保存离线申请。');
      }
    }
    const c = await saveContact(info);
    if (S.net && S.net.online) {
      S.net.send({ t: 'KEY_SHARE', from: S.ident.id, to: c.id, mid: C.uuid(), ts: Date.now(), pubB64: S.ident.pubB64, gwFrom: S.net.activeUrl || '' });
    }
    return c;
  }

  function lastMessage(peerId) {
    for (let i = S.messages.length - 1; i >= 0; i--) {
      const m = S.messages[i];
      if (m.peerId === peerId && m.status !== 'revoking' && m.dir !== 'sys') return m;
    }
    return null;
  }

  function renderContacts() {
    const box = $('contact-list');
    box.innerHTML = '';
    const friendsTab = S.tab === 'friends';
    if (S.contacts.size === 0 && (friendsTab || S.groups.size === 0)) {
      const e = el('div', 'contact-empty', friendsTab
        ? '暂无好友\n\n点击「＋ 加好友」扫码或输入对方 10 位 ID（需对方在线）'
        : '暂无会话\n\n点击「＋ 加好友」扫码或输入对方 10 位 ID，或「＋ 建群」创建加密群聊');
      e.style.whiteSpace = 'pre-line';
      box.append(e);
      return;
    }
    const entries = [];
    for (const c of S.contacts.values()) {
      if (friendsTab) { entries.push({ kind: 'c', item: c, target: c.id, ts: c.addedAt, plain: true }); continue; }
      const lm = lastMessage(c.id);
      entries.push({ kind: 'c', item: c, target: c.id, ts: lm ? lm.ts : c.addedAt });
    }
    if (!friendsTab) for (const g of S.groups.values()) {
      const target = 'g:' + g.gid;
      const lm = lastMessage(target);
      entries.push({ kind: 'g', item: g, target, ts: lm ? lm.ts : (g.createdAt || 0) });
    }
    entries.sort((a, b) => b.ts - a.ts);
    for (const e of entries) {
      if (e.kind === 'c') {
        const c = e.item;
        const item = el('div', 'contact-item' + (S.activePeer === c.id ? ' active' : ''));
        item.dataset.target = c.id;
        item.append(el('div', 'avatar', (c.name || c.id).slice(0, 1).toUpperCase()));
        const meta = el('div', 'contact-meta');
        const top = el('div');
        top.append(el('span', 'contact-name', c.name));
        if (isOnline(c.id)) {
          const b = el('span', 'cxk-badge on', isSelfId(c.id) ? '本机' : '在线');
          b.style.marginLeft = '6px';
          top.append(b);
        }
        if (S.unread.get(c.id)) {
          const b = el('span', 'cxk-badge on', String(S.unread.get(c.id)));
          b.style.marginLeft = '6px';
          top.append(b);
        }
        meta.append(top);
        meta.append(el('div', 'contact-id', c.id));
        const last = e.plain ? null : lastMessage(c.id);
        if (last) meta.append(el('div', 'contact-preview',
          last.dir === 'out' ? (last.status === 'pending'
            ? (isOnline(c.id) ? '我：等待对方确认' : '我：留存本地 · 待上线补发')
            : '我：已加密消息') : '收到加密消息'));
        item.append(meta);
        item.onclick = () => openChat(c.id);
        box.append(item);
        continue;
      }
      const g = e.item;
      const target = e.target;
      const item = el('div', 'contact-item' + (S.activePeer === target ? ' active' : ''));
      item.dataset.target = target;
      item.dataset.gid = g.gid;
      item.append(el('div', 'avatar group-avatar', '群'));
      const meta = el('div', 'contact-meta');
      const top = el('div');
      top.append(el('span', 'contact-name', g.name));
      const gb = el('span', 'cxk-badge on', '群聊');
      gb.style.marginLeft = '6px';
      top.append(gb);
      if (S.unread.get(target)) {
        const b = el('span', 'cxk-badge on', String(S.unread.get(target)));
        b.style.marginLeft = '6px';
        top.append(b);
      }
      meta.append(top);
      meta.append(el('div', 'contact-id', `${g.members.length} 人 · 群密钥 v${g.epoch}`));
      const last = lastMessage(target);
      if (last) {
        const sender = last.dir === 'in' ? memberDisplayName(g, last.sender || '') + '：' : '我：';
        meta.append(el('div', 'contact-preview',
          last.dir === 'out' && last.status === 'pending' ? '我：群消息待成员确认' : sender + '已加密群消息'));
      }
      item.append(meta);
      item.onclick = () => openChat(target);
      box.append(item);
    }
  }

  // ---------- 网络包处理 ----------
  async function handlePacket(p, fromUrl) {
    if (!p || !p.mid || !C.validId(p.to) || p.to !== S.ident.id) return;
    if (isBlacklisted(p.from)) return; // 本机直接丢弃黑名单 ID 的一切包
    if (p.t === 'LIMIT_ERROR') {
      syncGatewayLimit(p);
      const label = '该附件';
      toast(`${label}超过当前网关上限 ${p.maxFileMB} MB，未发送：${p.limitReason || ''}`.slice(0, 160));
      return;
    }
    if (S.seenMids.has(p.mid)) {
      // 重发的 MSG/REVOKE/群聊包仍须补发回执，否则对方队列会一直等待确认
      if (p.t === 'MSG') S.net.send({ t: 'ACK', from: S.ident.id, to: p.from, mid: p.mid, ts: Date.now() });
      else if (p.t === 'REVOKE') S.net.send({ t: 'REVOKE_ACK', from: S.ident.id, to: p.from, mid: p.mid, ts: Date.now() });
      else if (p.t === 'GMSG') S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'msg', ts: Date.now() });
      else if (p.t === 'G_INVITE') S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'invite', ts: Date.now() });
      else if (p.t === 'G_KEY') S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'key', epoch: p.epoch, ts: Date.now() });
      else if (p.t === 'G_REVOKE') S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'revoke', ts: Date.now() });
      else if (p.t === 'G_DISBAND') S.net.send({ t: 'G_ACK', from: S.ident.id, to: p.from, mid: C.uuid(), ackMid: p.mid, kind: 'disband', ts: Date.now() });
      return;
    }
    S.seenMids.add(p.mid);
    if (S.seenMids.size > 4000) S.seenMids = new Set([...S.seenMids].slice(-2000));

    // 在线探测：收到请求即回执，使对方可判定是否在线并触发重发
    if (p.t === 'PRESENCE_REQ') {
      refreshPresence(p.from);
      S.uiSig = '';
      if (S.ident) {
        S.net.send({ t: 'PRESENCE', from: S.ident.id, to: p.from, mid: C.uuid(), ts: Date.now(), online: true });
      }
      renderContacts();
      return;
    }
    if (p.t === 'PRESENCE') {
      refreshPresence(p.from);
      S.uiSig = ''; // 强制刷新在线状态
      renderContacts();
      if (S.activePeer === p.from) renderMessages();
      return;
    }

    refreshPresence(p.from);

    // ---------- 群聊协议包 ----------
    if (p.t === 'G_INVITE') { await handleGroupInvite(p); return; }
    if (p.t === 'G_KEY') { await handleGroupKey(p); return; }
    if (p.t === 'G_SYNC_REQ') { await handleGroupSyncReq(p); return; }
    if (p.t === 'G_SYNC_DATA') { await handleGroupSyncData(p); return; }
    if (p.t === 'GMSG') { await handleGroupMsg(p); return; }
    if (p.t === 'G_REVOKE') { await handleGroupRevoke(p); return; }
    if (p.t === 'G_REMOVED') {
      const g = S.groups.get(p.gid);
      if (g && p.from === g.owner) await removeGroupLocal(g.gid, '你已被移出群聊「' + g.name + '」');
      return;
    }
    if (p.t === 'G_DISBAND') {
      // 群主解散：仅接受群主本人发出的解散包，销毁本群全部记录
      const g = S.groups.get(p.gid);
      if (g && p.from === g.owner) await removeGroupLocal(g.gid, '群主已解散群聊「' + g.name + '」，本群记录已销毁');
      return;
    }
    if (p.t === 'G_LEAVE') {
      // 成员主动退群：群主移出该成员并轮换群密钥
      if (p.from && C.validId(p.from)) await handleMemberLeave(p.gid, p.from);
      return;
    }
    if (p.t === 'G_RENAME') {
      // 群主改名：群名仅展示，不影响群密钥与消息解密
      const g = S.groups.get(p.gid);
      if (g && p.from === g.owner && typeof p.name === 'string' && p.name.trim()) {
        g.name = p.name.trim().slice(0, 24);
        await persistGroups();
        if (S.detailGroup && S.detailGroup.gid === p.gid) renderGroupInfo();
        if (S.activePeer === 'g:' + p.gid) renderMessages();
        toast('群聊已改名为「' + g.name + '」');
      }
      return;
    }
    if (p.t === 'G_ACK') {
      const kind = p.kind || 'msg';
      const ackMid = p.ackMid || p.mid;
      if (kind === 'msg') {
        await dropOutbox(it => it.kind === 'msg' && it.mid === ackMid && it.to === p.from);
        const rec = S.messages.find(m => m.msgId === ackMid && m.gid);
        if (rec) {
          if (Array.isArray(rec.await)) rec.await = rec.await.filter(id => id !== p.from);
          if (!rec.await || rec.await.length === 0) { rec.status = 'acked'; delete rec.await; }
          await DB.putMessage(rec);
          renderContacts();
          if (S.activePeer === rec.peerId) renderMessages();
        }
      } else if (kind === 'revoke') {
        await dropOutbox(it => it.kind === 'revoke' && it.rid === ackMid && it.to === p.from);
      } else if (kind === 'invite') {
        await dropOutbox(it => it.kind === 'invite' && it.oid === ackMid && it.to === p.from);
      } else if (kind === 'key') {
        await dropOutbox(it => it.kind === 'key' && it.to === p.from && Number(it.epoch) === Number(p.epoch));
      } else if (kind === 'disband') {
        await dropOutbox(it => it.kind === 'disband' && it.oid === ackMid && it.to === p.from);
      }
      return;
    }

    if (p.t === 'KEY_REQ') {
      if (!p.pubB64 || !C.validId(p.from)) return;
      if (S.contacts.has(p.from)) {
        // 已是好友：允许重新同步公钥，不再弹申请
        try { await saveContact({ id: p.from, pubB64: p.pubB64, gateway: p.gwFrom }); } catch (_) {}
        if (S.privKey && S.net) S.net.send({
          t: 'KEY_RES', from: S.ident.id, to: p.from, mid: C.uuid(), ts: Date.now(),
          pubB64: S.ident.pubB64, gwFrom: S.net.activeUrl || ''
        });
        return;
      }
      if (S.requests.some(r => r.id === p.from)) return;
      try {
        await C.importPublicKey(p.pubB64);
        const fp = await C.fingerprint(p.pubB64);
        S.requests.push({ mid: p.mid, id: p.from, pubB64: p.pubB64, fp, gwFrom: p.gwFrom || '', ts: Date.now() });
        if (S.requests.length > 50) S.requests.shift();
        await persistRequests();
        toast(`收到 ${p.from} 的好友申请，请同意后建立会话`);
        modal('modal-requests', true);
      } catch (_) { /* 无效公钥直接忽略 */ }
      return;
    }

    if (p.t === 'KEY_SHARE') {
      try {
        const c = await saveContact({ id: p.from, pubB64: p.pubB64, gateway: p.gwFrom });
        toast(`对方已同步公钥：${c.name} · 指纹 ${c.fp.slice(0,8)}`);
        renderMessages();
      } catch (_) { toast('对方公钥无效'); }
      return;
    }

    if (p.t === 'KEY_RES') {
      try {
        const c = await saveContact({ id: p.from, pubB64: p.pubB64, gateway: p.gwFrom });
        const before = S.requests.length;
        S.requests = S.requests.filter(r => r.id !== p.from);
        if (before !== S.requests.length) await persistRequests();
        toast(`对方已同意好友申请：${c.name} · 指纹 ${c.fp.slice(0,8)}`);
        renderMessages();
      } catch (_) { toast('对方公钥无效'); }
      return;
    }

    if (p.t === 'KEY_REJECT') {
      toast('对方拒绝了你的好友申请：' + p.from);
      return;
    }

    if (p.t === 'ACK') {
      const i = S.messages.findIndex(m => m.msgId === p.mid);
      if (i >= 0 && S.messages[i].status !== 'acked') {
        S.messages[i].status = 'acked';
        delete S.messages[i].sendEnv; // 送达后清除重发密文，减少本地占用
        await DB.putMessage(S.messages[i]);
        renderContacts();
        if (S.activePeer === p.from) renderMessages();
      }
      return;
    }

    if (p.t === 'REVOKE_ACK') {
      const i = S.messages.findIndex(m => m.dir === 'out' && m.status === 'revoking' && m.revokeMid === p.mid);
      if (i >= 0) {
        await dropMessage(S.messages[i].msgId);
        toast('对方已同步删除该消息');
        renderContacts();
        if (S.activePeer === p.from) renderMessages();
      }
      return;
    }

    if (p.t === 'REVOKE') {
      try {
        const plain = await C.openJSON(p.ct, S.privKey);
        if (plain && typeof plain.targetMid === 'string' && plain.targetMid.length >= 16) {
          const i = S.messages.findIndex(m => m.msgId === plain.targetMid && m.peerId === p.from && m.dir === 'in');
          if (i >= 0) await dropMessage(plain.targetMid);
          await addLocalNotice(p.from, '对方撤回了一条消息', plain.targetMid);
          S.net.send({ t: 'REVOKE_ACK', from: S.ident.id, to: p.from, mid: p.mid, ts: Date.now() });
          if (S.activePeer === p.from) renderMessages();
          renderContacts();
        }
      } catch (_) { /* 无法解析撤销指令 */ }
      return;
    }

    if (p.t === 'MSG') {
      // 若撤销指令先到、消息后到（乱序/重发），丢弃该密文但仍回执
      if (isRevoked(p.mid)) {
        S.net.send({ t: 'ACK', from: S.ident.id, to: p.from, mid: p.mid, ts: Date.now() });
        return;
      }
      const rec = {
        msgId: p.mid, peerId: p.from, dir: 'in',
        env: p.ct, ts: p.ts || Date.now(), status: 'ok'
      };
      try {
        await DB.putMessage(rec);
      } catch (_) { return; }
      S.messages.push(rec);
      if (S.privKey) {
        try {
          S.plainCache.set(p.mid, await C.openJSON(p.ct, S.privKey));
          S.net.send({ t: 'ACK', from: S.ident.id, to: p.from, mid: p.mid, ts: Date.now() });
        } catch (_) { /* 密文无法解开 */ }
      }
      if (S.activePeer === p.from) {
        renderMessages();
      } else {
        S.unread.set(p.from, (S.unread.get(p.from) || 0) + 1);
        renderContacts();
        toast('收到来自 ' + p.from + ' 的加密消息');
      }
    }
  }

  // ---------- 消息渲染与发送 ----------
  async function getPlain(rec) {
    if (S.plainCache.has(rec.msgId)) return S.plainCache.get(rec.msgId);
    if (!S.privKey) return null;
    try {
      let p;
      if (rec.gid) {
        const g = S.groups.get(rec.gid);
        const rawKey = g ? await getGroupKey(g, rec.epoch) : null;
        if (!rawKey) return null;
        p = await C.openJSONWithKey(rec.env, rawKey, C.groupAad(rec.gid, rec.epoch, 'msg'));
      } else {
        p = await C.openJSON(rec.env, S.privKey);
      }
      S.plainCache.set(rec.msgId, p);
      return p;
    } catch (_) { return null; }
  }

  // ---------- 明文复制与导出（用户主动触发，离开应用加密保护前明确提醒） ----------
  function fileStamp(ts) {
    const d = new Date(ts);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}${p(d.getMonth()+1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  }
  function safeName(name) {
    return String(name || '').replace(/[\\/:*?"<>|\r\n]+/g, '_').slice(0, 80) || '';
  }
  function sizeLabel(bytes) {
    const n = Number(bytes) || 0;
    if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }
  function buildPlainFile(plain, rec) {
    const stamp = fileStamp(rec.ts);
    const fallbackMime = (plain.kind === 'image' || plain.kind === 'sticker') ? 'image/png' : plain.kind === 'video' ? 'video/mp4' : 'application/octet-stream';
    const fallbackExt = plain.kind === 'sticker' ? 'png' : plain.kind === 'image' ? 'png' : plain.kind === 'video' ? 'mp4' : 'bin';
    const mime = plain.mime || fallbackMime;
    const ext = (safeName(plain.name || '').match(/\.([a-zA-Z0-9]{1,8})$/) || [])[1] || fallbackExt;
    const bytes = C.unb64(plain.data || '');
    return {
      blob: new Blob([bytes], { type: mime }),
      filename: safeName(plain.name) || `cxk-${plain.kind}-${stamp}.${ext}`,
      mime
    };
  }
  function isTextLikePlain(plain) {
    return plain.kind === 'text' || (plain.kind === 'sticker' && plain.emoji);
  }
  async function copyPlain(plain, rec) {
    try {
      if (isTextLikePlain(plain)) {
        await copyText(plain.emoji || plain.text);
      } else {
        if (!navigator.clipboard || typeof ClipboardItem === 'undefined') throw new Error('unsupported');
        const f = buildPlainFile(plain, rec);
        await navigator.clipboard.write([new ClipboardItem({ [f.mime]: f.blob })]);
      }
      toast('已复制明文到剪贴板，请自行保证数据安全');
    } catch (_) {
      toast(isTextLikePlain(plain) ? '复制失败，请手动选择文本' : '当前浏览器不支持复制此媒体，请改用「保存本地」');
    }
  }
  function askSavePlain(plain, rec) {
    if (isTextLikePlain(plain)) return; // 文本/表情字符仅支持复制，不导出文件
    const f = buildPlainFile(plain, rec);
    S.export = f;
    $('save-file-name').textContent = f.filename;
    modal('modal-save-warn', true);
  }
  function confirmSavePlain() {
    const f = S.export;
    S.export = null;
    modal('modal-save-warn', false);
    if (!f) return;
    const url = URL.createObjectURL(f.blob);
    const a = el('a');
    a.href = url; a.download = f.filename;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    toast('已解密保存到本地（明文），请自行保证数据安全');
  }

  async function renderMessages() {
    const box = $('msg-list');
    box.innerHTML = '';
    if (!S.activePeer) return;
    const c = S.contacts.get(S.activePeer);
    const g = groupOf(S.activePeer);
    if (g) {
      const onlineN = g.members.filter(m => m.id !== S.ident.id && isOnline(m.id)).length;
      $('chat-name').textContent = g.name;
      $('chat-sub').textContent = `群聊 · ${g.members.length} 人 · ${onlineN} 人在线 · 群密钥第 ${g.epoch} 版 · 端到端加密`;
    } else {
      $('chat-name').textContent = c ? c.name : S.activePeer;
      $('chat-sub').textContent = S.activePeer +
        (c && c.fp ? ' · 指纹 ' + c.fp.slice(0, 8) : '') +
        (isSelfId(S.activePeer) ? ' · 本机加密备忘' : (isOnline(S.activePeer) ? ' · 在线' : ' · 离线'));
    }

    const list = S.messages.filter(m => m.peerId === S.activePeer && m.status !== 'revoking');
    for (const rec of list) {
      if (rec.dir === 'sys') {
        box.append(el('div', 'sys-msg', rec.text));
        continue;
      }
      const plain = await getPlain(rec);
      const row = el('div', 'msg-row ' + (rec.dir === 'out' ? 'out' : 'in'));
      if (g && rec.dir === 'in') {
        row.append(el('div', 'msg-sender', memberDisplayName(g, rec.sender || '') + (rec.synced ? ' · 协同同步' : '')));
      }
      const bubble = el('div', 'msg-bubble');
      if (!plain) {
        bubble.textContent = rec.gid
          ? (S.privKey ? '🔒 群消息（等待群密钥同步或密钥版本不匹配）' : '🔒 加密消息（解锁私钥后查看）')
          : '🔒 加密消息（解锁私钥后查看）';
      } else if (plain.kind === 'text') {
        bubble.textContent = plain.text;
      } else if (plain.kind === 'image' || plain.kind === 'video') {
        const media = el('div', 'msg-media');
        const src = `data:${plain.mime || 'application/octet-stream'};base64,${plain.data}`;
        if (plain.kind === 'image') {
          const img = el('img'); img.src = src; img.alt = plain.name || '加密图片';
          img.title = '点击查看大图';
          img.style.cursor = 'zoom-in';
          img.onclick = () => openImageViewer(src, plain.name);
          media.append(img);
        } else {
          const v = el('video'); v.src = src; v.controls = true; v.playsInline = true;
          media.append(v);
        }
        bubble.append(media);
        bubble.append(el('span', 'contact-id', '🔒 ' + (plain.name || (plain.kind === 'image' ? '图片' : '视频'))));
      } else if (plain.kind === 'sticker') {
        if (plain.emoji) {
          bubble.classList.add('sticker-bubble');
          bubble.append(el('span', 'msg-sticker-emoji', plain.emoji));
        } else {
          const media = el('div', 'msg-media sticker-media');
          const img = el('img');
          img.src = `data:${plain.mime || 'image/png'};base64,${plain.data}`;
          img.alt = plain.name || '表情包';
          media.append(img);
          bubble.append(media);
          bubble.append(el('span', 'contact-id', '🔒 ' + (plain.name || '表情包')));
        }
      } else if (plain.kind === 'file') {
        const card = el('div', 'file-card');
        card.append(el('span', 'file-icon', '📄'));
        const info = el('div', 'file-info');
        info.append(el('div', 'file-name', plain.name || '加密文件'));
        info.append(el('div', 'file-meta', sizeLabel(plain.size || (C.unb64(plain.data || '').length)) + (plain.mime ? ' · ' + plain.mime : '')));
        card.append(info);
        bubble.append(card);
        bubble.append(el('span', 'contact-id', '🔒 ' + (plain.name || '加密文件')));
      } else {
        bubble.textContent = '[不支持的消息类型]';
      }
      row.append(bubble);
      let status;
      if (rec.dir === 'out') {
        if (rec.status === 'acked') status = '已送达';
        else if (rec.status === 'pending') {
          if (g) {
            const waiting = Array.isArray(rec.await) && rec.await.length ? rec.await.length : g.members.length - 1;
            const anyOnline = g.members.some(m => m.id !== S.ident.id && isOnline(m.id));
            status = anyOnline
              ? `已发出 · 等待 ${waiting} 位成员确认（离线成员上线后自动同步）`
              : `成员暂不在线 · 消息留存本地，上线后自动补发/协同同步`;
          } else {
            status = isOnline(rec.peerId)
              ? '已发出 · 等待对方确认（本机留存自动补发）'
              : '对方不在线 · 消息先留存本地，等对方上线后会自动补发';
          }
        } else status = '已加密发出';
      } else status = rec.synced ? '已解密 · 经成员协同同步' : '已解密';
      row.append(el('div', 'msg-meta', `${timeStr(rec.ts)} · ${status}`));

      const acts = el('div', 'msg-actions');
      if (plain) {
        const textLike = isTextLikePlain(plain);
        if (plain.kind !== 'file') {
          const cp = el('button', 'msg-act export', textLike ? '复制' : '复制媒体');
          cp.title = '复制解密后的明文到剪贴板，请自行保证数据安全';
          cp.onclick = () => copyPlain(plain, rec);
          acts.append(cp);
        }
        if (!textLike) {
          const sv = el('button', 'msg-act export', '保存本地');
          sv.title = '将解密后的文件/图片/视频/表情包保存到本机，请自行保证数据安全';
          sv.onclick = () => askSavePlain(plain, rec);
          acts.append(sv);
        }
      }
      const left = RECALL_WINDOW - (Date.now() - rec.ts);
      if (rec.dir === 'out' && rec.status === 'pending') {
        const b = el('button', 'msg-act cancel', '取消发送');
        b.onclick = () => deleteMessageLocal(rec.msgId, '已取消该条待发消息');
        acts.append(b);
      }
      if (rec.dir === 'out' && left > 0) {
        const b = el('button', 'msg-act recall', `撤销 ${countdown(left)}`);
        b.title = '2 分钟内可撤销：通知对方客户端删除其本地副本，无法阻止对方已查看或截图';
        b.onclick = () => recallMessage(rec);
        acts.append(b);
      }
      if (rec.status === 'acked' || rec.dir === 'in') {
        const b = el('button', 'msg-act', '删除本机');
        b.title = '仅删除你自己设备上的记录，不影响对方设备';
        b.onclick = () => deleteMessageLocal(rec.msgId, '已删除本机记录（不影响对方设备）');
        acts.append(b);
      }
      if (acts.children.length) row.append(acts);
      box.append(row);
    }
    updatePendingBanner();
    box.scrollTop = box.scrollHeight;
  }

  function updatePendingBanner() {
    const banner = $('pending-banner');
    if (!banner) return;
    const n = S.messages.filter(m => m.dir === 'out' && m.status === 'pending' && m.peerId === S.activePeer).length;
    banner.classList.toggle('hidden', n === 0);
    if (n > 0) {
      const g = groupOf(S.activePeer);
      if (g) {
        const onlineN = g.members.filter(m => m.id !== S.ident.id && isOnline(m.id)).length;
        $('pending-banner-text').textContent = onlineN > 0
          ? `${n} 条群消息已发出，等待成员确认；离线成员上线后将通过本地队列或成员协同同步补全（最多最近 24 小时）`
          : `${n} 条群消息已留存本地，其他成员上线后会自动补发/协同同步`;
      } else if (isOnline(S.activePeer)) {
        $('pending-banner-text').textContent = `${n} 条消息已加密发出，等待对方确认；未确认前留存本机并自动补发`;
      } else {
        $('pending-banner-text').textContent = n > 1
          ? `对方不在线，${n} 条消息先留存本地，等对方上线后会自动补发`
          : '对方不在线，消息先留存本地，等对方上线后会自动补发';
      }
      $('btn-cancel-pending').textContent = `一键取消未发送 (${n})`;
    }
  }

  /** 删除/取消消息：仅作用于本机，网关不存数据，对方设备不受影响 */
  async function deleteMessageLocal(msgId, tip) {
    await dropMessage(msgId);
    renderMessages();
    renderContacts();
    if (tip) toast(tip);
  }

  /** 一键取消当前会话全部未发送（本机排队）消息 */
  async function cancelPending(peerId = S.activePeer) {
    const list = S.messages.filter(m => m.dir === 'out' && m.status === 'pending' && (!peerId || m.peerId === peerId));
    if (!list.length) { toast('没有未发送的消息'); return; }
    for (const m of list) await dropMessage(m.msgId);
    await addLocalNotice(peerId || list[0].peerId, `已取消 ${list.length} 条未发送消息`);
    renderMessages();
    renderContacts();
    toast(`已取消 ${list.length} 条未发送消息`);
  }

  /** 2 分钟内撤销已发送消息：向对方发送加密撤销指令，令其客户端删除本地副本 */
  async function recallMessage(rec) {
    const left = RECALL_WINDOW - (Date.now() - rec.ts);
    if (left <= 0) { toast('超过 2 分钟，无法撤销；可删除本机记录'); renderMessages(); return; }
    if (isSelfId(rec.peerId)) {
      // 给自己的消息只存在本机：撤回即删除该条本机密文
      await dropMessage(rec.msgId);
      renderMessages();
      renderContacts();
      toast('已撤回该消息');
      return;
    }
    if (rec.gid) {
      // 群聊撤回：用群密钥加密撤回指令，分发给全体成员（离线成员上线后由队列补发）
      const g = S.groups.get(rec.gid);
      if (!g) { toast('群聊不存在'); return; }
      const rawKey = await getGroupKey(g, rec.epoch);
      if (!rawKey) { toast('群密钥不可用，无法撤回'); return; }
      try {
        const ts = Date.now();
        const ct = await C.sealJSONWithKey(
          { action: 'REVOKE', targetMid: rec.msgId, gid: g.gid },
          rawKey, C.groupAad(g.gid, rec.epoch, 'revoke')
        );
        const members = g.members.filter(m => m.id !== S.ident.id);
        await dropMessage(rec.msgId);
        for (const m of members) {
          S.goutbox.push({ oid: C.uuid(), rid: C.uuid(), kind: 'revoke', gid: g.gid, to: m.id, targetMid: rec.msgId, epoch: rec.epoch, ct, ts });
        }
        await persistGoutbox();
        await addLocalNotice('g:' + g.gid, '你撤回了一条消息');
        flushGroupOutbox();
        renderMessages();
        renderContacts();
        toast('已撤回该群消息，成员端将删除本地副本（离线成员上线后同步）');
      } catch (e) { toast('撤回失败：' + e.message); }
      return;
    }
    const c = S.contacts.get(rec.peerId);
    if (!c) { toast('好友公钥不存在'); return; }
    try {
      const revokeMid = C.uuid();
      const ts = Date.now();
      const ct = await C.sealJSON({ action: 'REVOKE', targetMid: rec.msgId }, c.pubB64);
      rec.status = 'revoking';
      rec.revokeMid = revokeMid;
      rec.revokeEnv = ct;
      rec.revokedAt = ts;
      delete rec.env;
      delete rec.sendEnv;
      S.plainCache.delete(rec.msgId);
      await DB.putMessage(rec);
      await addLocalNotice(rec.peerId, '你撤回了一条消息', rec.msgId);
      if (S.net && S.net.online) {
        S.net.send({ t: 'REVOKE', from: S.ident.id, to: rec.peerId, mid: revokeMid, ts, ct });
      }
      renderMessages();
      renderContacts();
      toast(isOnline(rec.peerId) ? '已撤销，正在通知对方删除本地副本' : '已撤销，对方上线后将自动删除其本地副本');
    } catch (e) { toast('撤销失败：' + e.message); }
  }

  async function sendPayload(plainObj) {
    const peerId = S.activePeer;
    if (isGroupTarget(peerId)) {
      const g = S.groups.get(targetGid(peerId));
      if (!g) { toast('群聊不存在'); return; }
      await sendGroupPayload(g, plainObj);
      return;
    }
    const c = S.contacts.get(peerId);
    if (!c) { toast('请先添加对方为好友'); return; }
    try {
      // 给自己发消息：本机用自己公钥加密后直接落库，不经过网关，离线也可用（可作加密备忘/文件传输）
      if (isSelfId(peerId)) {
        const env = await C.sealJSON(plainObj, S.ident.pubB64);
        const mid = C.uuid(), ts = Date.now();
        const rec = { msgId: mid, peerId, dir: 'out', env, ts, status: 'acked' };
        S.messages.push(rec);
        S.plainCache.set(mid, plainObj);
        await DB.putMessage(rec);
        renderMessages();
        renderContacts();
        return;
      }
      const env = await C.sealJSON(plainObj, c.pubB64);
      const selfEnv = await C.sealJSON(plainObj, S.ident.pubB64);
      const mid = C.uuid();
      const ts = Date.now();
      const sent = (S.net && S.net.online)
        ? S.net.send({ t: 'MSG', from: S.ident.id, to: peerId, mid, ts, ct: env })
        : 0;
      // 未收到 ACK 前，密文在发送方本机排队并自动重发；网关始终零存储
      const rec = { msgId: mid, peerId, dir: 'out', env: selfEnv, sendEnv: env, ts, status: 'pending' };
      S.messages.push(rec);
      S.plainCache.set(mid, plainObj);
      await DB.putMessage(rec);
      renderMessages();
      renderContacts();
      if (sent) probePeer(peerId);
      if (!S.settings.gateways.length) {
        toast('至少配置一个网关才能通讯，请到「我的」添加转发网关');
      } else if (!sent || !isOnline(peerId)) {
        toast('对方不在线，消息先留存本地，等对方上线后会自动补发');
      } else {
        // 发送时在线则不误报；若 3.5 秒后已被探测判定离线，再提示（此时状态也已同步变离线）
        setTimeout(() => {
          const cur = S.messages.find(m => m.msgId === mid);
          if (cur && cur.status === 'pending' && S.activePeer === peerId && !isOnline(peerId) && S.settings.gateways.length) {
            S.uiSig = '';
            renderContacts();
            renderMessages();
            toast('对方不在线，消息先留存本地，等对方上线后会自动补发');
          }
        }, 3500);
      }
    } catch (e) {
      toast('加密失败：' + e.message);
    }
  }

  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result).split(',')[1]);
      r.onerror = () => reject(r.error);
      r.readAsDataURL(blob);
    });
  }

  async function handleAttachment(file, kind) {
    if (!S.activePeer) { toast('请先选择会话'); return; }
    if (!file) return;
    const label = kind === 'image' ? '图片' : kind === 'video' ? '视频' : '文件';
    if (file.size > MAX_ATTACHMENT) {
      toast(`${label}超过 ${Math.round(MAX_ATTACHMENT / (1024 * 1024))} MB 上限（当前 ${sizeLabel(file.size)}），无法发送`);
      return;
    }
    const gwMax = Math.min(200, Math.max(1, Number(S.gwLimit.maxFileMB) || 20));
    if (file.size > gwMax * 1024 * 1024) {
      $('limit-file-name').textContent = file.name || label;
      $('limit-file-size').textContent = sizeLabel(file.size);
      $('limit-max-mb').textContent = gwMax + ' MB';
      $('limit-reason').textContent = S.gwLimit.limitReason || DEFAULT_LIMIT_REASON;
      modal('modal-limit-warn', true);
      return;
    }
    try {
      const data = await blobToBase64(file);
      await sendPayload({ kind, name: file.name || (label + '.bin'), mime: file.type || 'application/octet-stream', size: file.size, data });
    } catch (e) { toast('文件读取失败：' + e.message); }
  }

  // ---------- 表情包（只存本机；发送与普通消息一样端到端加密，网关零存储） ----------
  const STICKER_EMOJIS = ['😀','😂','🤣','😊','😍','😎','🤔','😅','😭','🥺','😡','😴','👍','👎','👏','🙏','💪','🎉','🔥','❤️','💔','🌹','🍺','🌙','☀️','🐶','🐱','🐷','🚀','🤝','💊','👋'];
  const STICKER_MAX_BYTES = 2 * 1024 * 1024; // 自定义表情图片上限 2MB（表情应轻量；发送时仍受网关上限约束）

  function toggleStickerPanel(open) {
    const p = $('sticker-panel');
    if (!p) return;
    p.classList.toggle('hidden', !open);
    if (open) renderStickers();
  }

  function renderStickers() {
    const eg = $('sticker-emoji-grid');
    if (!eg) return;
    eg.innerHTML = '';
    for (const emo of STICKER_EMOJIS) {
      const b = el('button', 'sticker-item');
      b.type = 'button';
      b.textContent = emo;
      b.title = '发送 ' + emo;
      b.onclick = async () => {
        toggleStickerPanel(false);
        await sendPayload({ kind: 'sticker', emoji: emo });
      };
      eg.append(b);
    }
    const cg = $('sticker-custom-grid');
    cg.innerHTML = '';
    cg.classList.toggle('hidden', !S.stickers.length);
    for (const s of S.stickers) {
      const b = el('button', 'sticker-item sticker-img-item');
      b.type = 'button';
      const img = el('img');
      img.src = `data:${s.mime || 'image/png'};base64,${s.data}`;
      img.alt = s.name || '表情包';
      b.append(img);
      b.title = '发送此表情包 · 右键删除本机表情';
      b.onclick = async () => {
        toggleStickerPanel(false);
        await sendStickerImage(s);
      };
      b.oncontextmenu = async e => {
        e.preventDefault();
        if (!(await uiConfirm('从本机删除这个自定义表情？（不影响已发送的消息）', { title: '删除表情', danger: true, okText: '删除' }))) return;
        S.stickers = S.stickers.filter(x => x !== s);
        await DB.setKV('stickers', S.stickers);
        renderStickers();
      };
      cg.append(b);
    }
  }

  async function sendStickerImage(s) {
    if (!S.activePeer) { toast('请先选择会话'); return; }
    const gwMax = Math.min(200, Math.max(1, Number(S.gwLimit.maxFileMB) || 20));
    if ((s.size || 0) > gwMax * 1024 * 1024) {
      $('limit-file-name').textContent = s.name || '表情包';
      $('limit-file-size').textContent = sizeLabel(s.size || 0);
      $('limit-max-mb').textContent = gwMax + ' MB';
      $('limit-reason').textContent = S.gwLimit.limitReason || DEFAULT_LIMIT_REASON;
      modal('modal-limit-warn', true);
      return;
    }
    await sendPayload({ kind: 'sticker', name: s.name || '表情包.png', mime: s.mime || 'image/png', size: s.size || 0, data: s.data });
  }

  // ---------- 界面导航 ----------
  function setTab(tab) {
    S.tab = tab;
    $('workspace').dataset.tab = tab;
    document.querySelectorAll('.side-tab,.bn-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    $('workspace').classList.remove('chat-open');
    $('chat-empty').classList.toggle('hidden', tab === 'me' || !!S.activePeer);
    $('chat-view').classList.toggle('hidden', tab === 'me' || !S.activePeer);
    $('me-view').classList.toggle('hidden', tab !== 'me');
    if (tab !== 'me') renderContacts();
    if (tab === 'me') renderMe();
  }

  function openChat(id) {
    S.activePeer = id;
    S.unread.delete(id);
    $('workspace').classList.add('chat-open');
    $('chat-view').classList.remove('hidden');
    $('chat-empty').classList.add('hidden');
    $('msg-input').focus();
    if (isGroupTarget(id)) {
      const g = S.groups.get(targetGid(id));
      if (g) for (const m of g.members) if (m.id !== S.ident.id) probePeer(m.id);
      requestGroupSync(true, targetGid(id));
    } else {
      probePeer(id);
    }
    renderContacts();
    renderMessages();
  }

  function backFromChat() {
    S.activePeer = null;
    $('workspace').classList.remove('chat-open');
    $('chat-view').classList.add('hidden');
    $('chat-empty').classList.remove('hidden');
    renderContacts();
  }

  // ---- 版本号与升级记录（以网关 GET /version 为单一事实来源，取不到时回退本地） ----
  const WEB_VERSION = 'v1.2.6';
  const WEB_CHANGELOG = [
    {
      version: 'v1.2.6', date: '2027-01-02', note: '后台密码安全加固 · 首次强制改密',
      items: [
        '每次进入 /cxhappy 后台都必须重新输入后台密码（解锁态仅存内存，刷新即失效）',
        '后台控制台支持在线修改后台密码，同步到所有已配置网关（加盐 PBKDF2 哈希）',
        '首次使用默认口令进入后台强制改密：≥8 位且同时包含大写字母、小写字母、数字和特殊字符'
      ]
    },
    {
      version: 'v1.2.5', date: '2027-01-02', note: '网关表格化管理 · 黑名单下移',
      items: [
        '「我的」页面网关配置改为占满三列的表格：优先级、别名、地址、限制、状态、操作一目了然',
        '表格内直接修改别名与网关地址（改地址自动重连并保留别名与优先级）；限制列只读，自动取自网关广播，不可手动修改',
        '保留 ↑↓ 调整优先级、× 移除且至少留一个网关；黑名单卡片移至页面下方'
      ]
    },
    {
      version: 'v1.2.4', date: '2027-01-02', note: '群聊改名 · 网关别名与优先级',
      items: [
        '群聊支持改名：仅群主可修改群名（≤24 字），G_RENAME 同步全部在线成员，不影响群密钥与消息解密',
        '网关至少保留一个，不能全部删除；可 ↑↓ 调整优先级，主用按列表顺序择优',
        '添加/编辑网关可设置别名；默认网关 ws://183.129.231.254:38602 默认别名「创世者」'
      ]
    },
    {
      version: 'v1.2.3', date: '2027-01-01', note: '会话详情清空记录 · 创世者身份自愈',
      items: [
        '会话详情支持清空当前会话内容：仅删除本机消息记录，好友关系/群成员身份与群密钥保留（群聊不清退）',
        '好友详情「清空记录」、群聊详情「清空记录」+「退出群聊/解散群聊」双按钮分离',
        '创世者身份自愈：早期版本生成的位数不符身份（如 8 位 0）登录时自动重建为固定 10 位创世者 ID'
      ]
    },
    {
      version: 'v1.2.2', date: '2027-01-01', note: '图片大图查看 · 网关状态一键直达',
      items: [
        '图片消息支持点击查看大图：全屏查看器，点击空白处/Esc/关闭按钮退出',
        '右上角网关状态徽章可点击：一键跳转到网关配置，查看各网关在线状态与延迟、添加/移除网关'
      ]
    },
    {
      version: 'v1.2.1', date: '2027-01-01', note: '界面统一 · 自定义消息框',
      items: [
        '取消浏览器原生 confirm/prompt 弹框，全部改为品牌风格自定义消息框：统一标题、正文、确认/取消按钮，危险操作红色实底警示',
        '消息框支持回车确认、Esc 取消、点击遮罩取消；修改备注改为自定义输入框'
      ]
    },
    {
      version: 'v1.2.0', date: '2027-01-01', note: '会话销毁 · 群聊退出与解散',
      items: [
        '会话详情支持销毁会话：好友会话一键销毁本地加密聊天记录（好友关系与公钥保留）',
        '群聊销毁会话：普通成员退出群聊并销毁本群全部记录，群主自动轮换群密钥防退群者继续窃听',
        '群主可解散群聊：解散通知（G_DISBAND）送达全部成员并各自销毁本群记录，离线成员上线后自动补发'
      ]
    },
    {
      version: 'v1.1.0', date: '2027-01-01', note: '表情包发送 · 网关上限动态展示',
      items: [
        '新增表情包发送：内置表情 + 自定义图片表情（≤2MB，只存本机），与普通消息一样端到端加密、可撤销、支持离线补发',
        '发送上限按真实情况展示：不再写死 ≤200MB，输入区实时显示当前网关配置的单文件上限（取自网关参数）',
        '可执行文件内置版本号：--version 参数、启动日志与 Windows 文件属性均显示版本（version.go 单一来源）',
        '部署形态统一为默认单网关（38602）：start 脚本、文档与构件库直链同步更新；自建多网关互联（PEERS）保留为可选能力'
      ]
    },
    { version: 'v1.0.0', date: '2027-01-01', note: '首个公开版本', items: [] }
  ];
  function renderChangelog(entries) {
    const box = $('help-changelog');
    if (!box) return;
    box.innerHTML = entries.map(e =>
      `<div class="cl-item"><b class="cxk-mono">${e.version}</b> <span class="cl-date">${e.date || ''}</span>${e.note ? ' · ' + e.note : ''}` +
      (e.items && e.items.length ? `<ul>${e.items.map(i => `<li>${i}</li>`).join('')}</ul>` : '') +
      `</div>`
    ).join('');
  }
  function renderHelpVersion() {
    $('help-version').textContent = WEB_VERSION;
    $('help-version-src').textContent = '本地';
    renderChangelog(WEB_CHANGELOG);
    // 版本与升级记录由网关提供（/version 属于网关的一部分）
    const gw = (S.net && S.net.gateways && S.net.gateways[0]) || '';
    if (!gw) return;
    const httpUrl = gw.replace(/^ws(s?):\/\//, 'http$1://') + '/version';
    fetch(httpUrl, { cache: 'no-store' })
      .then(r => (r.ok ? r.json() : Promise.reject(new Error('http ' + r.status))))
      .then(v => {
        if (v && v.version) { $('help-version').textContent = v.version; $('help-version-src').textContent = '网关'; }
        if (Array.isArray(v.changelog) && v.changelog.length) renderChangelog(v.changelog);
      })
      .catch(() => {});
  }

  async function copyMyId() {
    if (!S.ident) return;
    try { await copyText(S.ident.id); toast('我的 ID 已复制：' + S.ident.id); }
    catch (_) { toast('我的 ID：' + S.ident.id); }
  }

  // ---------- 我的 ----------
  async function renderMe() {
    if (!S.ident) return;
    const fp = await C.fingerprint(S.ident.pubB64);
    $('me-id').textContent = S.ident.id;
    $('hdr-my-id').textContent = S.ident.id;
    $('empty-my-id').textContent = S.ident.id;
    $('hdr-fp').textContent = '指纹 ' + fp.slice(0, 8);
    $('me-fp').textContent = fp;
    $('me-created').textContent = dateStr(S.ident.createdAt);
    const locked = S.ident.privStore.mode === 'locked';
    $('me-lock-state').textContent = locked ? '二次密码已启用' : '未设置二次密码 · 建议设置';
    $('pwd-advice-inline').textContent = locked
      ? '⚠ 二次密码不保存、不上传，丢失将无法找回，本地私钥将永久无法解密。'
      : '⚠ 建议设置二次密码，防止设备丢失导致聊天信息泄露；二次密码丢失将无法找回，请务必妥善保存。';
    renderGateways();
    renderGatewayLimit();
  }

  function refreshGatewayStatus() {
    renderNetStatus(S.settings.gateways.map(u => {
      const c = S.net ? S.net.conns.get(u) : null;
      return { url: u, ok: !!(c && c.ok), gw: c ? (c.gw || '') : '', latency: c ? (c.latency || 0) : 0, active: !!(S.net && S.net.activeUrl === u) };
    }));
  }

  /** 网关表格：别名/地址可直接编辑；「限制」只读，自动取自网关广播 */
  function renderGateways() {
    const box = $('gateway-list');
    const sum = $('gw-summary');
    if (!box || !S.settings) return;
    const focus = document.activeElement;
    const keep = focus && focus.dataset && focus.dataset.field
      ? { field: focus.dataset.field, url: focus.dataset.url, pos: focus.selectionStart }
      : null;
    const list = S.settings.gateways.map(url => {
      const c = S.net ? S.net.conns.get(url) : null;
      return {
        url, ok: !!(c && c.ok),
        gw: c && c.gw ? c.gw : '',
        latency: c && c.latency ? c.latency : 0,
        maxFileMB: c && c.ok ? (Number(c.maxFileMB) || 0) : 0,
        limitReason: c ? (c.limitReason || '') : '',
        active: !!(S.net && c && c.ok && S.net.activeUrl === url)
      };
    });
    const table = document.createElement('table');
    table.className = 'gw-table';
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    for (const h of ['优先级', '别名', '网关地址', '限制（自动获取）', '状态', '操作']) {
      const th = document.createElement('th');
      th.textContent = h;
      hr.append(th);
    }
    thead.append(hr);
    const tbody = document.createElement('tbody');

    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      const alias = gwAlias(item.url);
      const row = el('tr', 'gateway-item' + (item.ok ? '' : ' offline'));
      row.dataset.url = item.url;

      const cOrder = document.createElement('td');
      cOrder.className = 'gw-order-cell';
      cOrder.append(el('span', 'gw-order', String(i + 1)));
      if (item.active) cOrder.append(el('span', 'gw-primary', '主用'));
      row.append(cOrder);

      const cAlias = document.createElement('td');
      const inAlias = el('input', 'cxk-input gw-cell-input gw-alias-input');
      inAlias.type = 'text'; inAlias.maxLength = 20; inAlias.placeholder = '别名';
      inAlias.value = alias;
      inAlias.dataset.field = 'alias';
      inAlias.dataset.url = item.url;
      inAlias.title = '修改网关别名（留空清除）';
      inAlias.onchange = () => saveGatewayAlias(item.url, inAlias.value);
      inAlias.onkeydown = e => { if (e.key === 'Enter') inAlias.blur(); };
      cAlias.append(inAlias);
      row.append(cAlias);

      const cUrl = document.createElement('td');
      const inUrl = el('input', 'cxk-input cxk-mono gw-cell-input gw-url-input');
      inUrl.type = 'text'; inUrl.placeholder = 'ws://183.129.231.254:38602';
      inUrl.value = item.url;
      inUrl.dataset.field = 'url';
      inUrl.dataset.url = item.url;
      inUrl.title = '修改网关地址（保存后自动重连）';
      inUrl.onchange = () => saveGatewayUrl(item.url, inUrl.value);
      inUrl.onkeydown = e => { if (e.key === 'Enter') inUrl.blur(); };
      cUrl.append(inUrl);
      row.append(cUrl);

      const cLimit = document.createElement('td');
      const limitText = item.maxFileMB ? `≤${item.maxFileMB} MB` : '--';
      const limit = el('span', 'gw-limit-cell', limitText);
      limit.title = '限制由网关自动下发，不可手动修改' +
        (item.limitReason ? '；' + item.limitReason : '');
      cLimit.append(limit);
      row.append(cLimit);

      const cStatus = document.createElement('td');
      cStatus.className = 'gw-status-cell';
      cStatus.append(el('span', 'cxk-badge ' + (item.ok ? 'on' : 'off'), item.ok ? '在线' : '离线'));
      if (item.ok && item.latency) cStatus.append(el('span', 'gw-latency', item.latency + ' ms'));
      if (item.gw) cStatus.append(el('span', 'gw-tag', ' ' + item.gw));
      row.append(cStatus);

      const cActs = document.createElement('td');
      cActs.className = 'gw-acts';
      const up = el('button', 'cxk-btn cxk-btn-ghost cxk-btn-sm gw-act', '↑');
      up.title = '上移（提高优先级）';
      up.disabled = i === 0;
      up.onclick = () => moveGateway(i, -1);
      const down = el('button', 'cxk-btn cxk-btn-ghost cxk-btn-sm gw-act', '↓');
      down.title = '下移（降低优先级）';
      down.disabled = i === list.length - 1;
      down.onclick = () => moveGateway(i, 1);
      const del = el('button', 'cxk-btn cxk-btn-ghost cxk-btn-sm gw-act', '×');
      del.title = list.length <= 1 ? '至少保留一个网关，不能全部删除' : '移除此网关';
      del.onclick = async () => {
        if (S.settings.gateways.length <= 1) { toast('至少保留一个网关，不能全部删除'); return; }
        S.settings.gateways = S.settings.gateways.filter(u => u !== item.url);
        await DB.setKV('settings', S.settings);
        if (S.net) S.net.setGateways(S.settings.gateways);
        refreshGatewayStatus();
        toast('已移除网关' + (alias ? '「' + alias + '」' : ''));
      };
      cActs.append(up, down, del);
      row.append(cActs);
      tbody.append(row);
    }
    table.append(thead, tbody);
    box.innerHTML = '';
    box.append(table);

    if (keep) {
      const next = box.querySelector(`input[data-field="${keep.field}"][data-url="${CSS.escape(keep.url)}"]`);
      if (next) { next.focus(); try { next.setSelectionRange(keep.pos, keep.pos); } catch (_) {} }
    }
    const ok = list.filter(x => x.ok);
    const off = list.filter(x => !x.ok);
    if (!list.length) {
      sum.className = 'gw-summary warn';
      sum.textContent = '至少配置一个网关才能通讯，请在下方添加 ws:// 或 wss:// 转发网关。';
    } else if (!ok.length) {
      sum.className = 'gw-summary warn';
      sum.textContent = `全部网关离线，至少有一个网关在线才能通讯。不在线网关：${off.map(x => (gwAlias(x.url) ? gwAlias(x.url) + ' ' : '') + x.url).join('、')}`;
    } else {
      const active = list.find(x => x.active) || ok[0];
      sum.className = 'gw-summary';
      sum.textContent = `按优先级（列表顺序）选用可用网关：${gwAlias(active.url) ? '「' + gwAlias(active.url) + '」' : ''}${active.url}${active.gw ? '（' + active.gw + '）' : ''} · ${active.latency} ms` +
        (off.length ? `；不在线网关：${off.map(x => (gwAlias(x.url) ? gwAlias(x.url) + ' ' : '') + x.url).join('、')}` : '；全部网关在线');
    }
  }

  /** 行内修改网关别名 */
  async function saveGatewayAlias(url, value) {
    const a = value.trim().slice(0, 20);
    if (a === (S.settings.gwAliases[url] || '')) return;
    S.settings.gwAliases[url] = a;
    await DB.setKV('settings', S.settings);
    refreshGatewayStatus();
    toast(a ? '已更新别名「' + a + '」' : '已清除别名');
  }

  /** 行内修改网关地址：保留优先级与别名，保存后立即重连 */
  async function saveGatewayUrl(oldUrl, value) {
    const u = value.trim();
    if (u === oldUrl) return;
    if (!/^wss?:\/\/[^\s:]+(:\d+)?\/?$/i.test(u)) {
      toast('请输入合法的 ws:// 或 wss:// 网关地址');
      renderGateways();
      return;
    }
    if (S.settings.gateways.includes(u)) { toast('该网关地址已存在'); renderGateways(); return; }
    const idx = S.settings.gateways.indexOf(oldUrl);
    if (idx < 0) return;
    S.settings.gateways[idx] = u;
    if (S.settings.gwAliases[oldUrl]) {
      S.settings.gwAliases[u] = S.settings.gwAliases[oldUrl];
      delete S.settings.gwAliases[oldUrl];
    }
    await DB.setKV('settings', S.settings);
    if (S.net) { S.net.activeUrl = ''; S.net.setGateways(S.settings.gateways); }
    refreshGatewayStatus();
    toast('网关地址已修改，正在重新连接');
  }

  /** 后台密码验证通过且已完成首次改密后，进入后台控制台 */
  async function enterFounderAfterAuth() {
    S.founderPassVerified = true;
    const ident = await DB.getKV('identity');
    if (!ident) { await createIdentity(true); return; }
    if (isFounderIdent(ident)) { await boot(); return; }
    S.founderGuest = true;
    S.founderUnlocked = true;
    S.ident = null;
    const st = await DB.getKV('settings');
    S.settings = normalizeSettings(st);
    openFounderConsole();
  }

  /** 调整网关优先级（列表越靠前越优先），调整后立即按新顺序重选主用 */
  async function moveGateway(idx, delta) {
    const arr = S.settings.gateways;
    const to = idx + delta;
    if (to < 0 || to >= arr.length) return;
    [arr[idx], arr[to]] = [arr[to], arr[idx]];
    await DB.setKV('settings', S.settings);
    if (S.net) { S.net.activeUrl = ''; S.net.setGateways(arr); }
    refreshGatewayStatus();
    toast('网关优先级已调整（列表越靠前越优先）');
  }

  function syncGatewayLimit(info) {
    if (!info) return;
    const next = { ...S.gwLimit };
    if (Number(info.maxFileMB) >= 1 && Number(info.maxFileMB) <= 200) next.maxFileMB = Math.round(Number(info.maxFileMB));
    if (Number(info.maxClientMB)) next.maxClientMB = Number(info.maxClientMB);
    if (typeof info.limitReason === 'string' && info.limitReason.trim()) next.limitReason = info.limitReason.trim();
    S.gwLimit = next;
    renderGatewayLimit();
  }

  function renderGatewayLimit() {
    const g = S.gwLimit;
    const text = `当前网关单文件/图片/视频上限：${g.maxFileMB} MB（应用硬上限 ${g.maxClientMB} MB）\n限制原因：${g.limitReason}`;
    const info = $('gw-limit-info');
    if (info) info.textContent = text;
    const admin = $('admin-gw-config');
    if (admin) admin.textContent = text;
    // 输入区提示按网关真实参数展示（不写死 ≤200MB；maxFileMB 来自网关 WELCOME / /stats）
    const hint = $('compose-hint');
    if (hint) {
      hint.textContent = `🔒 网关上限 ≤${g.maxFileMB}MB · 2分钟内可撤销`;
      hint.title = `文件/图片/视频/表情包上限以当前网关配置为准（当前 ${g.maxFileMB} MB）；2 分钟内可撤销，删除仅本机`;
    }
    const toolNames = { 'file-image': '图片', 'file-video': '视频', 'file-any': '文件' };
    for (const [iid, name] of Object.entries(toolNames)) {
      const lab = $(iid) && $(iid).closest('.tool-btn');
      if (lab) lab.title = `发送加密${name}（网关上限 ${g.maxFileMB} MB）`;
    }
    // 启动者配置面板只在隐藏路径 /cxhappy 且口令校验通过后显示，公开界面上不出现创世者入口
    const isFounder = FOUNDER_ROUTE && S.founderUnlocked;
    const editor = $('gw-founder-config');
    if (editor) editor.classList.toggle('hidden', !isFounder);
    if (isFounder) {
      if (document.activeElement !== $('gw-max-mb')) $('gw-max-mb').value = String(g.maxFileMB);
      if (document.activeElement !== $('gw-reason')) $('gw-reason').value = g.limitReason;
    }
  }

  async function saveGatewayConfig() {
    const mb = Number($('gw-max-mb').value);
    const reason = $('gw-reason').value.trim();
    const pass = $('gw-pass-input').value;
    if (!Number.isFinite(mb) || mb < 1 || mb > 200) { $('gw-pass-msg').textContent = '上限须为 1~200 MB'; return; }
    if (!pass) { $('gw-pass-msg').textContent = '请输入当前后台密码'; return; }
    const urls = [...new Set(S.settings.gateways.map(statsUrl).filter(Boolean))];
    if (!urls.length) { $('gw-pass-msg').textContent = '请至少配置一个在线网关'; return; }
    // 并发 + 单网关超时：任一网关不可达（拒绝连接/丢包黑洞）都不会拖慢其余网关的状态刷新
    const results = await Promise.all(urls.map(async base => {
      try {
        const r = await fetch(base.replace(/\/stats$/, '/config'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-cxk-founder-pass': pass },
          body: JSON.stringify({ pass, maxFileMB: mb, limitReason: reason }),
          signal: AbortSignal.timeout(4000)
        });
        const j = await r.json();
        if (r.ok && j.ok) { syncGatewayLimit(j); return { ok: true }; }
        return { ok: false, err: j.msg || ('HTTP ' + r.status) };
      } catch (e) {
        return { ok: false, err: e && e.name === 'TimeoutError' ? '网关响应超时' : (e.message || '网络错误') };
      }
    }));
    const okCount = results.filter(x => x.ok).length;
    const lastErr = (results.find(x => !x.ok) || {}).err || '';
    $('gw-pass-input').value = '';
    $('gw-pass-msg').textContent = '';
    modal('modal-gw-pass', false);
    if (okCount) {
      await fetchGatewayStats();
      toast(`已将附件上限 ${mb} MB 与原因说明同步到 ${okCount} 个网关`);
    } else toast('配置失败：' + lastErr);
  }

  async function addGateway(url, alias = '') {
    if (!/^wss?:\/\/[^\s:]+(:\d+)?\/?$/i.test(url)) { toast('请输入合法的 ws:// 或 wss:// 网关地址'); return false; }
    if (S.settings.gateways.includes(url)) { toast('网关已存在'); return false; }
    const a = (alias || '').trim();
    S.settings.gateways.push(url);
    if (a) S.settings.gwAliases[url] = a;
    await DB.setKV('settings', S.settings);
    if (S.net) S.net.setGateways(S.settings.gateways);
    $('gw-input').value = '';
    $('gw-alias-input').value = '';
    renderGateways();
    toast('已添加网关' + (a ? '「' + a + '」' : '') + '，正在连接');
    return true;
  }

  // ---------- 后台统计与 Top5 网关 ----------
  function statsUrl(url) {
    try {
      const u = new URL(url);
      u.protocol = u.protocol === 'wss:' ? 'https:' : 'http:';
      u.pathname = '/stats'; u.search = ''; u.hash = '';
      return u.toString();
    } catch (_) { return ''; }
  }

  async function fetchGatewayStats() {
    const urls = [...new Set(S.settings.gateways.map(statsUrl).filter(Boolean))];
    if (!urls.length) { S.adminStats = null; renderTop5(); renderAdmin(); return; }
    // 并发 + 单网关超时：串行无超时的 fetch 在某个网关失联时会把统计/配置刷新卡住数十秒
    const settled = await Promise.all(urls.map(async u => {
      try {
        const r = await fetch(u, { cache: 'no-store', signal: AbortSignal.timeout(2500) });
        if (!r.ok) return null;
        const j = await r.json();
        return j && j.ok ? j : null;
      } catch (_) { return null; }
    }));
    const ok = settled.filter(Boolean);
    if (ok.length) {
      ok.sort((a, b) => b.onlineGateways - a.onlineGateways || b.topGateways.length - a.topGateways.length);
      S.adminStats = ok[0];
      syncGatewayLimit(S.adminStats);
    }
    renderTop5();
    if (!$('view-admin').classList.contains('hidden')) renderAdmin();
  }

  function startStatsLoop() {
    stopStatsLoop();
    fetchGatewayStats();
    S.statsTimer = setInterval(fetchGatewayStats, 5000);
  }
  function stopStatsLoop() {
    if (S.statsTimer) { clearInterval(S.statsTimer); S.statsTimer = null; }
    if (S.adminTimer) { clearInterval(S.adminTimer); S.adminTimer = null; }
  }

  function renderTop5() {
    const list = (S.adminStats && S.adminStats.topGateways) || [];
    const render = box => {
      if (!box) return;
      box.innerHTML = '';
      if (!list.length) { box.textContent = '暂无统计数据'; return; }
      list.forEach((g, i) => {
        const row = el('div', 'top5-row');
        row.append(el('span', 'top5-rank', String(i + 1)));
        row.append(el('span', 'top5-name', `${g.gw || '未知网关'}${g.addr ? ' · ' + g.addr : ''}`));
        row.append(el('span', 'top5-count', (g.messages || 0) + ' 次'));
        if (g.addr && !S.settings.gateways.includes(g.addr)) {
          const add = el('button', 'cxk-btn cxk-btn-sm', '添加');
          add.onclick = () => addGateway(g.addr);
          row.append(add);
        }
        box.append(row);
      });
    };
    render($('gw-top5'));
    render($('admin-top5'));
    const missing = list.filter(g => g.addr && !S.settings.gateways.includes(g.addr));
    const tip = $('gw-top5-tip');
    if (missing.length) {
      $('gw-top5-tip-text').textContent = `有 ${missing.length} 个高频网关尚未配置，可一键设置以获得多网关冗余`;
      tip.classList.remove('hidden');
    } else tip.classList.add('hidden');
  }

  async function setupRecommendedGateways() {
    const list = (S.adminStats && S.adminStats.topGateways) || [];
    const missing = [...new Set(list.map(g => g.addr).filter(u => u && !S.settings.gateways.includes(u)))];
    if (!missing.length) { toast('高频网关均已配置'); return; }
    S.settings.gateways.push(...missing);
    await DB.setKV('settings', S.settings);
    if (S.net) S.net.setGateways(S.settings.gateways);
    renderNetStatus(S.settings.gateways.map(u => {
      const c = S.net ? S.net.conns.get(u) : null;
      return { url: u, ok: !!(c && c.ok), gw: c ? c.gw : '', latency: c ? c.latency : 0, active: !!(S.net && S.net.activeUrl === u) };
    }));
    toast('已一键设置 ' + missing.length + ' 个推荐网关');
  }

  function renderAdmin() {
    const s = S.adminStats;
    if (!s) {
      for (const id of ['stat-users', 'stat-msgs', 'stat-online-users', 'stat-online-gws']) $(id).textContent = '--';
      $('admin-updated').textContent = '暂无可用网关统计，请至少连接一个网关';
      return;
    }
    $('stat-users').textContent = String(s.totalUsers);
    $('stat-msgs').textContent = String(s.messages);
    $('stat-online-users').textContent = String(s.onlineUsers);
    $('stat-online-gws').textContent = String(s.onlineGateways);
    $('admin-updated').textContent = '最近更新 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false }) + ' · 网关 ' + (s.self || '') + ' 聚合';
  }

  function openAdmin() {
    const allowed = (S.ident && isFounderIdent(S.ident)) || (FOUNDER_ROUTE && S.founderUnlocked);
    if (!allowed) { toast('仅创世者可查看后台统计'); return; }
    $('btn-admin-back').textContent = S.founderGuest ? '返回应用首页' : '返回应用';
    showView('admin');
    renderGatewayLimit();
    fetchGatewayStats();
    renderAdmin();
    if (S.adminTimer) clearInterval(S.adminTimer);
    S.adminTimer = setInterval(fetchGatewayStats, 3000);
  }
  function openFounderConsole() {
    openAdmin();
  }
  function closeAdmin() {
    if (S.adminTimer) { clearInterval(S.adminTimer); S.adminTimer = null; }
    if (S.founderGuest || !S.ident) { location.href = '/'; return; }
    showView('main');
    renderMe();
  }

  function setPassword() {
    const p1 = $('pwd-new').value, p2 = $('pwd-confirm').value;
    if (p1.length < 6) { $('pwd-msg').textContent = '密码至少 6 位'; return; }
    if (p1 !== p2) { $('pwd-msg').textContent = '两次输入不一致'; return; }
    if (!S.privRaw) { $('pwd-msg').textContent = '私钥未解锁'; return; }
    $('pwd-msg').textContent = '';
    S.pendingPwd = p1; // 仅内存暂存，确认后立刻清除
    modal('modal-pwd-warn', true);
  }

  async function confirmSetPassword() {
    const p1 = S.pendingPwd;
    S.pendingPwd = null;
    if (!p1 || !S.privRaw) { modal('modal-pwd-warn', false); return; }
    try {
      const blob = await C.protectPrivateKey(S.privRaw, p1);
      S.ident.privStore = { mode: 'locked', blob };
      await DB.setKV('identity', S.ident);
      $('pwd-new').value = ''; $('pwd-confirm').value = '';
      $('pwd-msg').textContent = '';
      modal('modal-pwd-warn', false);
      modal('modal-pwd-advice', false);
      S.settings.pwdAdviceShown = true;
      await DB.setKV('settings', S.settings);
      renderMe();
      toast('二次密码已设置，私钥已加密保护');
    } catch (e) {
      modal('modal-pwd-warn', false);
      $('pwd-msg').textContent = '设置失败：' + e.message;
    }
  }

  async function removePassword() {
    if (S.ident.privStore.mode !== 'locked') { toast('当前未设置二次密码'); return; }
    if (!S.privRaw) { toast('请先解锁私钥'); return; }
    S.ident.privStore = { mode: 'plain', rawB64: C.b64(S.privRaw) };
    await DB.setKV('identity', S.ident);
    renderMe();
    toast('已取消二次密码保护');
  }

  function lockNow() {
    S.pendingPwd = null;
    if (S.privRaw) { S.privRaw.fill(0); S.privRaw = null; }
    S.privKey = null;
    S.plainCache.clear();
    S.probeAt.clear();
    S.requests = [];
    // 清除内存中的群密钥明文（磁盘上只留各自公钥密封的副本，解锁后将重新解封）
    for (const k of S.groupKeys.values()) { if (k && typeof k.fill === 'function') k.fill(0); }
    S.groupKeys.clear();
    S.groupSyncAt.clear();
    S.goutbox = [];
    S.netWasOnline = false;
    stopRetryLoop();
    stopStatsLoop();
    if (S.net) S.net.stop();
    showView('unlock');
    toast('私钥已从内存清除');
  }

  async function destroyAccount() {
    S.pendingPwd = null;
    const v = $('destroy-confirm').value.trim();
    if (v !== '销毁') { toast('请输入「销毁」二字确认'); return; }
    stopRetryLoop();
    stopStatsLoop();
    if (S.net) S.net.stop();
    stopScan();
    if (S.privRaw) { S.privRaw.fill(0); S.privRaw = null; }
    S.privKey = null;
    S.contacts.clear(); S.messages = []; S.plainCache.clear();
    S.requests = []; S.blacklist = []; S.adminStats = null;
    S.presence.clear(); S.probeAt.clear();
    for (const k of S.groupKeys.values()) { if (k && typeof k.fill === 'function') k.fill(0); }
    S.groups.clear(); S.groupKeys.clear(); S.goutbox = []; S.groupSyncAt.clear();
    S.activePeer = null; S.detailGroup = null; S.netWasOnline = false;
    await DB.destroyEverything();
    modal('modal-destroy', false);
    showView('destroyed');
    toast('本地私钥已永久销毁');
  }

  // ---------- 二维码 ----------
  function inviteCode() {
    const gw = encodeURIComponent(S.settings.gateways[0] || '');
    return `CXK1:${S.ident.id}:${S.ident.pubB64}:${gw}`;
  }

  function parseInvite(str) {
    const s = (str || '').trim();
    if (s.startsWith('CXK1:')) {
      const parts = s.split(':');
      if (parts.length >= 3) {
        return {
          id: parts[1],
          pubB64: parts[2],
          gateway: parts[3] ? decodeURIComponent(parts[3]) : ''
        };
      }
    }
    try {
      const j = JSON.parse(s);
      if (j.id && j.pubB64) return { id: j.id, pubB64: j.pubB64, gateway: j.gateway || '' };
    } catch (_) {}
    throw new Error('无法识别的邀请码格式');
  }

  function renderMyQR() {
    const code = inviteCode();
    $('qr-code-text').value = code;
    $('qr-id').textContent = S.ident.id;
    const qr = qrcode(0, 'M'); // 自动选择版本，纠错 M
    qr.addData(code);
    qr.make();
    const count = qr.getModuleCount();
    const scale = Math.max(3, Math.min(6, Math.floor(320 / count)));
    const quiet = 2;
    const cv = $('qr-canvas');
    cv.width = (count + quiet * 2) * scale;
    cv.height = cv.width;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#FFD000';
    ctx.fillRect(0, 0, cv.width, cv.height);
    ctx.fillStyle = '#1A1304';
    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (qr.isDark(r, c)) ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
      }
    }
  }

  function stopScan() {
    S.scan.running = false;
    if (S.scan.timer) cancelAnimationFrame(S.scan.timer);
    S.scan.timer = null;
    if (S.scan.stream) {
      for (const tr of S.scan.stream.getTracks()) tr.stop();
      S.scan.stream = null;
    }
    $('scan-video').srcObject = null;
    $('btn-scan-start').textContent = '开启摄像头';
  }

  async function startScan() {
    if (S.scan.running) { stopScan(); return; }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      toast('当前环境不支持摄像头，请改用邀请码或相册识别'); return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      S.scan.stream = stream;
      const video = $('scan-video');
      video.srcObject = stream;
      await video.play();
      S.scan.running = true;
      $('btn-scan-start').textContent = '关闭摄像头';
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      const tick = () => {
        if (!S.scan.running) return;
        if (video.readyState === video.HAVE_ENOUGH_DATA) {
          canvas.width = video.videoWidth; canvas.height = video.videoHeight;
          ctx.drawImage(video, 0, 0);
          const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
          let code = null;
          if (window.BarcodeDetector) {
            // 异步 API 失败时静默退回 jsQR
            if (!S.scan.detector) S.scan.detector = new BarcodeDetector({ formats: ['qr_code'] });
            S.scan.detector.detect(canvas).then(barcodes => {
              if (barcodes && barcodes[0]) onQRDetected(barcodes[0].rawValue);
            }).catch(() => {});
          }
          if (window.jsQR) {
            const r = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
            if (r) code = r.data;
          }
          if (code) { onQRDetected(code); return; }
        }
        S.scan.timer = requestAnimationFrame(tick);
      };
      tick();
    } catch (e) {
      toast('无法访问摄像头：' + e.message);
    }
  }

  async function onQRDetected(text) {
    try {
      const info = parseInvite(text);
      stopScan();
      modal('modal-add', false);
      await importInvite(info);
      $('add-msg').textContent = '';
      toast(`扫码成功：${info.id} · 请核对指纹`);
    } catch (e) {
      $('add-msg').textContent = '二维码不是有效的密聊名片';
    }
  }

  async function scanImageFile(file) {
    if (!file) return;
    try {
      const img = new Image();
      img.src = URL.createObjectURL(file);
      await new Promise((res, rej) => { img.onload = res; img.onerror = rej; });
      const cv = document.createElement('canvas');
      cv.width = img.width; cv.height = img.height;
      const ctx = cv.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(img, 0, 0);
      const d = ctx.getImageData(0, 0, cv.width, cv.height);
      const r = window.jsQR ? jsQR(d.data, d.width, d.height) : null;
      URL.revokeObjectURL(img.src);
      if (r) await onQRDetected(r.data);
      else $('add-msg').textContent = '图片中未识别到二维码';
    } catch (_) { $('add-msg').textContent = '图片读取失败'; }
  }

  // ---------- 事件绑定 ----------
  function bind() {
    bindDialog();
    bindImageViewer();
    // 右上角网关状态徽章：点击直接跳到「我的 → 转发网关配置」，查看各网关状态并修改
    $('badge-net').onclick = () => {
      setTab('me');
      $('gateway-card').scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
    $('btn-create-id').onclick = () => createIdentity(false);
    $('btn-founder-create').onclick = async () => {
      const pass = $('founder-pass').value.trim();
      if (!pass) { $('founder-msg').textContent = '请输入后台密码'; return; }
      const btn = $('btn-founder-create');
      btn.disabled = true;
      btn.textContent = '校验中…';
      let ok = false;
      try { ok = await verifyFounderPass(pass); } catch (_) { ok = false; }
      btn.disabled = false;
      btn.textContent = '进入后台';
      if (!ok) {
        $('founder-msg').textContent = '后台密码不正确';
        return;
      }
      $('founder-msg').textContent = '';
      let needChange = false;
      try { needChange = await checkFounderMustChange(); } catch (_) {}
      if (needChange) {
        // 首次使用默认口令：强制修改为高强度新密码后才允许进入后台
        $('founder-first-change').classList.remove('hidden');
        btn.classList.add('hidden');
        $('founder-new-pass').value = '';
        $('founder-new-pass2').value = '';
        $('founder-change-msg').textContent = '';
        $('founder-new-pass').focus();
        return;
      }
      await enterFounderAfterAuth();
    };
    $('founder-pass').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-founder-create').click(); });
    $('btn-founder-set-pass').onclick = async () => {
      const oldPass = $('founder-pass').value.trim();
      const np = $('founder-new-pass').value;
      const np2 = $('founder-new-pass2').value;
      if (!validAdminPass(np)) { $('founder-change-msg').textContent = '新密码' + ADMIN_PASS_RULE; return; }
      if (np !== np2) { $('founder-change-msg').textContent = '两次输入的新密码不一致'; return; }
      const btn = $('btn-founder-set-pass');
      btn.disabled = true; btn.textContent = '保存中…';
      const r = await submitAdminPassChange(oldPass, np);
      btn.disabled = false; btn.textContent = '设置新密码并进入后台';
      if (!r.ok) { $('founder-change-msg').textContent = '修改失败：' + (r.err || '无在线网关'); return; }
      $('founder-change-msg').textContent = '';
      toast('后台密码已修改' + (r.fail ? `（${r.ok} 个网关成功，${r.fail} 个未连通）` : '并同步到全部网关'));
      await enterFounderAfterAuth();
    };
    $('founder-new-pass2').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-founder-set-pass').click(); });
    $('btn-change-admin-pass').onclick = () => {
      $('ap-old').value = ''; $('ap-new').value = ''; $('ap-new2').value = '';
      $('ap-msg').textContent = '';
      modal('modal-admin-pass', true);
      $('ap-old').focus();
    };
    $('btn-ap-ok').onclick = async () => {
      const oldPass = $('ap-old').value.trim();
      const np = $('ap-new').value;
      const np2 = $('ap-new2').value;
      if (!validAdminPass(np)) { $('ap-msg').textContent = '新密码' + ADMIN_PASS_RULE; return; }
      if (np !== np2) { $('ap-msg').textContent = '两次输入的新密码不一致'; return; }
      const btn = $('btn-ap-ok');
      btn.disabled = true; btn.textContent = '保存中…';
      const r = await submitAdminPassChange(oldPass, np);
      btn.disabled = false; btn.textContent = '确认修改';
      if (!r.ok) { $('ap-msg').textContent = '修改失败：' + (r.err || '无在线网关'); return; }
      modal('modal-admin-pass', false);
      $('gw-pass-input').value = '';
      toast('后台密码已修改' + (r.fail ? `（${r.ok} 个网关成功，${r.fail} 个未连通）` : '并同步到全部网关'));
    };
    $('btn-requests').onclick = () => { renderRequests(); modal('modal-requests', true); };
    $('btn-admin-back').onclick = closeAdmin;
    $('btn-admin-refresh').onclick = () => { fetchGatewayStats(); renderAdmin(); };
    $('btn-setup-top').onclick = setupRecommendedGateways;
    $('btn-unlock').onclick = unlock;
    $('unlock-pwd').addEventListener('keydown', e => { if (e.key === 'Enter') unlock(); });
    $('btn-lock-destroy').onclick = () => modal('modal-destroy', true);
    $('btn-new-identity').onclick = async () => {
      await DB.destroyEverything();
      await DB.delKV('destroyed'); // 清除销毁标记，允许创建全新身份
      await boot();
    };

    document.querySelectorAll('.side-tab,.bn-btn').forEach(b => {
      b.onclick = () => setTab(b.dataset.tab);
    });
    $('btn-back').onclick = backFromChat;
    $('btn-add-friend').onclick = () => { $('add-msg').textContent = ''; modal('modal-add', true); };
    $('btn-empty-add').onclick = () => { $('add-msg').textContent = ''; modal('modal-add', true); };
    $('btn-new-group').onclick = openNewGroup;
    $('btn-empty-group').onclick = openNewGroup;
    $('btn-create-group').onclick = async () => {
      const name = $('group-name-input').value.trim();
      const ids = [...document.querySelectorAll('#group-member-pick .group-pick-cb:checked')].map(x => x.value);
      if (!ids.length) { $('group-new-msg').textContent = '请至少选择一位好友'; return; }
      const g = await createGroup(name, ids);
      if (!g) { $('group-new-msg').textContent = '创建失败：请确认已选择好友并连接网关'; return; }
      modal('modal-group-new', false);
      setTab('chats');
      openChat('g:' + g.gid);
    };
    $('btn-group-invite').onclick = async () => {
      const g = S.detailGroup;
      if (!g) return;
      const cid = $('group-invite-select').value;
      $('gi-msg').textContent = '';
      if (!cid) { $('gi-msg').textContent = '请选择要邀请的好友'; return; }
      const ok = await addGroupMember(g.gid, cid);
      if (ok) {
        S.detailGroup = S.groups.get(g.gid) || g;
        renderGroupInfo();
        $('gi-msg').textContent = '已邀请并轮换群密钥：新成员只能看到加入之后的消息';
      }
    };
    $('btn-self-chat').onclick = () => ensureSelfContact(true);
    $('btn-self-chat-me').onclick = () => ensureSelfContact(true);
    $('btn-my-qr').onclick = () => { renderMyQR(); modal('modal-qr', true); };
    $('btn-show-qr').onclick = () => { renderMyQR(); modal('modal-qr', true); };
    $('btn-help').onclick = () => { renderHelpVersion(); modal('modal-help', true); };
    $('btn-help-copy').onclick = async () => {
      const mail = '904053220@qq.com';
      try { await copyText(mail); toast('已复制：' + mail); }
      catch (e) { toast('复制失败，请手动记录：' + mail); }
    };
    document.querySelectorAll('.modal-close').forEach(b => {
      b.onclick = () => { stopScan(); modal(b.closest('.cxk-modal-mask').id, false); };
    });
    document.querySelectorAll('.cxk-modal-mask').forEach(m => {
      m.onclick = e => { if (e.target === m) { stopScan(); modal(m.id, false); } };
    });

    // 加好友分页
    document.querySelectorAll('.seg').forEach(b => {
      b.onclick = () => {
        document.querySelectorAll('.seg').forEach(x => x.classList.toggle('active', x === b));
        for (const k of ['scan', 'id', 'code']) $('add-' + k).classList.toggle('hidden', k !== b.dataset.add);
        $('add-msg').textContent = '';
        if (b.dataset.add !== 'scan') stopScan();
      };
    });
    $('btn-scan-start').onclick = startScan;
    $('scan-file').onchange = e => scanImageFile(e.target.files[0]);
    $('btn-send-keyreq').onclick = async () => {
      const id = $('add-id-input').value.trim().toLowerCase();
      const name = $('add-id-name').value.trim();
      if (!C.validId(id)) { $('add-msg').textContent = 'ID 必须为 10 位小写字母或数字'; return; }
      if (isSelfId(id)) {
        // 输入自己的 ID：直接开启「给自己发消息」会话，无需好友申请
        $('add-msg').textContent = '';
        $('add-id-input').value = '';
        modal('modal-add', false);
        await ensureSelfContact(true);
        return;
      }
      if (!S.net || !S.net.online) {
        $('add-msg').textContent = S.settings.gateways.length
          ? '网关均未在线，无法发送密钥握手请求'
          : '至少配置一个网关才能通讯，请先到「我的」添加转发网关';
        return;
      }
      // 加好友必须对方在线：不存在给不在线的人发出申请；先探测，不在线则明确提醒
      const btn = $('btn-send-keyreq');
      btn.disabled = true;
      $('add-msg').textContent = '正在探测对方是否在线…';
      const online = await waitPresence(id);
      btn.disabled = false;
      if (!online) {
        $('add-msg').textContent = '对方当前不在线，无法添加。好友添加需要双方都在线（对方上线后再试）；本应用不保存离线申请。';
        return;
      }
      const sent = S.net.send({
        t: 'KEY_REQ', from: S.ident.id, to: id, mid: C.uuid(), ts: Date.now(),
        pubB64: S.ident.pubB64, gwFrom: S.net.activeUrl || ''
      });
      $('add-msg').textContent = '';
      modal('modal-add', false);
      toast(sent ? '好友申请已发出，需对方同意后才能建立会话' : '发送失败');
    };
    $('btn-import-code').onclick = async () => {
      try {
        const info = parseInvite($('add-code-input').value);
        await importInvite(info);
        $('add-code-input').value = '';
        $('add-msg').textContent = '';
        modal('modal-add', false);
      } catch (e) { $('add-msg').textContent = e.message; }
    };
    $('btn-qr-copy').onclick = async () => {
      await copyText($('qr-code-text').value);
      toast('邀请码已复制');
    };

    // 消息输入
    $('msg-input').addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('btn-send').click(); }
    });
    $('btn-send').onclick = async () => {
      const text = $('msg-input').value.trim();
      if (!text) return;
      $('msg-input').value = '';
      await sendPayload({ kind: 'text', text });
    };
    $('file-image').onchange = e => { handleAttachment(e.target.files[0], 'image'); e.target.value = ''; };
    $('file-video').onchange = e => { handleAttachment(e.target.files[0], 'video'); e.target.value = ''; };
    $('file-any').onchange = e => { handleAttachment(e.target.files[0], 'file'); e.target.value = ''; };
    // 表情包面板：打开前确认已有会话；点击面板外自动收起
    $('btn-sticker').onclick = () => {
      if (!S.activePeer) { toast('请先选择会话'); return; }
      toggleStickerPanel($('sticker-panel').classList.contains('hidden'));
    };
    $('file-sticker').onchange = async e => {
      const f = e.target.files[0];
      e.target.value = '';
      if (!f) return;
      if (!f.type || !f.type.startsWith('image/')) { toast('表情包仅支持图片格式'); return; }
      if (f.size > STICKER_MAX_BYTES) { toast(`表情图片过大（${sizeLabel(f.size)}），上限 ${STICKER_MAX_BYTES / (1024 * 1024)} MB`); return; }
      try {
        const data = await blobToBase64(f);
        S.stickers.push({ name: safeName(f.name) || '表情包.png', mime: f.type || 'image/png', size: f.size, data });
        await DB.setKV('stickers', S.stickers);
        renderStickers();
        toast('已添加到本机表情（只存本机，点击即可发送）');
      } catch (err) { toast('表情读取失败：' + err.message); }
    };
    document.addEventListener('click', e => {
      const p = $('sticker-panel');
      if (!p || p.classList.contains('hidden')) return;
      if (p.contains(e.target) || $('btn-sticker').contains(e.target)) return;
      p.classList.add('hidden');
    });
    $('btn-cancel-pending').onclick = () => cancelPending(S.activePeer);
    $('btn-save-confirm').onclick = confirmSavePlain;

    // 好友 / 群聊详情
    $('btn-chat-info').onclick = () => {
      if (isGroupTarget(S.activePeer)) { openGroupInfo(); return; }
      const c = S.contacts.get(S.activePeer);
      if (!c) return;
      S.detailContact = c;
      $('ci-id').textContent = c.id;
      $('ci-name').textContent = c.name;
      $('ci-fp').textContent = c.fp;
      $('ci-gw').textContent = c.gateway || '未记录';
      $('btn-ci-block').classList.toggle('hidden', isSelfId(c.id));
      modal('modal-contact', true);
    };
    $('btn-ci-rename').onclick = async () => {
      const c = S.detailContact;
      if (!c) return;
      const name = await uiPrompt('修改好友备注', c.name, { title: '修改备注', okText: '保存' });
      if (name && name.trim()) {
        c.name = name.trim();
        await DB.putContact(c);
        renderContacts(); renderMessages();
        $('ci-name').textContent = c.name;
      }
    };
    $('btn-ci-block').onclick = async () => {
      const c = S.detailContact;
      if (!c) return;
      modal('modal-contact', false);
      await blockId(c.id, c.name);
    };
    $('btn-ci-del').onclick = async () => {
      const c = S.detailContact;
      if (!c) return;
      if (!(await uiConfirm('删除好友 ' + c.name + ' 及本地加密聊天记录？', { title: '删除好友', danger: true, okText: '删除' }))) return;
      await DB.delContact(c.id);
      S.contacts.delete(c.id);
      S.messages = S.messages.filter(m => m.peerId !== c.id);
      for (const m of await DB.allMessages()) {
        if (m.peerId === c.id) await DB.delMessage(m.msgId);
      }
      modal('modal-contact', false);
      backFromChat();
      renderContacts();
      toast('已删除好友');
    };
    // 清空当前会话内容（好友）：仅删除本地加密聊天记录，好友关系与公钥保留
    $('btn-ci-destroy').onclick = async () => {
      const c = S.detailContact;
      if (!c) return;
      if (!(await uiConfirm(`清空与 ${c.name} 的会话内容？将删除全部本地聊天记录（好友关系保留），此操作不可恢复。`, { title: '清空记录', danger: true, okText: '清空' }))) return;
      await clearPeerRecords(c.id);
      modal('modal-contact', false);
      if (S.activePeer === c.id) backFromChat();
      toast('已清空与 ' + c.name + ' 的会话内容');
    };
    // 群主修改群名
    $('btn-gi-rename').onclick = async () => {
      const g = S.detailGroup;
      if (!g || !S.groups.has(g.gid)) return;
      const name = await uiPrompt('修改群聊名称（最多 24 字）', g.name, { title: '修改群名', okText: '保存' });
      if (name === null) return;
      if (await renameGroup(g.gid, name)) renderGroupInfo();
    };
    // 清空当前会话内容（群聊）：仅删除本群本机消息，群成员身份与群密钥保留、不清退群聊
    $('btn-gi-clear').onclick = async () => {
      const g = S.detailGroup;
      if (!g || !S.groups.has(g.gid)) return;
      if (!(await uiConfirm(`清空群聊「${g.name}」的会话内容？将删除本群全部本地聊天记录（不清退群聊，仅删除本机消息），此操作不可恢复。`, { title: '清空记录', danger: true, okText: '清空' }))) return;
      await clearPeerRecords('g:' + g.gid);
      modal('modal-group', false);
      toast('已清空群聊「' + g.name + '」的会话内容');
    };
    // 销毁会话（群聊）：普通成员=退出群聊并销毁本群记录；群主=解散群聊
    $('btn-gi-destroy').onclick = async () => {
      const g = S.detailGroup;
      if (!g || !S.groups.has(g.gid)) return;
      const isOwner = g.owner === S.ident.id;
      if (isOwner) {
        if (!(await uiConfirm(`解散群聊「${g.name}」？解散通知将送达全部成员并各自销毁本群记录，此操作不可恢复。`, { title: '解散群聊', danger: true, okText: '解散' }))) return;
        modal('modal-group', false);
        await dissolveGroup(g.gid);
      } else {
        if (!(await uiConfirm(`退出群聊「${g.name}」？将销毁本群全部聊天记录并通知群主轮换群密钥，此操作不可恢复。`, { title: '退出群聊', danger: true, okText: '退出' }))) return;
        modal('modal-group', false);
        await leaveGroup(g.gid);
      }
    };

    // 我的设置
    $('hdr-my-id').onclick = copyMyId;
    $('hdr-copy-id').onclick = copyMyId;
    $('empty-copy-id').onclick = copyMyId;
    $('btn-copy-id').onclick = copyMyId;
    $('btn-copy-code').onclick = async () => { await copyText(inviteCode()); toast('邀请码已复制'); };
    $('btn-set-pwd').onclick = setPassword;
    $('btn-pwd-confirm').onclick = confirmSetPassword;
    $('btn-advice-set').onclick = () => {
      modal('modal-pwd-advice', false);
      setTab('me');
      $('pwd-card').scrollIntoView({ behavior: 'smooth', block: 'center' });
      $('pwd-new').focus();
    };
    $('btn-advice-later').onclick = async () => {
      S.settings.pwdAdviceShown = true;
      await DB.setKV('settings', S.settings);
      modal('modal-pwd-advice', false);
    };
    $('btn-remove-pwd').onclick = removePassword;
    $('btn-lock-now').onclick = lockNow;
    $('btn-goto-gateway').onclick = () => {
      setTab('me');
      $('gateway-card').scrollIntoView({ behavior: 'smooth', block: 'center' });
      $('gw-input').focus();
    };
    $('btn-add-gw').onclick = () => addGateway($('gw-input').value.trim(), $('gw-alias-input').value.trim());
    for (const id of ['gw-input', 'gw-alias-input']) {
      $(id).addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-add-gw').click(); });
    }
    $('btn-block-id').onclick = async () => {
      const id = $('blacklist-input').value.trim().toLowerCase();
      if (await blockId(id)) $('blacklist-input').value = '';
    };
    $('blacklist-input').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-block-id').click(); });
    $('btn-save-gw-config').onclick = () => {
      $('gw-pass-msg').textContent = '';
      $('gw-pass-input').value = '';
      modal('modal-gw-pass', true);
    };
    $('btn-gw-pass-ok').onclick = saveGatewayConfig;
    $('btn-limit-goto-config').onclick = () => {
      modal('modal-limit-warn', false);
      setTab('me');
      $('gateway-card').scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
    $('btn-destroy').onclick = () => { $('destroy-confirm').value = ''; modal('modal-destroy', true); };
    $('btn-destroy-yes').onclick = destroyAccount;
  }

  if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  // HTTP（非安全上下文）没有 crypto.subtle：已在启动页显式说明已切换内置 JS 加密引擎
  if (C.engine !== 'webcrypto') {
    const note = $('setup-engine-note');
    if (note) {
      note.textContent = '当前以 HTTP 访问（非安全上下文），已启用内置 JavaScript 加密引擎：算法与格式同原生 WebCrypto 一致，可与 HTTPS / App 端互通';
      note.classList.remove('hidden');
    }
  }
  bind();
  boot();
  // 仅供自动化测试（?test=1）直接校验附件上限与群聊内部状态，不参与正常用户界面
  if (new URLSearchParams(location.search).get('test') === '1') {
    window.__CXK_TEST__ = {
      handleAttachment,
      getLimit: () => ({ ...S.gwLimit }),
      groupDebug: (gidOrName) => {
        const g = S.groups.get(gidOrName) || [...S.groups.values()].find(x => x.name === gidOrName);
        if (!g) return null;
        const target = 'g:' + g.gid;
        return {
          gid: g.gid, name: g.name, owner: g.owner, epoch: g.epoch, joinAt: g.joinAt,
          keys: g.keys.map(k => Number(k.epoch)),
          members: g.members.map(m => ({ id: m.id, name: m.name, role: m.role, joinedAt: m.joinedAt, joinEpoch: m.joinEpoch })),
          outbox: S.goutbox.length,
          msgs: S.messages.filter(m => m.peerId === target && m.dir !== 'sys').map(m => ({ msgId: m.msgId, dir: m.dir, sender: m.sender, ts: m.ts, epoch: m.epoch, status: m.status, synced: !!m.synced }))
        };
      },
      groupSync: (gid, peerId = '') => requestGroupSync(true, gid || '', peerId, true),
      injectGroupMessage: injectGroupMessageForTest,
      backdateGroup: async (gid, ageMs) => {
        const g = S.groups.get(gid);
        if (!g) return false;
        g.joinAt -= ageMs;
        g.createdAt -= ageMs;
        for (const m of g.members) m.joinedAt -= ageMs;
        await persistGroups();
        return true;
      }
    };
  }

  async function injectGroupMessageForTest(gid, text, ageMs) {
    const g = S.groups.get(gid);
    if (!g) return null;
    const rawKey = await getGroupKey(g, g.epoch);
    if (!rawKey) return null;
    const ts = Date.now() - ageMs;
    const mid = C.uuid();
    const plain = { kind: 'text', text, gid: g.gid, from: S.ident.id, ts, epoch: g.epoch };
    const ct = await C.sealJSONWithKey(plain, rawKey, C.groupAad(g.gid, g.epoch, 'msg'));
    const rec = { msgId: mid, peerId: 'g:' + g.gid, gid: g.gid, dir: 'out', sender: S.ident.id, env: ct, epoch: g.epoch, ts, status: 'acked' };
    S.messages.push(rec);
    S.plainCache.set(mid, plain);
    await DB.putMessage(rec);
    return mid;
  }
})();

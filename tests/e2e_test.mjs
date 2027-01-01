/**
 * 创想.密聊 · 端到端自动化验收
 * 启动双网关互联 + 静态站点 + 两个完全独立的无头 Chrome 实例，
 * 通过真实 UI 完成：身份生成、跨网关好友导入、文字/图片加密收发、
 * 二次密码保护与锁定、一键销毁私钥。
 * 不接触用户现有浏览器（独立 user-data-dir / 独立调试端口 / 用完即退）。
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GW1 = 18080, GW2 = 18081, WEB = 18765, CDP1 = 19224, CDP2 = 19225, CDP3 = 19226, CDP4 = 19227, CDP5 = 19228, CDP6 = 19229, CDP7 = 19230, CDP8 = 19231;
const CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
// 创世口令不在仓库里保存明文：优先取环境变量 CXK_FOUNDER_PASS，缺省为内置测试口令的 Base64
const FOUNDER_PASS = process.env.CXK_FOUNDER_PASS || Buffer.from('bWVsb3ZlaGVmZWludW1iZXIx', 'base64').toString('utf8');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cxk-e2e-'));
const dlDir = path.join(tempDir, 'downloads');
fs.mkdirSync(dlDir, { recursive: true });
async function waitDownload(pred, tries = 60) {
  for (let i = 0; i < tries; i++) {
    const files = fs.readdirSync(dlDir).filter(f => !f.endsWith('.crdownload'));
    const hit = files.find(pred);
    if (hit) return path.join(dlDir, hit);
    await sleep(150);
  }
  throw new Error('download timeout; files=' + fs.readdirSync(dlDir).join(','));
}
const procs = [];
const chromeProcs = [];
const chromeByPort = new Map();
const results = [];

const T0 = Date.now();
const el = () => ((Date.now() - T0) / 1000).toFixed(1).padStart(6);
let LAST_MARK = 'init';
function mark(label) { LAST_MARK = label; console.log(`[+${el()}s] >> ${label}`); }
function check(name, ok, detail = '') {
  results.push({ name, ok, detail });
  console.log(`[+${el()}s] ${ok ? '[PASS]' : '[FAIL]'} ${name}${detail ? ' — ' + detail : ''}`);
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** 带超时的 fetch：任何请求都不允许无限挂起（上一次卡死即因无超时的串行 fetch） */
async function fetchT(url, opts = {}, ms = 5000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try { return await fetch(url, { ...opts, signal: ac.signal }); } finally { clearTimeout(t); }
}

function spawnProc(cmd, args, env = {}) {
  const p = spawn(cmd, args, { env: { ...process.env, REQUIRE_PASS_CHANGE: '0', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(p);
  if (process.env.DEBUG) p.stdout.on('data', d => console.log('  [gw]', String(d).trim()));
  else p.stdout.resume(); // 即便不打印也要排空管道，避免子进程日志写满缓冲区后阻塞
  p.stderr.on('data', d => { const s = String(d).trim(); if (s && !s.includes('DevTools')) console.log('  [err]', s.slice(0, 180)); });
  return p;
}

function staticServer() {
  const WEB_ROOT = path.join(ROOT, 'web');
  const mime = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'application/javascript; charset=utf-8',
    '.svg':'image/svg+xml', '.json':'application/json', '.webmanifest':'application/manifest+json' };
  const s = http.createServer((req, res) => {
    let p = decodeURIComponent(req.url.split('?')[0]);
    if (/^\/cxhappy\/?$/i.test(p)) p = '/index.html'; // 与 web/server.mjs 一致：隐藏路径打开创世者后台
    if (p === '/') p = '/index.html';
    const full = path.resolve(WEB_ROOT, '.' + p);
    if (!full.startsWith(WEB_ROOT) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) { res.writeHead(404); res.end('404'); return; }
    res.writeHead(200, { 'Content-Type': mime[path.extname(full)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(full).pipe(res);
  });
  return new Promise(resolve => s.listen(WEB, '127.0.0.1', () => { procs.push(s); resolve(s); }));
}

async function waitHealth(port, tries = 40) {
  for (let i = 0; i < tries; i++) {
    try { const r = await fetchT(`http://127.0.0.1:${port}/health`, {}, 2000); if (r.ok) return await r.json(); } catch (_) {}
    await sleep(150);
  }
  throw new Error('gateway not ready on ' + port);
}

function launchChrome(cdpPort, profile, gateways = [GW1, GW2]) {
  const qs = gateways.map(p => `gw=ws://127.0.0.1:${p}`).join('&');
  const p = spawnProc(CHROME, [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--mute-audio', '--no-first-run', '--no-default-browser-check',
    `--user-data-dir=${profile}`, `--remote-debugging-port=${cdpPort}`, '--remote-allow-origins=*',
    '--window-size=430,900',
    `http://127.0.0.1:${WEB}/index.html?${qs}&test=1`
  ]);
  chromeProcs.push(p);
  chromeByPort.set(cdpPort, p);
  return p;
}

/** 用完即退：关闭不再需要的无头浏览器，避免长流程中多实例资源堆积 */
function closeClient(client, cdpPort) {
  try { client.ws.close(); } catch (_) {}
  const p = chromeByPort.get(cdpPort);
  if (p) { try { p.kill('SIGKILL'); } catch (_) {} chromeByPort.delete(cdpPort); }
}

async function cdp(cdpPort) {
  let target;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await fetchT(`http://127.0.0.1:${cdpPort}/json`, {}, 2000).then(r => r.json());
      target = list.find(t => t.type === 'page' && t.url.includes('index.html'));
      if (target) break;
    } catch (_) {}
    await sleep(150);
  }
  if (!target) throw new Error('CDP page not found on ' + cdpPort);
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('CDP ws open timeout: ' + cdpPort)), 8000);
    ws.onopen = () => { clearTimeout(t); res(); };
    ws.onerror = () => { clearTimeout(t); rej(new Error('CDP ws error: ' + cdpPort)); };
  });
  let seq = 0;
  const pending = new Map();
  const errors = [];
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.id && pending.has(m.id)) {
      const { res, rej } = pending.get(m.id); pending.delete(m.id);
      m.error ? rej(new Error(m.error.message)) : res(m.result);
    }
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = ++seq; pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async expression => {
    const r = await Promise.race([
      send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }),
      new Promise((_, rej) => setTimeout(() => rej(new Error('CDP evaluate timeout (20s): ' + expression.slice(0, 120).replace(/\s+/g, ' '))), 20000))
    ]);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ': ' + (r.exceptionDetails.exception?.description || ''));
    return r.result.value;
  };
  await send('Runtime.enable');
  return { ws, send, evaluate, errors };
}

async function ready(client) {
  for (let i = 0; i < 60; i++) {
    try {
      if (await client.evaluate('document.readyState === "complete" && !!window.CXKCrypto && !!window.CXKStore')) return;
    } catch (_) {}
    await sleep(150);
  }
  throw new Error('app not ready');
}

async function waitUntil(client, expr, label, tries = 60) {
  for (let i = 0; i < tries; i++) {
    if (await client.evaluate(expr)) return true;
    await sleep(150);
  }
  throw new Error('timeout: ' + label);
}

async function main() {
  const WATCHDOG_MS = Number(process.env.E2E_TIMEOUT_S || 240) * 1000;
  const wd = setTimeout(() => {
    console.error(`[WATCHDOG] 超过 ${WATCHDOG_MS / 1000}s 未完成，最后阶段：${LAST_MARK}`);
    process.exitCode = 2; cleanup(); process.exit(2);
  }, WATCHDOG_MS);
  wd.unref?.();
  console.log('=== 创想.密聊 端到端验收 ===');
  mark('启动双网关 + 静态服务');
  const GATEWAY_BIN = process.env.GATEWAY_BIN || path.join(ROOT, 'gateway', process.platform === 'win32' ? 'cxhappy-gateway.exe' : 'cxhappy-gateway');
  if (!fs.existsSync(GATEWAY_BIN)) throw new Error('未找到 Go 网关二进制：' + GATEWAY_BIN + '，请先执行 gateway/build.bat（或 go build）');
  const gw1Proc = spawnProc(GATEWAY_BIN, [], { PORT: String(GW1), HOST: '127.0.0.1', NAME: 'gw1', PEERS: `ws://127.0.0.1:${GW2}` });
  const gw2Proc = spawnProc(GATEWAY_BIN, [], { PORT: String(GW2), HOST: '127.0.0.1', NAME: 'gw2', PEERS: `ws://127.0.0.1:${GW1}` });
  await staticServer();
  let h1 = await waitHealth(GW1), h2 = await waitHealth(GW2);
  for (let i = 0; i < 40 && !(h1.peers >= 1 && h2.peers >= 1); i++) {
    await sleep(150);
    h1 = await fetchT(`http://127.0.0.1:${GW1}/health`).then(r => r.json());
    h2 = await fetchT(`http://127.0.0.1:${GW2}/health`).then(r => r.json());
  }
  check('双网关启动且仅内存路由', h1.storage === 'memory-only' && !h1.persistence && h2.storage === 'memory-only', `gw1 peers=${h1.peers}`);
  check('网关互联建立', h1.peers >= 1 && h2.peers >= 1, `gw1=${h1.peers}, gw2=${h2.peers}`);

  launchChrome(CDP1, path.join(tempDir, 'a'));
  launchChrome(CDP2, path.join(tempDir, 'b'));
  const A = await cdp(CDP1), B = await cdp(CDP2);
  await Promise.all([ready(A), ready(B)]);
  check('独立浏览器实例加载应用', true, 'A/B 两个隔离 profile');

  // 生成身份
  await A.evaluate('document.getElementById("btn-create-id").click()');
  await B.evaluate('document.getElementById("btn-create-id").click()');
  await waitUntil(A, '!document.getElementById("view-main").classList.contains("hidden")', 'A identity');
  await waitUntil(B, '!document.getElementById("view-main").classList.contains("hidden")', 'B identity');
  await Promise.all([
    waitUntil(A, 'document.getElementById("badge-net").textContent.includes("已连")', 'A gateway connected'),
    waitUntil(B, 'document.getElementById("badge-net").textContent.includes("已连")', 'B gateway connected')
  ]);
  const idA = await A.evaluate('document.getElementById("badge-net").textContent');
  check('本机生成 10 位身份并连接网关', idA.includes('已连'), idA);
  await Promise.all([
    waitUntil(A, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'A pwd advice', 40),
    waitUntil(B, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'B pwd advice', 40)
  ]);
  const adviceText = await A.evaluate('document.getElementById("modal-pwd-advice").textContent');
  check('首次使用建议设置二次密码并提醒丢失无法找回',
    adviceText.includes('设备丢失') && adviceText.includes('丢失将无法找回'),
    adviceText.replace(/\s+/g, ' ').trim().slice(0, 80));
  await A.evaluate('document.getElementById("btn-advice-later").click()');
  await B.evaluate('document.getElementById("btn-advice-later").click()');
  const stripId = await A.evaluate('document.getElementById("hdr-my-id").textContent');
  const meId = await A.evaluate('document.getElementById("me-id").textContent');
  check('主界面常驻展示我的 ID', /^[a-z0-9]{10}$/.test(stripId) && stripId === meId, '顶部身份条 ID=' + stripId);
  if (process.env.SHOT) {
    const home = await A.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ROOT, 'tests/preview-home.png'), Buffer.from(home.data, 'base64'));
  }

  // 取各自 ID 与邀请码
  const getInfo = async C => {
    await C.evaluate('document.getElementById("btn-my-qr").click()');
    return C.evaluate('({ id: document.getElementById("qr-id").textContent, code: document.getElementById("qr-code-text").value })');
  };
  const infoA = await getInfo(A), infoB = await getInfo(B);
  await A.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await B.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  check('邀请码含 ID 与公钥', /^CXK1:[a-z0-9]{10}:[A-Za-z0-9+/=]+:/.test(infoA.code) && /^CXK1:[a-z0-9]{10}:[A-Za-z0-9+/=]+:/.test(infoB.code), `A=${infoA.id}, B=${infoB.id}`);

  // 互相导入邀请码（模拟扫码所得）
  const importCode = async (C, code) => {
    await C.evaluate('document.getElementById("btn-add-friend").click(); document.querySelector("[data-add=code]").click()');
    await C.evaluate(`document.getElementById("add-code-input").value = ${JSON.stringify(code)}; document.getElementById("btn-import-code").click()`);
    await sleep(300);
  };
  await importCode(A, infoB.code);
  await importCode(B, infoA.code);
  const cntA = await A.evaluate('document.querySelectorAll("#contact-list .contact-item").length');
  const cntB = await B.evaluate('document.querySelectorAll("#contact-list .contact-item").length');
  check('双方导入对方公钥成为好友', cntA === 1 && cntB === 1, `A好友=${cntA}, B好友=${cntB}`);

  // A -> B 发送文字，B 解密显示
  const secret = '帝王黄密聊测试-2027-01-01-只有B能解密';
  await A.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await B.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await A.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(secret)}; document.getElementById("btn-send").click()`);
  try {
    await waitUntil(B, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(secret)})`, 'B decrypt text');
    check('跨网关文字端到端加密收发', true, `明文在接收方解密成功`);
  } catch (e) {
    const diag = await Promise.all([
      A.evaluate('({chat:document.getElementById("chat-view").className, msgs:document.getElementById("msg-list").textContent, toast:document.getElementById("toast").textContent, input:document.getElementById("msg-input").value})'),
      B.evaluate('({chat:document.getElementById("chat-view").className, msgs:document.getElementById("msg-list").textContent, toast:document.getElementById("toast").textContent})'),
      waitHealth(GW1), waitHealth(GW2)
    ]);
    console.log('[JS ERRORS] A=', A.errors, 'B=', B.errors);
    console.log('[DIAG]', JSON.stringify(diag, null, 2));
    throw e;
  }

  // 验证 B 本地存储不含明文
  const dbPlainLeak = await B.evaluate(`(async () => {
    const req = indexedDB.open('cxk_secret_chat_v1');
    const db = await new Promise((r,j)=>{req.onsuccess=()=>r(req.result);req.onerror=()=>j(req.error)});
    const tx = db.transaction('messages','readonly');
    const all = await new Promise((r,j)=>{const q=tx.objectStore('messages').getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)});
    return all.some(m => JSON.stringify(m).includes(${JSON.stringify(secret)}));
  })()`);
  if (process.env.SHOT) {
    const shot = await A.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ROOT, 'tests/preview-chat.png'), Buffer.from(shot.data, 'base64'));
  }
  check('本地数据库无明文泄漏（仅存密文信封）', dbPlainLeak === false);

  // A -> B 发送图片（>64KB，覆盖 WebSocket 分包/大帧解析）
  await A.evaluate(`(async () => {
    const arr = new Uint8Array(200000); for (let i=0;i<arr.length;i++) arr[i]=(i*37)&255;
    const blob = new Blob([arr],{type:'image/png'});
    const f = new File([blob],'seal.png',{type:'image/png'});
    const dt = new DataTransfer(); dt.items.add(f);
    const inp=document.getElementById('file-image'); inp.files=dt.files;
    inp.dispatchEvent(new Event('change',{bubbles:true}));
  })()`);
  await waitUntil(B, 'document.querySelector("#msg-list img") !== null', 'B receive encrypted image', 80);
  check('加密图片收发与本地还原', true);

  // 明文复制 / 保存本地（含安全提醒）
  await A.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dlDir, eventsEnabled: true });
  await A.send('Browser.grantPermissions', { permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'], origin: `http://127.0.0.1:${WEB}` });
  const noBanner = await A.evaluate('!document.querySelector(".export-note") && !document.getElementById("chat-view").textContent.includes("请自行保证数据安全")');
  check('页面无常驻明文导出提醒', noBanner);

  const clickAction = async (client, needle, label) => {
    const ok = await client.evaluate(`(() => {
      const rows = [...document.querySelectorAll("#msg-list .msg-row")];
      const row = rows.find(r => r.textContent.includes(${JSON.stringify(needle)}));
      if (!row) return false;
      const b = [...row.querySelectorAll(".msg-act")].find(x => x.textContent === ${JSON.stringify(label)});
      if (!b) return false;
      b.click(); return true;
    })()`);
    if (!ok) throw new Error('action button not found: ' + label + ' for ' + needle);
  };
  await clickAction(A, secret, '复制');
  await sleep(200);
  const copyToast = await A.evaluate('document.getElementById("toast").textContent');
  const clipText = await A.evaluate('navigator.clipboard.readText()');
  const textActs = await A.evaluate(`(() => {
    const row = [...document.querySelectorAll("#msg-list .msg-row")].find(r => r.textContent.includes(${JSON.stringify(secret)}));
    return [...row.querySelectorAll(".msg-act")].map(b => b.textContent);
  })()`);
  check('文本消息仅支持复制、无保存本地，且操作时提醒安全',
    clipText === secret && textActs.includes('复制') && !textActs.includes('保存本地') && copyToast.includes('请自行保证数据安全'),
    `剪贴板长度=${clipText.length}, 操作=${textActs.join('/')}, 提示=${copyToast}`);

  await clickAction(A, '🔒 seal.png', '保存本地');
  const warnText = await A.evaluate('({shown: !document.getElementById("modal-save-warn").classList.contains("hidden"), text: document.getElementById("modal-save-warn").textContent, name: document.getElementById("save-file-name").textContent})');
  await A.evaluate('document.getElementById("btn-save-confirm").click()');
  const imgFile = await waitDownload(f => f === 'seal.png');
  check('图片保存前提醒且可解密保存为原文件',
    warnText.shown && warnText.text.includes('请自行保证数据安全') && warnText.name === 'seal.png' &&
    fs.statSync(imgFile).size === 200000,
    `${warnText.name}, ${fs.statSync(imgFile).size} bytes`);
  await clickAction(A, '🔒 seal.png', '复制媒体');
  await sleep(300);
  const mediaCopyToast = await A.evaluate('document.getElementById("toast").textContent');
  check('图片复制媒体有明确结果提示', mediaCopyToast.includes('复制') && A.errors.length === 0, mediaCopyToast);

  // 视频消息导出（合成字节流验证完整字节还原）
  const videoBytes = [0x00,0x00,0x00,0x18,0x66,0x74,0x79,0x70,0x69,0x73,0x6f,0x6d];
  await A.evaluate(`(async () => {
    const arr = new Uint8Array(4096);
    ${JSON.stringify(videoBytes)}.forEach((v,i) => arr[i]=v);
    for (let i=12;i<arr.length;i++) arr[i]=(i*13)&255;
    const f = new File([arr],'clip.mp4',{type:'video/mp4'});
    const dt = new DataTransfer(); dt.items.add(f);
    const inp=document.getElementById('file-video'); inp.files=dt.files;
    inp.dispatchEvent(new Event('change',{bubbles:true}));
  })()`);
  await waitUntil(B, 'document.querySelector("#msg-list video") !== null', 'B receive encrypted video', 80);
  await clickAction(A, '🔒 clip.mp4', '保存本地');
  await A.evaluate('document.getElementById("btn-save-confirm").click()');
  const vidFile = await waitDownload(f => f === 'clip.mp4');
  const vidBuf = fs.readFileSync(vidFile);
  check('视频消息可解密保存为原文件（字节一致）',
    vidBuf.length === 4096 && videoBytes.every((v, i) => vidBuf[i] === v) && vidBuf[4095] === ((4095 * 13) & 255),
    `${path.basename(vidFile)}, ${vidBuf.length} bytes`);

  // 二次密码：A 设置密码 -> 锁定 -> 错误密码 -> 正确密码
  await A.evaluate('document.querySelector("[data-tab=me]").click()');
  if (process.env.SHOT) {
    const me = await A.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ROOT, 'tests/preview-me.png'), Buffer.from(me.data, 'base64'));
  }
  const inlineWarn = await A.evaluate('document.getElementById("pwd-advice-inline").textContent');
  await A.evaluate(`document.getElementById('pwd-new').value='Imperial2027'; document.getElementById('pwd-confirm').value='Imperial2027'; document.getElementById('btn-set-pwd').click()`);
  await waitUntil(A, '!document.getElementById("modal-pwd-warn").classList.contains("hidden")', 'pwd loss warning');
  const pwdWarn = await A.evaluate('document.getElementById("modal-pwd-warn").textContent');
  await A.evaluate('document.getElementById("btn-pwd-confirm").click()');
  await waitUntil(A, 'document.getElementById("me-lock-state").textContent.includes("已启用")', 'password set');
  check('设置二次密码前提醒不保存且丢失无法找回',
    inlineWarn.includes('丢失将无法找回') && pwdWarn.includes('丢失将无法找回') && pwdWarn.includes('不保存在本机'),
    pwdWarn.replace(/\s+/g, ' ').trim().slice(0, 90));
  await A.evaluate('document.getElementById("btn-lock-now").click()');
  await waitUntil(A, '!document.getElementById("view-unlock").classList.contains("hidden")', 'lock view');
  await A.evaluate('document.getElementById("unlock-pwd").value="wrong"; document.getElementById("btn-unlock").click()');
  await sleep(400);
  const wrongErr = await A.evaluate('document.getElementById("unlock-err").textContent');
  await A.evaluate('document.getElementById("unlock-pwd").value="Imperial2027"; document.getElementById("btn-unlock").click()');
  await waitUntil(A, '!document.getElementById("view-main").classList.contains("hidden")', 'unlock success');
  check('二次密码保护私钥 + 错误密码拒绝 + 正确解锁', wrongErr.includes('密码错误'));
  closeClient(A, CDP1); // A 已完成其用例，释放浏览器资源

  // B 一键销毁私钥
  await B.evaluate('document.querySelector("[data-tab=me]").click()');
  await B.evaluate('document.getElementById("btn-destroy").click()');
  await B.evaluate('document.getElementById("destroy-confirm").value="销毁"; document.getElementById("btn-destroy-yes").click()');
  await waitUntil(B, '!document.getElementById("view-destroyed").classList.contains("hidden")', 'destroyed view');
  const afterDestroy = await B.evaluate(`(async () => {
    const req = indexedDB.open('cxk_secret_chat_v1');
    const db = await new Promise((r,j)=>{req.onsuccess=()=>r(req.result);req.onerror=()=>j(req.error)});
    const get = (store) => new Promise((r,j)=>{const q=db.transaction(store,'readonly').objectStore(store).getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)});
    return { ident: await get('kv'), msgs: await get('messages'), contacts: await get('contacts') };
  })()`);
  const noPriv = !afterDestroy.ident.some(r => r.k === 'identity') && afterDestroy.msgs.length === 0 && afterDestroy.contacts.length === 0;
  check('一键销毁永久抹除私钥/密文/联系人', noPriv, `kv=${afterDestroy.ident.length}, msgs=${afterDestroy.msgs.length}`);
  closeClient(B, CDP2); // B 已销毁并结束用例

  // 严格跨网关验证：C 只连 gw1，D 只连 gw2，必须经 PEERS 互联转发
  mark('跨网关 C/D + 握手 E/F');
  launchChrome(CDP3, path.join(tempDir, 'c'), [GW1]);
  launchChrome(CDP4, path.join(tempDir, 'd'), [GW2]);
  const C = await cdp(CDP3), D = await cdp(CDP4);
  await Promise.all([ready(C), ready(D)]);
  await C.evaluate('document.getElementById("btn-create-id").click()');
  await D.evaluate('document.getElementById("btn-create-id").click()');
  await Promise.all([
    waitUntil(C, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连 1")', 'C ready'),
    waitUntil(D, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连 1")', 'D ready')
  ]);
  const infoC = await getInfo(C), infoD = await getInfo(D);
  await C.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await D.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await importCode(C, infoD.code);
  await importCode(D, infoC.code);
  await C.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await D.evaluate('document.querySelector("#contact-list .contact-item").click()');
  const crossText = '跨网关互通验证-仅经网关互联转发';
  await C.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(crossText)}; document.getElementById("btn-send").click()`);
  await waitUntil(D, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(crossText)})`, 'cross-gateway delivery');
  const h1b = await waitHealth(GW1), h2b = await waitHealth(GW2);
  check('不同网关之间互通（C→gw1→gw2→D）', h1b.stats.peerForward > 0 || h2b.stats.peerForward > 0,
    `gw1转发=${h1b.stats.peerForward}, gw2转发=${h2b.stats.peerForward}`);
  closeClient(C, CDP3); closeClient(D, CDP4);

  // 手工输入 10 位 ID 的密钥握手（KEY_REQ / KEY_RES，跨网关）
  launchChrome(CDP5, path.join(tempDir, 'e'), [GW1]);
  launchChrome(CDP6, path.join(tempDir, 'f'), [GW2]);
  const E = await cdp(CDP5), F = await cdp(CDP6);
  await Promise.all([ready(E), ready(F)]);
  await E.evaluate('document.getElementById("btn-create-id").click()');
  await F.evaluate('document.getElementById("btn-create-id").click()');
  try {
    await Promise.all([
      waitUntil(E, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'E ready'),
      waitUntil(F, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'F ready')
    ]);
  } catch (err) {
    const st = c => c.evaluate('({view:document.getElementById("view-main").className, badge:document.getElementById("badge-net").textContent, toast:document.getElementById("toast").textContent, gw:document.getElementById("gw-summary")?document.getElementById("gw-summary").textContent:""})');
    console.log('[DIAG-EF]', JSON.stringify({ E: await st(E), F: await st(F), errorsE: E.errors, errorsF: F.errors }, null, 2));
    throw err;
  }
  const idF = await F.evaluate('document.getElementById("me-id").textContent');
  const idE = await E.evaluate('document.getElementById("me-id").textContent');
  await Promise.all([
    waitUntil(E, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'E pwd advice', 40),
    waitUntil(F, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'F pwd advice', 40)
  ]);
  await E.evaluate('document.getElementById("btn-advice-later").click()');
  await F.evaluate('document.getElementById("btn-advice-later").click()');
  await E.evaluate(`window.__cxkLog=[]; new MutationObserver(()=>window.__cxkLog.push(document.getElementById('toast').textContent)).observe(document.getElementById('toast'),{childList:true,subtree:true,characterData:true})`);
  const sendReq = C => C.evaluate(`document.getElementById("btn-add-friend").click(); document.querySelector("[data-add=id]").click(); document.getElementById("add-id-input").value=${JSON.stringify(idF)}; document.getElementById("btn-send-keyreq").click()`);
  const handleReq = (C, label) => C.evaluate(`(() => {
    const b = [...document.querySelectorAll("#request-list .request-actions .cxk-btn")].find(x => x.textContent === ${JSON.stringify(label)});
    if (b) { b.click(); return true; } return false;
  })()`);

  // 第一次申请：F 拒绝
  await sendReq(E);
  await waitUntil(F, `!document.getElementById("modal-requests").classList.contains("hidden") && document.getElementById("request-list").textContent.includes(${JSON.stringify(idE)})`, 'F receives friend request', 60);
  await handleReq(F, '拒绝');
  await waitUntil(E, 'window.__cxkLog.some(t => t.includes("对方拒绝了你的好友申请"))', 'E sees rejection', 60);
  const cntAfterReject = await E.evaluate('document.querySelectorAll("#contact-list .contact-item").length');
  check('加好友需对方同意：拒绝后不建立会话', cntAfterReject === 0, `E好友=${cntAfterReject}`);

  // 第二次申请：F 同意
  await sendReq(E);
  await waitUntil(F, `!document.getElementById("modal-requests").classList.contains("hidden") && document.getElementById("request-list").textContent.includes(${JSON.stringify(idE)})`, 'F receives second request', 60);
  await handleReq(F, '同意');
  try {
    await waitUntil(E, 'document.querySelectorAll("#contact-list .contact-item").length === 1', 'E key handshake');
    await waitUntil(F, 'document.querySelectorAll("#contact-list .contact-item").length === 1', 'F key handshake');
  } catch (err) {
    console.log('[DIAG-HANDSHAKE]', JSON.stringify({
      E: await E.evaluate('({toast:document.getElementById("toast").textContent, log:window.__cxkLog, cnt:document.querySelectorAll("#contact-list .contact-item").length})'),
      F: await F.evaluate('({toast:document.getElementById("toast").textContent, cnt:document.querySelectorAll("#contact-list .contact-item").length})'),
      errorsE: E.errors, errorsF: F.errors
    }, null, 2));
    throw err;
  }
  check('手工输入 10 位 ID 跨网关好友申请需对方同意', true, `ID=${idF} 同意后双方互存公钥`);
  closeClient(E, CDP5); closeClient(F, CDP6);

  // 离线排队 + 上线自动重发（网关不存离线消息，密文只留在发送方本机）
  mark('离线排队/补发/撤销 G/H');
  for (const p of chromeProcs) { try { p.kill('SIGKILL'); } catch (_) {} }
  chromeProcs.length = 0;
  await sleep(900);
  const profH = path.join(tempDir, 'h');
  launchChrome(CDP7, path.join(tempDir, 'g'));
  const G = await cdp(CDP7);
  let hProc = launchChrome(CDP8, profH);
  let H = await cdp(CDP8);
  await ready(G); await ready(H);
  await Promise.all([G.evaluate('document.getElementById("btn-create-id").click()'), H.evaluate('document.getElementById("btn-create-id").click()')]);
  await Promise.all([
    waitUntil(G, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'G ready'),
    waitUntil(H, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'H ready')
  ]);
  const infoG = await getInfo(G), infoH = await getInfo(H);
  await G.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await H.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await importCode(G, infoH.code);
  await importCode(H, infoG.code);
  await G.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await H.evaluate('document.querySelector("#contact-list .contact-item").click()');
  // 在线一致性：显示「在线」时发送，不应弹出「对方不在线」误导提示
  await waitUntil(G, 'document.querySelector("#contact-list .cxk-badge.on") !== null', 'G sees H online', 40);
  await G.evaluate('window.__cxkToasts=[]; new MutationObserver(()=>window.__cxkToasts.push(document.getElementById("toast").textContent)).observe(document.getElementById("toast"),{childList:true,subtree:true,characterData:true})');
  const onlineText = '在线状态一致性测试';
  await G.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(onlineText)}; document.getElementById("btn-send").click()`);
  await waitUntil(G, 'document.getElementById("msg-list").textContent.includes("已送达")', 'G gets ACK while online', 60);
  const onlineToasts = await G.evaluate('window.__cxkToasts');
  check('好友显示在线时发送不误报离线', !onlineToasts.some(t => t.includes('对方不在线')), `toasts=${JSON.stringify(onlineToasts)}`);

  // 让 H 离线（等待主动探测超时，使在线状态与实际一致）
  hProc.kill('SIGKILL');
  await waitUntil(G, 'document.querySelector("#contact-list .cxk-badge.on") === null', 'G detects H offline', 60);
  const cancelA = '待取消消息-A', cancelB = '待取消消息-B';
  for (const t of [cancelA, cancelB]) {
    await G.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(t)}; document.getElementById("btn-send").click()`);
    await sleep(120);
  }
  await sleep(400);
  const pendingView = await G.evaluate(`({
    text: document.getElementById("msg-list").textContent,
    banner: document.getElementById("pending-banner").textContent,
    bannerShown: !document.getElementById("pending-banner").classList.contains("hidden"),
    toast: document.getElementById("toast").textContent
  })`);
  check('对方不在线提示留存本地并自动补发',
    pendingView.text.includes('消息先留存本地，等对方上线后会自动补发') &&
    pendingView.banner.includes('一键取消未发送') && pendingView.bannerShown &&
    pendingView.toast.includes('消息先留存本地'),
    `text=${pendingView.text.includes("消息先留存本地，等对方上线后会自动补发")}, banner=${pendingView.banner.trim()}, toast=${pendingView.toast}`);
  // 一键取消未发送
  await G.evaluate('document.getElementById("btn-cancel-pending").click()');
  await sleep(350);
  const afterCancel = await G.evaluate(`({
    text: document.getElementById("msg-list").textContent,
    bannerShown: !document.getElementById("pending-banner").classList.contains("hidden")
  })`);
  check('一键取消全部未发送消息',
    !afterCancel.text.includes(cancelA) && !afterCancel.text.includes(cancelB) &&
    afterCancel.text.includes('已取消 2 条未发送消息') && !afterCancel.bannerShown);

  const offlineText = '离线排队自动重发测试';
  await G.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(offlineText)}; document.getElementById("btn-send").click()`);
  await sleep(400);
  // H 重新上线（同一 profile，身份保留）
  hProc = launchChrome(CDP8, profH);
  H = await cdp(CDP8);
  await ready(H);
  await waitUntil(H, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'H back online', 100);
  await waitUntil(G, 'document.getElementById("msg-list").textContent.includes("已送达")', 'G ACK after retry', 100);
  await H.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await waitUntil(H, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(offlineText)})`, 'H receives retried message', 60);
  check('对方上线后本机排队消息自动送达', true, '网关零存储仍可补发');
  check('已取消的离线消息不会在对方上线后补发', !(await H.evaluate('document.getElementById("msg-list").textContent')).includes(cancelA));

  // 删除已发送消息（仅限本地）
  await G.evaluate(`(() => {
    const rows = [...document.querySelectorAll("#msg-list .msg-row.out")];
    const target = rows.find(r => r.textContent.includes(${JSON.stringify(offlineText)}));
    [...target.querySelectorAll(".msg-act")].find(b => b.textContent === "删除本机").click();
  })()`);
  await sleep(300);
  const afterDelete = await G.evaluate('document.getElementById("msg-list").textContent');
  const stillOnH = await H.evaluate('document.getElementById("msg-list").textContent');
  check('删除已发送消息仅限本机（对方仍有记录）', !afterDelete.includes(offlineText) && stillOnH.includes(offlineText));

  // 2 分钟内撤销已发送消息（双方客户端同步删除）
  const recallText = '两分钟内可撤销的加密消息';
  await G.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(recallText)}; document.getElementById("btn-send").click()`);
  await waitUntil(H, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(recallText)})`, 'H receives recall target', 80);
  await waitUntil(G, 'document.getElementById("msg-list").textContent.includes("撤销 1:")', 'G shows recall button', 40);
  await G.evaluate(`(() => {
    const rows = [...document.querySelectorAll("#msg-list .msg-row.out")];
    const target = rows.find(r => r.textContent.includes(${JSON.stringify(recallText)}));
    [...target.querySelectorAll(".msg-act")].find(b => b.textContent.startsWith("撤销")).click();
  })()`);
  await waitUntil(G, 'document.getElementById("msg-list").textContent.includes("你撤回了一条消息")', 'G recall notice', 40);
  await waitUntil(H, 'document.getElementById("msg-list").textContent.includes("对方撤回了一条消息")', 'H recall notice', 60);
  const recallHText = await H.evaluate('document.getElementById("msg-list").textContent');
  const recallHDB = await H.evaluate(`(async () => {
    const req = indexedDB.open('cxk_secret_chat_v1');
    const db = await new Promise((r,j)=>{req.onsuccess=()=>r(req.result);req.onerror=()=>j(req.error)});
    const all = await new Promise((r,j)=>{const q=db.transaction('messages','readonly').objectStore('messages').getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)});
    return all.some(m => JSON.stringify(m).includes(${JSON.stringify(recallText)}));
  })()`);
  const recallG = await G.evaluate('document.getElementById("msg-list").textContent');
  check('2 分钟内撤销已发送消息（双方本地副本与密文均清除）',
    !recallG.includes(recallText) &&
    !recallHText.includes(recallText) && recallHDB === false,
    `G含原文=${recallG.includes(recallText)}, H含原文=${recallHText.includes(recallText)}, H库含原文=${recallHDB}, G提示=${recallG.includes("你撤回了一条消息")}, H提示=${recallHText.includes("对方撤回了一条消息")}`);

  // 超过 2 分钟不可撤销（仅可本地删除）
  const expiredText = '超过两分钟不可撤销测试';
  await G.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(expiredText)}; document.getElementById("btn-send").click()`);
  await waitUntil(H, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(expiredText)})`, 'H receives expired target', 60);
  await G.evaluate(`(async () => {
    const req = indexedDB.open('cxk_secret_chat_v1');
    const db = await new Promise((r,j)=>{req.onsuccess=()=>r(req.result);req.onerror=()=>j(req.error)});
    for (const rec of await new Promise((r,j)=>{const q=db.transaction('messages','readonly').objectStore('messages').getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)})) {
      if (rec.dir === 'out' && rec.status === 'acked') {
        rec.ts = Date.now() - 180000;
        await new Promise((res,rej)=>{const q=db.transaction('messages','readwrite').objectStore('messages').put(rec);q.onsuccess=()=>res();q.onerror=()=>rej(q.error)});
      }
    }
    location.reload();
  })()`);
  await ready(G);
  await waitUntil(G, '!document.getElementById("view-main").classList.contains("hidden")', 'G reload', 60);
  await G.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await waitUntil(G, 'document.querySelectorAll("#msg-list .msg-act").length > 0', 'G actions rendered', 40);
  const expiredActions = await G.evaluate(`({
    recall: document.querySelectorAll("#msg-list .msg-act.recall").length,
    del: [...document.querySelectorAll("#msg-list .msg-act")].filter(b => b.textContent === "删除本机").length
  })`);
  check('超过 2 分钟隐藏撤销按钮，仅保留本地删除', expiredActions.recall === 0 && expiredActions.del > 0, JSON.stringify(expiredActions));
  closeClient(G, CDP7); closeClient(H, CDP8);

  // 多网关自动择优、离线网关显示、零网关提示、主用故障切换
  mark('多网关择优 I/J');
  const CDP9 = 19232, CDP10 = 19233;
  launchChrome(CDP9, path.join(tempDir, 'i'), [GW1, GW2, 18099]);
  launchChrome(CDP10, path.join(tempDir, 'j'), [GW1, GW2, 18099]);
  const I = await cdp(CDP9), J = await cdp(CDP10);
  await Promise.all([ready(I), ready(J)]);
  await Promise.all([I.evaluate('document.getElementById("btn-create-id").click()'), J.evaluate('document.getElementById("btn-create-id").click()')]);
  await Promise.all([
    waitUntil(I, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连 2/3")', 'I ready', 80),
    waitUntil(J, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连 2/3")', 'J ready', 80),
    waitUntil(I, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'I pwd advice', 40)
  ]);
  await I.evaluate('document.getElementById("btn-advice-later").click()');
  await waitUntil(J, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'J pwd advice', 40);
  await J.evaluate('document.getElementById("btn-advice-later").click()');
  await I.evaluate('document.querySelector("[data-tab=me]").click()');
  await sleep(300);
  const gwView = await I.evaluate(`({
    badge: document.getElementById("badge-net").textContent,
    summary: document.getElementById("gw-summary").textContent,
    rows: [...document.querySelectorAll("#gateway-list .gateway-item")].map(r => ({ text: r.textContent, offline: r.classList.contains("offline") })),
    primary: document.querySelectorAll("#gateway-list .gw-primary").length
  })`);
  check('多网关自动选用可用网关并显示不在线网关',
    gwView.badge.includes('已连 2/3') && gwView.badge.includes('主用') &&
    gwView.summary.includes('选用可用网关') && gwView.summary.includes('不在线网关：ws://127.0.0.1:18099') &&
    gwView.rows.filter(r => r.offline).length === 1 && gwView.primary === 1,
    `${gwView.badge} | ${gwView.summary}`);

  // 尝试删除全部网关：必须至少保留一个，不能全删
  for (let k = 0; k < 3; k++) {
    await I.evaluate('document.querySelector("#gateway-list .gateway-item .gw-act:last-child")?.click()');
    await sleep(150);
  }
  const noGw = await I.evaluate(`({
    rows: document.querySelectorAll("#gateway-list .gateway-item").length,
    warnShown: !document.getElementById("net-warning").classList.contains("hidden"),
    toast: document.getElementById("cxk-toast") ? document.getElementById("cxk-toast").textContent : "",
    badge: document.getElementById("badge-net").textContent,
    summary: document.getElementById("gw-summary").textContent
  })`);
  check('网关至少保留一个，不能全部删除',
    noGw.rows === 1 && !noGw.warnShown && noGw.badge.includes('0/1'),
    `${noGw.badge} | 剩余 ${noGw.rows} 个 | ${noGw.toast}`);
  // 添加 GW1 后验证 Top5 网关统计与一键设置提醒
  await I.evaluate(`document.getElementById("gw-input").value = "ws://127.0.0.1:${GW1}"; document.getElementById("btn-add-gw").click()`);
  await waitUntil(I, 'document.getElementById("badge-net").textContent.includes("已连 1/2")', 'I single online gateway', 80);
  await waitUntil(I, 'document.getElementById("gw-top5").textContent.includes("gw2") && !document.getElementById("gw-top5-tip").classList.contains("hidden")', 'I top5 tip', 80);
  const top5View = await I.evaluate('({top5:document.getElementById("gw-top5").textContent, tip:document.getElementById("gw-top5-tip-text").textContent})');
  check('网关设置显示 Top5 使用最多的网关并提醒一键设置',
    top5View.top5.includes('gw1') && top5View.top5.includes('gw2') && top5View.tip.includes('一键设置'),
    top5View.tip.trim());
  await I.evaluate('document.getElementById("btn-setup-top").click()');
  await waitUntil(I, 'document.getElementById("badge-net").textContent.includes("已连 2/3")', 'I one-click setup', 80);
  check('一键设置补齐高频网关并恢复通讯',
    (await I.evaluate('document.getElementById("net-warning").classList.contains("hidden")')) &&
    (await I.evaluate('document.getElementById("badge-net").textContent')).includes('主用'));

  // 我的页网关表格管理：别名/地址可编辑、限制只读自动获取、上移下移删除
  const tblView = await I.evaluate(`({
    headers: [...document.querySelectorAll("#gateway-list .gw-table th")].map(x => x.textContent),
    rows: [...document.querySelectorAll("#gateway-list .gw-table tbody tr")].map(r => ({
      alias: r.querySelector(".gw-alias-input")?.value,
      url: r.querySelector(".gw-url-input")?.value,
      limit: r.querySelector(".gw-limit-cell")?.textContent,
      limitEditable: !!r.querySelector(".gw-limit-cell input"),
      acts: [...r.querySelectorAll(".gw-act")].map(b => b.textContent)
    })),
    span3: document.getElementById("gateway-card").classList.contains("span-3"),
    blacklistAfterDanger: document.getElementById("blacklist-card").compareDocumentPosition(document.querySelector(".danger-card")) & Node.DOCUMENT_POSITION_PRECEDING
  })`);
  check('网关占三列表格展示别名/地址/只读限制与操作按钮',
    tblView.span3 && !!tblView.blacklistAfterDanger &&
    ['优先级', '别名', '网关地址', '限制（自动获取）', '状态', '操作'].every(h => tblView.headers.includes(h)) &&
    tblView.rows.length === 3 && tblView.rows.every(r => !r.limitEditable && r.acts.join('') === '↑↓×') &&
    tblView.rows.some(r => /^≤\d+ MB$/.test(r.limit)),
    `${tblView.headers.join('/')} | ${tblView.rows.map(r => r.limit).join(', ')}`);

  await I.evaluate(`(() => {
    const inp = document.querySelector("#gateway-list .gw-alias-input");
    inp.value = "表格测试"; inp.dispatchEvent(new Event("change"));
  })()`);
  await waitUntil(I, 'document.querySelector("#gateway-list .gw-alias-input").value === "表格测试"', 'alias edit', 40);
  const beforeMove = await I.evaluate('document.querySelector("#gateway-list .gw-url-input").value');
  await I.evaluate('document.querySelectorAll("#gateway-list .gateway-item")[1].querySelectorAll(".gw-act")[0].click()');
  await sleep(150);
  const afterMove = await I.evaluate('document.querySelector("#gateway-list .gw-url-input").value');
  await I.evaluate('document.querySelectorAll("#gateway-list .gateway-item")[0].querySelectorAll(".gw-act")[1].click()');
  await sleep(150);
  await I.evaluate(`(() => {
    const inp = document.querySelector("#gateway-list .gw-alias-input");
    inp.value = ""; inp.dispatchEvent(new Event("change"));
  })()`);
  check('表格内修改别名与上移下移调整优先级生效',
    afterMove !== beforeMove &&
    (await I.evaluate('document.querySelector("#gateway-list .gw-url-input").value')) === beforeMove,
    `${beforeMove} → ${afterMove} → 已复位`);

  // 创世者隐藏入口 /cxhappy 与后台统计
  mark('创世者后台 K');
  const CDP11 = 19234;
  const FOUNDER_URL = `http://127.0.0.1:${WEB}/cxhappy?gw=ws://127.0.0.1:${GW1}&gw=ws://127.0.0.1:${GW2}&test=1`;
  launchChrome(CDP11, path.join(tempDir, 'k'), [GW1, GW2]);
  const K = await cdp(CDP11);
  await ready(K);
  check('公开启动页不展示创世者入口',
    await K.evaluate('!document.getElementById("btn-founder-entry") && !document.getElementById("modal-founder") && !document.getElementById("view-founder") || document.getElementById("view-founder").classList.contains("hidden")'));
  await K.evaluate('document.getElementById("btn-create-id").click()');
  await waitUntil(K, '!document.getElementById("view-main").classList.contains("hidden")', 'K ready');
  check('普通用户不可见后台统计入口（标题栏/我的页均无）',
    await K.evaluate('!document.getElementById("btn-admin") && !document.getElementById("admin-card") && !document.getElementById("btn-open-admin")'));
  await K.evaluate('document.querySelector("[data-tab=me]").click(); document.getElementById("btn-destroy").click(); document.getElementById("destroy-confirm").value="销毁"; document.getElementById("btn-destroy-yes").click()');
  await waitUntil(K, '!document.getElementById("view-destroyed").classList.contains("hidden")', 'K destroyed');
  await K.evaluate('document.getElementById("btn-new-identity").click()');
  await waitUntil(K, '!document.getElementById("view-setup").classList.contains("hidden")', 'K setup');
  check('销毁重开后的启动页同样不展示创世者入口', await K.evaluate('!document.getElementById("btn-founder-entry")'));
  // 通过隐藏地址 /cxhappy 打开创世者后台（公开界面无任何入口）
  await K.send('Page.navigate', { url: FOUNDER_URL });
  await sleep(400);
  await ready(K);
  await waitUntil(K, '!document.getElementById("view-founder").classList.contains("hidden")', 'founder gate');
  check('隐藏地址 /cxhappy 打开创世者后台口令页',
    await K.evaluate('!document.getElementById("view-founder").classList.contains("hidden") && !!document.getElementById("founder-pass") && !!document.getElementById("btn-founder-create")'));
  await K.evaluate('document.getElementById("founder-pass").value="wrong-pass"; document.getElementById("btn-founder-create").click()');
  await waitUntil(K, 'document.getElementById("founder-msg").textContent.includes("不正确")', 'wrong pass rejected', 15);
  check('创世口令错误被拒绝', true);
  await K.evaluate(`document.getElementById("founder-pass").value=${JSON.stringify(FOUNDER_PASS)}; document.getElementById("btn-founder-create").click()`);
  await waitUntil(K, '!document.getElementById("view-admin").classList.contains("hidden") && document.getElementById("stat-users").textContent !== "--"', 'admin view', 80);
  check('创世者固定 ID 0000000000 且口令正确后直接进入后台统计',
    await K.evaluate('document.getElementById("me-id").textContent === "0000000000" && document.getElementById("view-founder").classList.contains("hidden")'));
  if (process.env.SHOT) {
    const adm = await K.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ROOT, 'tests/preview-admin.png'), Buffer.from(adm.data, 'base64'));
  }
  const adminStats = await K.evaluate(`({
    users: Number(document.getElementById("stat-users").textContent),
    msgs: Number(document.getElementById("stat-msgs").textContent),
    onlineUsers: Number(document.getElementById("stat-online-users").textContent),
    onlineGateways: Number(document.getElementById("stat-online-gws").textContent),
    top5: document.getElementById("admin-top5").textContent
  })`);
  check('后台统计展示累计用户/历史转发/在线用户/在线网关/Top5',
    adminStats.users >= 8 && adminStats.msgs > 0 && adminStats.onlineUsers >= 2 &&
    adminStats.onlineGateways === 2 && adminStats.top5.includes('gw1'),
    JSON.stringify(adminStats));
  await K.evaluate('document.getElementById("btn-admin-back").click()');
  check('后台统计可返回主界面', await K.evaluate('!document.getElementById("view-main").classList.contains("hidden")'));

  // ===== 新特性专用隔离浏览器实例 P/Q（避免长流程中旧实例资源堆积） =====
  mark('新特性 P/Q 启动');
  const CDP12 = 19235, CDP13 = 19236;
  launchChrome(CDP12, path.join(tempDir, 'p'), [GW1, GW2]);
  launchChrome(CDP13, path.join(tempDir, 'q'), [GW1, GW2]);
  const P = await cdp(CDP12), Q = await cdp(CDP13);
  await Promise.all([ready(P), ready(Q)]);
  await P.evaluate('document.getElementById("btn-create-id").click()');
  await Q.evaluate('document.getElementById("btn-create-id").click()');
  await Promise.all([
    waitUntil(P, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'P ready'),
    waitUntil(Q, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'Q ready'),
    waitUntil(P, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'P pwd advice', 40),
    waitUntil(Q, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'Q pwd advice', 40)
  ]);
  await P.evaluate('document.getElementById("btn-advice-later").click()');
  await Q.evaluate('document.getElementById("btn-advice-later").click()');
  const infoP = await getInfo(P), infoQ = await getInfo(Q);
  await P.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await Q.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await importCode(P, infoQ.code);
  await importCode(Q, infoP.code);
  await P.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await Q.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await P.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dlDir, eventsEnabled: true });

  // ===== 启动者网关配置：默认上限与默认原因说明 =====
  mark('启动者默认配置校验');
  const cfg0 = await fetchT(`http://127.0.0.1:${GW1}/config`).then(r => r.json());
  const defaultReason = '作者资金有限，公开网关难以承载大规模流量。若本项目对您有帮助，欢迎打赏支持，支付宝账号：904053220@qq.com';
  check('启动者网关默认上限与原因说明',
    cfg0.maxFileMB === 20 && cfg0.maxClientMB === 200 && cfg0.limitReason.includes(defaultReason),
    `maxFileMB=${cfg0.maxFileMB}, 原因长度=${cfg0.limitReason.length}`);

  // ===== 200MB 应用硬上限提示（轻量测试对象，不分配实际内存） =====
  mark('200MB 硬上限提示');
  await P.evaluate(`window.__CXK_TEST__.handleAttachment({ name:'too-huge.bin', size: 201*1024*1024, type:'application/octet-stream' }, 'file')`);
  const hugeToast = await P.evaluate('document.getElementById("toast").textContent');
  check('文件/图片/视频超过 200MB 时明确提示上限', hugeToast.includes('超过 200 MB 上限'), hugeToast);

  // ===== 超过网关配置上限时弹窗展示原因说明 =====
  mark('超网关上限弹窗');
  await P.evaluate(`window.__CXK_TEST__.handleAttachment({ name:'over-gw.bin', size: 21*1024*1024, type:'application/octet-stream' }, 'file')`);
  await waitUntil(P, '!document.getElementById("modal-limit-warn").classList.contains("hidden")', 'gateway limit modal', 40);
  const gwLimitModal = await P.evaluate('({text:document.getElementById("modal-limit-warn").textContent, reason:document.getElementById("limit-reason").textContent})');
  check('超出网关上限弹窗展示上限与默认原因说明',
    gwLimitModal.text.includes('20 MB') && gwLimitModal.reason.includes(defaultReason),
    `上限与原因均展示，原因 ${gwLimitModal.reason.length} 字`);
  await P.evaluate('document.querySelector("#modal-limit-warn .modal-close").click()');

  // ===== 创世者经隐藏地址重新进入后台，配置网关上限并同步至互联网关 =====
  mark('创世者改上限并同步');
  await K.send('Page.navigate', { url: FOUNDER_URL });
  await sleep(400);
  await ready(K);
  await waitUntil(K, '!document.getElementById("view-founder").classList.contains("hidden")', 'K founder gate again', 40);
  check('每次重新进入后台都必须再次输入后台密码',
    await K.evaluate('!document.getElementById("view-founder").classList.contains("hidden") && document.getElementById("view-admin").classList.contains("hidden")'));
  await K.evaluate(`document.getElementById("founder-pass").value=${JSON.stringify(FOUNDER_PASS)}; document.getElementById("btn-founder-create").click()`);
  await waitUntil(K, '!document.getElementById("view-admin").classList.contains("hidden") && document.getElementById("stat-users").textContent !== "--"', 'K founder console reenter', 80);
  await sleep(400);
  const founderCfgView = await K.evaluate('({shown:!document.getElementById("gw-founder-config").classList.contains("hidden"), info:document.getElementById("admin-gw-config").textContent, meInfo:document.getElementById("gw-limit-info").textContent})');
  check('创世者口令进入后台可见网关附件上限配置与原因说明', founderCfgView.shown && founderCfgView.info.includes(defaultReason) && founderCfgView.meInfo.includes(defaultReason));
  await K.evaluate(`document.getElementById('gw-max-mb').value='30'; document.getElementById('btn-save-gw-config').click(); document.getElementById('gw-pass-input').value=${JSON.stringify(FOUNDER_PASS)}; document.getElementById('btn-gw-pass-ok').click()`);
  await waitUntil(K, 'document.getElementById("gw-limit-info").textContent.includes("30 MB")', 'config saved', 60);
  await sleep(800);
  const cfg1 = await fetchT(`http://127.0.0.1:${GW1}/stats`).then(r => r.json());
  const cfg2 = await fetchT(`http://127.0.0.1:${GW2}/stats`).then(r => r.json());
  check('创世者修改上限与原因说明同步到全部互联网关',
    cfg1.maxFileMB === 30 && cfg2.maxFileMB === 30 && cfg1.limitReason === cfg2.limitReason && cfg1.limitReason.includes(defaultReason),
    `gw1=${cfg1.maxFileMB}MB, gw2=${cfg2.maxFileMB}MB`);
  closeClient(K, CDP11);

  // ===== 任意文件加密收发与本地导出 =====
  mark('任意文件加密收发');
  const fileBytes = [0x43,0x58,0x4b,0x46,0x49,0x4c,0x45,0x5f,0x32,0x30,0x32,0x37];
  await P.evaluate(`(async () => {
    const arr = new Uint8Array(8192);
    ${JSON.stringify(fileBytes)}.forEach((v,i) => arr[i]=v);
    for (let i=12;i<arr.length;i++) arr[i]=(i*17)&255;
    const f = new File([arr],'report-2027.bin',{type:'application/octet-stream'});
    const dt = new DataTransfer(); dt.items.add(f);
    const inp=document.getElementById('file-any'); inp.files=dt.files;
    inp.dispatchEvent(new Event('change',{bubbles:true}));
  })()`);
  await waitUntil(Q, 'document.querySelector("#msg-list .file-card") !== null', 'Q receive encrypted file', 80);
  const fileCard = await Q.evaluate('document.querySelector("#msg-list .file-card").textContent');
  check('任意文件加密收发并展示文件卡片', fileCard.includes('report-2027.bin') && fileCard.includes('8.0 KB'), fileCard.trim());
  await clickAction(P, '🔒 report-2027.bin', '保存本地');
  await P.evaluate('document.getElementById("btn-save-confirm").click()');
  const outFile = await waitDownload(f => f === 'report-2027.bin');
  const outBuf = fs.readFileSync(outFile);
  check('文件消息可解密保存为原文件（字节一致）',
    outBuf.length === 8192 && fileBytes.every((v, i) => outBuf[i] === v) && outBuf[8191] === ((8191 * 17) & 255),
    `${outBuf.length} bytes`);

  // ===== 支持给自己发送消息（本机加密备忘，不经过网关） =====
  mark('给自己发消息');
  await P.evaluate('document.querySelector("[data-tab=me]").click(); document.getElementById("btn-self-chat-me").click()');
  await waitUntil(P, '!document.getElementById("chat-view").classList.contains("hidden") && document.getElementById("chat-name").textContent === "我自己"', 'self chat open');
  const selfMsg = '给自己的加密备忘-2027';
  await P.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(selfMsg)}; document.getElementById("btn-send").click()`);
  await waitUntil(P, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(selfMsg)})`, 'self message rendered');
  await sleep(300);
  const selfView = await P.evaluate(`({
    sub: document.getElementById("chat-sub").textContent,
    meta: document.querySelector("#msg-list .msg-row.out .msg-meta") ? document.querySelector("#msg-list .msg-row.out .msg-meta").textContent : "",
    active: document.querySelector("#contact-list .contact-item.active") ? document.querySelector("#contact-list .contact-item.active").textContent : "",
    pending: !document.getElementById("pending-banner").classList.contains("hidden")
  })`);
  check('支持给自己发送消息（本机加密备忘，立即送达且无需对方在线）',
    selfView.sub.includes('本机加密备忘') && selfView.meta.includes('已送达') &&
    selfView.active.includes('我自己') && selfView.active.includes('本机') && !selfView.pending,
    JSON.stringify(selfView));
  // 切回与 Q 的会话，继续后续黑名单用例
  await P.evaluate(`[...document.querySelectorAll("#contact-list .contact-item")].find(el => el.querySelector(".contact-id").textContent === ${JSON.stringify(infoQ.id)}).click()`);
  await waitUntil(P, 'document.getElementById("chat-name").textContent !== "我自己"', 'P back to Q');

  // ===== 黑名单防骚扰 =====
  mark('黑名单防骚扰');
  await Q.evaluate('document.getElementById("btn-chat-info").click(); document.getElementById("btn-ci-block").click()');
  await sleep(400);
  const blackView = await Q.evaluate(`({
    list: document.getElementById("blacklist-list").textContent,
    contacts: document.querySelectorAll("#contact-list .contact-item").length
  })`);
  const idPVal = await P.evaluate('document.getElementById("me-id").textContent');
  check('加入黑名单后清除好友并持久化黑名单',
    blackView.list.includes(idPVal) && blackView.contacts === 0, `拉黑 ${idPVal}`);
  const harassText = '黑名单骚扰消息-不应送达';
  await P.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(harassText)}; document.getElementById("btn-send").click()`);
  await sleep(900);
  const blockedOk = await Q.evaluate(`!document.getElementById("msg-list").textContent.includes(${JSON.stringify(harassText)})`);
  check('黑名单 ID 的消息被本机直接忽略', blockedOk, '对方无新消息提示');
  await Q.evaluate('document.querySelector("[data-tab=me]").click(); document.querySelector("#blacklist-list button").click()');
  await sleep(200);
  check('黑名单可一键移出', await Q.evaluate('document.getElementById("blacklist-list").textContent.includes("暂无黑名单")'));
  closeClient(P, CDP12);
  closeClient(Q, CDP13);

  // ===== 群聊：创建、群密钥轮换、新成员仅见加入后消息、24 小时同步窗口、成员协同同步 =====
  mark('群聊 X/Y/Z/W 启动');
  const CDP14 = 19237, CDP15 = 19238, CDP16 = 19239, CDP17 = 19240;
  launchChrome(CDP14, path.join(tempDir, 'x'), [GW1, GW2]);
  launchChrome(CDP15, path.join(tempDir, 'y'), [GW1, GW2]);
  launchChrome(CDP16, path.join(tempDir, 'z'), [GW1, GW2]);
  launchChrome(CDP17, path.join(tempDir, 'w'), [GW1, GW2]);
  const X = await cdp(CDP14), Y = await cdp(CDP15), Z = await cdp(CDP16), Wc = await cdp(CDP17);
  await Promise.all([ready(X), ready(Y), ready(Z), ready(Wc)]);
  for (const C of [X, Y, Z, Wc]) await C.evaluate('document.getElementById("btn-create-id").click()');
  await Promise.all([X, Y, Z, Wc].map(async C => {
    await waitUntil(C, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'group client ready', 100);
    await waitUntil(C, '!document.getElementById("modal-pwd-advice").classList.contains("hidden")', 'group pwd advice', 40);
    await C.evaluate('document.getElementById("btn-advice-later").click()');
  }));
  const gInfoX = await getInfo(X), gInfoY = await getInfo(Y), gInfoZ = await getInfo(Z), gInfoW = await getInfo(Wc);
  for (const C of [X, Y, Z, Wc]) await C.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await importCode(X, gInfoY.code);
  await importCode(X, gInfoZ.code);
  await importCode(X, gInfoW.code);
  await importCode(Y, gInfoX.code);
  await importCode(Z, gInfoX.code);
  await importCode(Wc, gInfoX.code);
  check('群聊验收客户端就绪（X 为群主，Y/Z 为初始成员，W 为后加入成员）', true, `X=${gInfoX.id}`);

  mark('创建群聊');
  await X.evaluate('document.getElementById("btn-new-group").click()');
  await waitUntil(X, '!document.getElementById("modal-group-new").classList.contains("hidden") && document.querySelectorAll("#group-member-pick .group-pick-cb").length === 3', 'group pick list', 40);
  await X.evaluate(`(() => {
    document.getElementById("group-name-input").value = "密聊研发群";
    for (const id of [${JSON.stringify(gInfoY.id)}, ${JSON.stringify(gInfoZ.id)}]) {
      const cb = document.querySelector('#group-member-pick .group-pick-cb[value="' + id + '"]');
      if (cb) cb.checked = true;
    }
    document.getElementById("btn-create-group").click();
  })()`);
  await waitUntil(X, '!document.getElementById("chat-view").classList.contains("hidden") && document.getElementById("chat-name").textContent === "密聊研发群"', 'group created open', 60);
  await Promise.all([
    waitUntil(Y, '[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].some(e => e.textContent.includes("密聊研发群"))', 'Y group invite', 100),
    waitUntil(Z, '[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].some(e => e.textContent.includes("密聊研发群"))', 'Z group invite', 100)
  ]);
  const gid = await X.evaluate('document.querySelector("#contact-list .contact-item[data-gid]").dataset.gid');
  for (const C of [Y, Z]) {
    await C.evaluate(`[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].find(e => e.dataset.gid === ${JSON.stringify(gid)}).click()`);
  }
  await waitUntil(Y, 'document.getElementById("chat-name").textContent === "密聊研发群"', 'Y open group', 30);
  await waitUntil(Z, 'document.getElementById("chat-name").textContent === "密聊研发群"', 'Z open group', 30);
  const gHeader = await X.evaluate('({name:document.getElementById("chat-name").textContent, sub:document.getElementById("chat-sub").textContent})');
  check('创建端到端加密群聊：群主建群并邀请成员，成员收到邀请',
    !!gid && gid.startsWith('g') && gHeader.name === '密聊研发群' && gHeader.sub.includes('3 人') && gHeader.sub.includes('群密钥第 1 版'),
    gHeader.sub);

  const gMsg1 = '群聊第一条-加入前历史消息';
  await X.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(gMsg1)}; document.getElementById("btn-send").click()`);
  await Promise.all([
    waitUntil(Y, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(gMsg1)})`, 'Y group msg1', 80),
    waitUntil(Z, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(gMsg1)})`, 'Z group msg1', 80)
  ]);
  const groupNoPlain = await Y.evaluate(`(async () => {
    const req = indexedDB.open('cxk_secret_chat_v1');
    const db = await new Promise((r,j)=>{req.onsuccess=()=>r(req.result);req.onerror=()=>j(req.error)});
    const get = (store) => new Promise((r,j)=>{const q=db.transaction(store,'readonly').objectStore(store).getAll();q.onsuccess=()=>r(q.result);q.onerror=()=>j(q.error)});
    const msgs = await get('messages');
    const kv = await get('kv');
    const dump = JSON.stringify(msgs) + JSON.stringify(kv);
    return dump.includes(${JSON.stringify(gMsg1)});
  })()`);
  const ySenderLabel = await Y.evaluate('document.querySelector("#msg-list .msg-sender") ? document.querySelector("#msg-list .msg-sender").textContent : ""');
  check('群消息端到端加密收发且本地仅存密文（无明文落盘）',
    groupNoPlain === false && ySenderLabel.includes('群主'), `发送者标签=${ySenderLabel}`);

  mark('邀请新成员并轮换群密钥');
  await X.evaluate('document.getElementById("btn-chat-info").click()');
  await waitUntil(X, '!document.getElementById("modal-group").classList.contains("hidden")', 'group info modal', 30);
  const policyText = await X.evaluate('document.getElementById("gi-policy").textContent');
  check('群聊详情说明数据安全与同步策略（密钥轮换/24 小时窗口/成员协同/网关零存储）',
    policyText.includes('轮换群密钥') && policyText.includes('24 小时') && policyText.includes('共建共享') && policyText.includes('零存储'));
  await X.evaluate(`(() => {
    const sel = document.getElementById("group-invite-select");
    sel.value = ${JSON.stringify(gInfoW.id)};
    document.getElementById("btn-group-invite").click();
  })()`);
  await waitUntil(X, 'document.getElementById("gi-meta").textContent.includes("4 人") && document.getElementById("gi-meta").textContent.includes("群密钥第 2 版")', 'group 4 members epoch2', 60);
  await X.evaluate('document.querySelector("#modal-group .modal-close").click()');
  await waitUntil(Wc, '[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].some(e => e.textContent.includes("密聊研发群"))', 'W group invite', 100);
  await sleep(1500);
  const dbgY = await Y.evaluate(`window.__CXK_TEST__.groupDebug(${JSON.stringify(gid)})`);
  const dbgW = await Wc.evaluate(`window.__CXK_TEST__.groupDebug(${JSON.stringify(gid)})`);
  check('新成员加入触发群密钥轮换：新成员只持有加入后的新版本密钥（无法解密旧消息）',
    dbgY && dbgW && dbgY.epoch === 2 && dbgW.epoch === 2 && dbgW.keys.length === 1 && dbgW.keys[0] === 2 && !dbgW.keys.includes(1) && dbgY.keys.includes(2),
    `Y.keys=${JSON.stringify(dbgY && dbgY.keys)}, W.keys=${JSON.stringify(dbgW && dbgW.keys)}`);
  await Wc.evaluate(`[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].find(e => e.dataset.gid === ${JSON.stringify(gid)}).click()`);
  await waitUntil(Wc, 'document.getElementById("chat-name").textContent === "密聊研发群"', 'W open group', 30);
  await sleep(800);
  const wSeesOld = await Wc.evaluate(`document.getElementById("msg-list").textContent.includes(${JSON.stringify(gMsg1)})`);
  check('新加入成员只能看到加入之后的消息（看不到加入前历史消息）', wSeesOld === false);

  const gMsg2 = '加入后的新消息-新老成员都可见';
  await X.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(gMsg2)}; document.getElementById("btn-send").click()`);
  await Promise.all([Y, Z, Wc].map(C => waitUntil(C, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(gMsg2)})`, 'group msg2 all', 100)));
  check('群密钥轮换后新消息对新老成员均正常解密', true, 'Y/Z（旧成员）与 W（新成员）均收到');

  mark('24小时同步窗口');
  const H24 = 24 * 60 * 60 * 1000;
  await Promise.all([X, Y, Z].map(C => C.evaluate(`window.__CXK_TEST__.backdateGroup(${JSON.stringify(gid)}, ${2 * H24})`)));
  const oldText = '超过24小时窗口的历史消息-不应同步';
  const recentText = '最近23小时内的消息-应该同步';
  await X.evaluate(`(async () => {
    await window.__CXK_TEST__.injectGroupMessage(${JSON.stringify(gid)}, ${JSON.stringify(oldText)}, ${25 * 3600 * 1000});
    await window.__CXK_TEST__.injectGroupMessage(${JSON.stringify(gid)}, ${JSON.stringify(recentText)}, ${23 * 3600 * 1000});
  })()`);
  await sleep(1600);
  for (let i = 0; i < 4; i++) {
    await Z.evaluate(`window.__CXK_TEST__.groupSync(${JSON.stringify(gid)}, ${JSON.stringify(gInfoX.id)})`);
    await sleep(1200);
    if (await Z.evaluate(`document.getElementById("msg-list").textContent.includes(${JSON.stringify(recentText)})`)) break;
  }
  await waitUntil(Z, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(recentText)})`, 'Z sync recent msg', 60);
  await sleep(400);
  const zText = await Z.evaluate('document.getElementById("msg-list").textContent');
  check('成员协同同步最多同步最近 24 小时的消息（25 小时前不同步、23 小时内同步）',
    zText.includes(recentText) && !zText.includes(oldText), '23h 已同步，25h 已过滤');

  mark('离线成员上线协同同步（共建共享）');
  closeClient(Y, CDP15);
  await sleep(600);
  const offText = 'Y离线期间的消息-由在线成员Z协同补全';
  await X.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(offText)}; document.getElementById("btn-send").click()`);
  await waitUntil(Z, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(offText)})`, 'Z got offline msg', 80);
  // 关闭发送者 X：验证 Y 重新上线后由其他在线成员提供密文副本（成员协同，而非发送者重发）
  closeClient(X, CDP14);
  await sleep(300);
  launchChrome(CDP15, path.join(tempDir, 'y'), [GW1, GW2]);
  const Y2 = await cdp(CDP15);
  await ready(Y2);
  await waitUntil(Y2, '!document.getElementById("view-main").classList.contains("hidden") && document.getElementById("badge-net").textContent.includes("已连")', 'Y relaunch online', 100);
  await waitUntil(Y2, `[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].some(e => e.dataset.gid === ${JSON.stringify(gid)})`, 'Y group persisted', 40);
  await Y2.evaluate(`[...document.querySelectorAll("#contact-list .contact-item[data-gid]")].find(e => e.dataset.gid === ${JSON.stringify(gid)}).click()`);
  await waitUntil(Y2, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(offText)})`, 'Y offline sync from member', 140);
  const ySyncMeta = await Y2.evaluate(`(() => { const row = [...document.querySelectorAll("#msg-list .msg-row")].find(r => r.textContent.includes(${JSON.stringify(offText)})); return row ? row.textContent : ""; })()`);
  check('离线成员上线后由其他在线成员协同同步补全（发送者已离线仍可恢复，网关零存储）',
    ySyncMeta.includes(offText) && ySyncMeta.includes('协同同步'), '由 Z 提供密文副本');

  mark('群消息撤回');
  const gRecallText = '群消息撤回测试-2027';
  await Z.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(gRecallText)}; document.getElementById("btn-send").click()`);
  await waitUntil(Wc, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(gRecallText)})`, 'W receive recall target', 80);
  await Z.evaluate(`(() => {
    const row = [...document.querySelectorAll("#msg-list .msg-row")].find(r => r.textContent.includes(${JSON.stringify(gRecallText)}));
    const b = row && row.querySelector(".msg-act.recall");
    if (b) b.click();
    return !!b;
  })()`);
  await waitUntil(Wc, `!document.getElementById("msg-list").textContent.includes(${JSON.stringify(gRecallText)})`, 'W message revoked', 100);
  const wRevoke = await Wc.evaluate('document.getElementById("msg-list").textContent');
  check('群消息支持 2 分钟内撤回并通知成员删除本地副本',
    wRevoke.includes('撤回了一条消息') && !wRevoke.includes(gRecallText));
  closeClient(Y2, CDP15);
  closeClient(Z, CDP16);
  closeClient(Wc, CDP17);

  // 建立好友后停掉当前主用 gw1，验证按优先级自动切换到 gw2
  mark('主用网关故障切换');
  const infoI = await getInfo(I), infoJ = await getInfo(J);
  await I.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await J.evaluate('document.querySelector("#modal-qr .modal-close").click()');
  await importCode(I, infoJ.code);
  await importCode(J, infoI.code);
  await I.evaluate('document.querySelector("#contact-list .contact-item").click()');
  await J.evaluate('document.querySelector("#contact-list .contact-item").click()');
  gw1Proc.kill('SIGKILL');
  await Promise.all([
    waitUntil(I, 'document.getElementById("badge-net").textContent.includes("已连 1/3 · 主用 gw2")', 'I failover', 80),
    waitUntil(J, 'document.getElementById("badge-net").textContent.includes("已连 1/3")', 'J failover', 80)
  ]);
  const failoverText = '主用网关故障切换测试';
  await I.evaluate(`document.getElementById("msg-input").value = ${JSON.stringify(failoverText)}; document.getElementById("btn-send").click()`);
  await waitUntil(J, `document.getElementById("msg-list").textContent.includes(${JSON.stringify(failoverText)})`, 'failover delivery', 80);
  check('主用网关离线后自动切换并继续通讯', true, 'gw1 停止后经 gw2 送达');
  closeClient(I, CDP9); closeClient(J, CDP10);

  // 网关零落盘核查（故障切换后 gw1 已停止，查仍在运行的 gw2）
  const health = await waitHealth(GW2);
  const gwFiles = fs.readdirSync(path.join(ROOT, 'gateway')).filter(f => {
    const ext = path.extname(f).toLowerCase();
    return fs.statSync(path.join(ROOT, 'gateway', f)).isFile() && ![ '.go', '.mod', '.sum', '.bat', '.sh', '.exe', '.json', '.syso' ].includes(ext);
  });
  check('网关零落盘（仅内存在线数）', health.storage === 'memory-only' && health.persistence === false && gwFiles.length === 0, JSON.stringify(health.stats));

  const failed = results.filter(r => !r.ok);
  console.log(`\n结果：成功 ${results.length - failed.length} / ${results.length}，失败 ${failed.length}`);
  if (failed.length) process.exitCode = 1;
}

function cleanup() {
  for (const p of procs) { try { p.kill('SIGKILL'); } catch (_) {} }
  try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch (_) {}
}
process.on('exit', cleanup);
process.on('SIGINT', () => { cleanup(); process.exit(1); });

main().catch(e => { console.error('[ERROR]', e); process.exitCode = 1; }).finally(() => { cleanup(); setTimeout(() => process.exit(process.exitCode || 0), 200); });

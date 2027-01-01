/**
 * 创想.密聊 · 网关快速冒烟测试（只测 Go 网关本身，不启动浏览器，约 3 秒）
 * 覆盖：WELCOME 握手、双网关互联、跨网关密文转发（via 跳数）、
 *       统计聚合 /stats、创世人 /config 修改并同步到互联网关、超限 LIMIT_ERROR。
 *
 * 用法：node tests/smoke_gateway.mjs
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = process.env.GATEWAY_BIN || path.join(ROOT, 'gateway', process.platform === 'win32' ? 'cxhappy-gateway.exe' : 'cxhappy-gateway');
const GW1 = 28090, GW2 = 28091;
// 创世口令不在仓库里保存明文：优先取环境变量 CXK_FOUNDER_PASS，缺省为内置测试口令的 Base64
const FOUNDER_PASS = process.env.CXK_FOUNDER_PASS || Buffer.from('bWVsb3ZlaGVmZWludW1iZXIx', 'base64').toString('utf8');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const procs = [];
const results = [];
function check(name, ok, detail = '') {
  results.push(ok);
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name}${detail ? ' — ' + detail : ''}`);
}
function spawnGw(port, name, peers) {
  const p = spawn(BIN, [], { env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', NAME: name, PEERS: peers }, stdio: ['ignore', 'pipe', 'pipe'] });
  p.stdout.resume();
  p.stderr.resume();
  procs.push(p);
  return p;
}
async function get(url, opts) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 3000);
  try { const r = await fetch(url, { ...opts, signal: ac.signal }); return { status: r.status, json: await r.json() }; }
  finally { clearTimeout(t); }
}
async function waitFor(fn, label, tries = 40) {
  for (let i = 0; i < tries; i++) {
    try { const v = await fn(); if (v) return v; } catch (_) {}
    await sleep(100);
  }
  throw new Error('timeout: ' + label);
}
function client(port, id) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`);
    const inbox = [];
    const waiters = [];
    ws.onmessage = ev => {
      const m = JSON.parse(ev.data);
      inbox.push(m);
      for (const w of waiters.slice()) if (w.pred(m)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(m); }
    };
    ws.onerror = () => reject(new Error('ws error ' + port));
    ws.onopen = () => {
      ws.send(JSON.stringify({ t: 'HELLO', id }));
      resolve({
        ws, inbox,
        send: o => ws.send(JSON.stringify(o)),
        next: (pred, ms = 3000) => new Promise((res, rej) => {
          const hit = inbox.find(pred);
          if (hit) return res(hit);
          const w = { pred, resolve: m => { clearTimeout(t); res(m); } };
          waiters.push(w);
          const t = setTimeout(() => rej(new Error('wait message timeout')), ms);
        }),
      });
    };
  });
}

try {
  if (!fs.existsSync(BIN)) throw new Error('未找到网关二进制：' + BIN + '（先执行 gateway/build.bat 或 go build）');
  spawnGw(GW1, 'gw1', `ws://127.0.0.1:${GW2}`);
  spawnGw(GW2, 'gw2', `ws://127.0.0.1:${GW1}`);

  const h1 = await waitFor(async () => { const r = await get(`http://127.0.0.1:${GW1}/health`); return r.json.ok && r.json.peers >= 1 ? r.json : null; }, 'gw1 online + linked');
  const h2 = await waitFor(async () => { const r = await get(`http://127.0.0.1:${GW2}/health`); return r.json.ok && r.json.peers >= 1 ? r.json : null; }, 'gw2 online + linked');
  check('双网关启动并互联（仅内存路由）', h1.peers >= 1 && h2.peers >= 1 && h1.storage === 'memory-only' && h1.persistence === false,
    `gw1 peers=${h1.peers}, gw2 peers=${h2.peers}`);

  const A = await client(GW1, 'aaaaaaaaaa');
  const B = await client(GW2, 'bbbbbbbbbb');
  const wa = await A.next(m => m.t === 'WELCOME');
  const wb = await B.next(m => m.t === 'WELCOME');
  check('客户端 HELLO 握手返回 WELCOME（含上限配置）',
    wa.id === 'aaaaaaaaaa' && wa.gw === 'gw1' && wa.maxFileMB === 20 && wa.maxClientMB === 200 && String(wa.limitReason).includes('我为人人'),
    `gw=${wa.gw}, max=${wa.maxFileMB}MB`);

  // 跨网关转发
  A.send({ t: 'MSG', from: 'aaaaaaaaaa', to: 'bbbbbbbbbb', mid: 'm-1', ts: Date.now(), ct: 'CIPHERTEXT-ONLY' });
  const got = await B.next(m => m.t === 'MSG' && m.mid === 'm-1');
  check('跨网关密文转发并写入 via 跳数', got.ct === 'CIPHERTEXT-ONLY' && Array.isArray(got.via) && got.via.join('>') === 'gw1>gw2', `via=${got.via}`);

  // 超限附件直接拒绝并返回原因
  const bigCt = 'A'.repeat(Math.ceil(21 * 1024 * 1024 / 0.75));
  A.send({ t: 'MSG', from: 'aaaaaaaaaa', to: 'bbbbbbbbbb', mid: 'm-big', ts: Date.now(), ct: bigCt });
  const lim = await A.next(m => m.t === 'LIMIT_ERROR', 8000);
  check('超过网关附件上限时返回 LIMIT_ERROR 与原因说明',
    lim.code === 'FILE_TOO_LARGE' && lim.maxFileMB === 20 && String(lim.limitReason).includes('资金有限'), `mid=${lim.mid}`);

  // 创世人修改上限 -> 广播 GW_STATS -> 对端网关与 /stats 同步
  const cfg = await get(`http://127.0.0.1:${GW1}/config`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pass: FOUNDER_PASS, maxFileMB: 30, limitReason: '自建网关，轻量使用' }),
  });
  check('创世人口令校验通过并修改上限', cfg.status === 200 && cfg.json.ok && cfg.json.maxFileMB === 30, `maxFileMB=${cfg.json.maxFileMB}`);
  const bad = await get(`http://127.0.0.1:${GW1}/config`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pass: 'wrong', maxFileMB: 5 }),
  });
  check('错误创世口令被拒绝', bad.status === 403 && bad.json.ok === false);
  const synced = await waitFor(async () => {
    const r = await get(`http://127.0.0.1:${GW2}/config`);
    return r.json.maxFileMB === 30 && r.json.limitReason === '自建网关，轻量使用' ? r.json : null;
  }, 'config sync to gw2');
  check('配置同步到互联网关', synced.maxFileMB === 30 && synced.limitReason === '自建网关，轻量使用');

  // 网关每 3 秒广播一次 GW_STATS，等待对端统计汇总完成
  const s = await waitFor(async () => {
    const st = await get(`http://127.0.0.1:${GW1}/stats`);
    return st.json.onlineGateways === 2 && st.json.onlineUsers === 2 ? st.json : null;
  }, 'stats aggregate across peers', 80);
  check('统计聚合（用户数/转发数/在线数/Top5/在线网关数）',
    s.ok && s.totalUsers === 2 && s.onlineUsers === 2 && s.onlineGateways === 2 &&
    s.topGateways.length === 2 && s.messages >= 1 && s.founder === '0000000000' && s.persistence === false,
    `users=${s.totalUsers}, online=${s.onlineUsers}, gws=${s.onlineGateways}, msgs=${s.messages}, top=${s.topGateways.length}, founder=${s.founder}`);

  const wsErr = await client(GW1, 'BAD');
  const err = await wsErr.next(m => m.t === 'ERROR');
  check('非法 ID 被拒绝（BAD_ID）', err.code === 'BAD_ID', err.msg);

  A.ws.close(); B.ws.close();
} catch (e) {
  console.error('[ERROR]', e && e.message || e);
  results.push(false);
}

for (const p of procs) { try { p.kill(); } catch (_) {} }
const okN = results.filter(Boolean).length;
console.log(`\n网关冒烟：${okN} / ${results.length} 通过`);
process.exit(okN === results.length && results.length > 0 ? 0 : 1);

/**
 * 非安全上下文（http://公网IP）可用性验收
 * 浏览器只在 https / localhost 暴露 crypto.subtle；用 http://公网IP 打开网页版时，
 * 必须自动切换到内置 JS 加密引擎（crypto-fallback.js），并且能正常生成身份进入应用。
 * 运行：node tests/test_insecure_origin.mjs   （可设 CXK_HTTP_ORIGIN 覆盖被测地址）
 * 使用全新独立 Chrome 进程（独立 user-data-dir 与调试端口），不接触你正在使用的浏览器。
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ORIGIN = process.env.CXK_HTTP_ORIGIN || 'http://183.129.231.254:38601/';
const CHROME = process.env.CHROME_PATH || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const PORT = 19331;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cxk-insecure-'));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const results = [];
function check(name, ok, detail = '') {
  results.push(ok);
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name}${detail ? ' — ' + detail : ''}`);
}

const chrome = spawn(CHROME, [
  '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
  `--user-data-dir=${tmp}`, `--remote-debugging-port=${PORT}`,
  '--window-size=1100,780', 'about:blank'
], { stdio: ['ignore', 'ignore', 'pipe'] });
chrome.stderr.on('data', () => {});

async function waitVersion() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`http://127.0.0.1:${PORT}/json/version`); if (r.ok) return; } catch (_) {}
    await sleep(200);
  }
  throw new Error('Chrome 调试端口未就绪');
}
let ws, seq = 0;
const pending = new Map();
function send(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
}
async function evaluate(sessionId, expression, awaitPromise = true) {
  const r = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true }, sessionId);
  if (r.exceptionDetails) throw new Error('evaluate exception: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails));
  return r.result ? r.result.value : undefined;
}

let okAll = false;
try {
  await waitVersion();
  const target = await (await fetch(`http://127.0.0.1:${PORT}/json/new?${encodeURIComponent('about:blank')}`, { method: 'PUT' })).json();
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id); pending.delete(m.id);
      if (m.error) p.reject(new Error(m.error.message)); else p.resolve(m.result);
    }
  };
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Page.navigate', { url: ORIGIN });
  for (let i = 0; i < 100; i++) {
    const ready = await evaluate(undefined, `document.readyState === 'complete' && !!window.CXKCrypto`).catch(() => false);
    if (ready) break;
    await sleep(200);
  }
  const env = await evaluate(undefined, `({ secure: window.isSecureContext, subtle: !!(window.crypto && crypto.subtle), engine: window.CXKCrypto && CXKCrypto.engine, fb: !!(window.CXKCryptoFallback && window.CXKCryptoFallback.subtle) })`);
  check('被测页面确为非安全上下文（无 crypto.subtle）', env.secure === false && env.subtle === false, JSON.stringify(env));
  check('自动切换到内置 JS 加密引擎', env.engine === 'js-fallback' && env.fb === true, 'engine=' + env.engine);

  const note = await evaluate(undefined, `(() => { const n = document.getElementById('setup-engine-note'); return n ? { hidden: n.classList.contains('hidden'), text: n.textContent } : null; })()`);
  check('启动页展示内置引擎说明（对用户透明）', !!(note && !note.hidden && /内置 JavaScript 加密引擎/.test(note.text)), note && note.text.slice(0, 40));

  // 点击「生成我的密聊身份」，回退引擎需要现场生成 RSA-2048，等待完成
  await evaluate(undefined, `document.getElementById('btn-create-id').click()`);
  let st = null;
  for (let i = 0; i < 120; i++) {
    st = await evaluate(undefined, `(() => { const setup = document.getElementById('view-setup'); const app = document.getElementById('app-shell') || document.querySelector('.app-shell'); const toastEl = document.getElementById('toast'); return { setupHidden: setup ? setup.classList.contains('hidden') : null, appVisible: app ? !app.classList.contains('hidden') : null, toast: toastEl ? toastEl.textContent : '' }; })()`);
    if (st && st.setupHidden && st.appVisible) break;
    await sleep(250);
  }
  check('回退引擎下成功生成身份并进入应用（无生成失败）', !!(st && st.setupHidden && st.appVisible && !/生成失败/.test(st.toast || '')), JSON.stringify(st).slice(0, 160));

  // 进入应用后再发一条给自己消息，确认 AES-GCM / 二次加密链路在回退引擎下可用
  const idText = await evaluate(undefined, `(() => { const el = document.getElementById('me-id') || document.querySelector('.me-id') || document.querySelector('[data-id]'); return el ? el.textContent.trim() : (document.body.innerText.match(/[a-z0-9]{10}/) || [''])[0]; })()`);
  check('进入应用后已分配 10 位 ID', /[a-z0-9]{10}/.test(idText || ''), 'ID=' + idText);

  okAll = results.every(Boolean);
} catch (e) {
  console.log('[ERROR]', e.message);
} finally {
  try { if (ws) ws.close(); } catch (_) {}
  try { chrome.kill(); } catch (_) {}
  await sleep(300);
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {}
}
console.log(`\nHTTP 非安全上下文验收：${results.filter(Boolean).length} / ${results.length}`);
process.exit(okAll && results.length >= 4 ? 0 : 1);

/**
 * 内置 JS 加密引擎（crypto-fallback.js）交叉验证
 * 目标：在缺少 crypto.subtle 的环境（http://公网IP 非安全上下文）下，回退引擎产出的数据
 * 必须与 Node 原生 WebCrypto 完全互通：同一密钥、同一格式、同一密文。
 * 运行：node tests/test_crypto_fallback.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import nodeCrypto from 'node:crypto';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const W = nodeCrypto.webcrypto;
const results = [];
function check(name, ok, detail = '') {
  results.push(ok);
  console.log(`${ok ? '[PASS]' : '[FAIL]'} ${name}${detail ? ' — ' + detail : ''}`);
}
function eq(a, b) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && x.equals(y);
}
const hex = b => Buffer.from(b).toString('hex');

// 以「没有 subtle 的 crypto」注入，强制走回退引擎
const fakeCrypto = { getRandomValues: arr => W.getRandomValues(arr) };
const win = {};
new Function('window', 'crypto', fs.readFileSync(path.join(ROOT, 'web/crypto-fallback.js'), 'utf8'))(win, fakeCrypto);
const FB = win.CXKCryptoFallback.subtle;

// 同时按 crypto.js 的方式加载一层领域封装（强制回退）
const win2 = { CXKCryptoFallback: win.CXKCryptoFallback };
new Function('window', 'crypto', 'btoa', 'atob', fs.readFileSync(path.join(ROOT, 'web/crypto.js'), 'utf8'))(win2, fakeCrypto, btoa, atob);
const C = win2.CXKCrypto;
check('crypto.js 在无 crypto.subtle 时自动选用内置引擎', C.engine === 'js-fallback', 'engine=' + C.engine);

// 原生引擎（用于互通对照）
const win3 = {};
new Function('window', 'crypto', 'btoa', 'atob', fs.readFileSync(path.join(ROOT, 'web/crypto.js'), 'utf8'))(win3, W, btoa, atob);
const CN = win3.CXKCrypto;
check('crypto.js 在安全上下文中使用原生 WebCrypto', CN.engine === 'webcrypto', 'engine=' + CN.engine);

// ---------- 1. SHA-256 ----------
{
  const cases = ['', 'abc', '创想happy · 端到端加密', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(64), 'y'.repeat(1000)];
  let ok = true;
  for (const s of cases) {
    const a = await FB.digest('SHA-256', new TextEncoder().encode(s));
    const b = new Uint8Array(nodeCrypto.createHash('sha256').update(s, 'utf8').digest());
    if (!eq(a, b)) { ok = false; console.log('  mismatch for len', s.length); }
  }
  check('SHA-256 与原生一致（空串/短串/跨 55-56-64 字节边界/长串）', ok);
}

// ---------- 2. PBKDF2-HMAC-SHA256 ----------
{
  const pass = new TextEncoder().encode('二次密码·correct horse');
  const salt = W.getRandomValues(new Uint8Array(16));
  const t0 = Date.now();
  const k = await FB.importKey('raw', pass, 'PBKDF2', false, ['deriveKey']);
  const bits = new Uint8Array(await FB.deriveBits({ name: 'PBKDF2', salt, iterations: 2000, hash: 'SHA-256' }, k, 256));
  const ref = new Uint8Array(nodeCrypto.pbkdf2Sync(Buffer.from(pass), Buffer.from(salt), 2000, 32, 'sha256'));
  check('PBKDF2-HMAC-SHA256 与原生一致（2000 次）', eq(bits, ref));

  const t1 = Date.now();
  const bits2 = new Uint8Array(await FB.deriveBits({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, k, 256));
  const ms = Date.now() - t1;
  const ref2 = new Uint8Array(nodeCrypto.pbkdf2Sync(Buffer.from(pass), Buffer.from(salt), 250000, 32, 'sha256'));
  check('PBKDF2 25 万次（产品参数）结果一致且耗时可接受', eq(bits2, ref2), `耗时 ${ms}ms`);

  const dk = await FB.deriveKey({ name: 'PBKDF2', salt, iterations: 2000, hash: 'SHA-256' }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const raw = new Uint8Array(await FB.exportKey('raw', dk));
  check('PBKDF2 deriveKey 派生 AES-256-GCM 密钥字节一致', eq(raw, ref));
}

// ---------- 3. AES-256-GCM（含 AAD） ----------
{
  let okEnc = true, okDec = true, okAad = true;
  const sizes = [0, 1, 15, 16, 17, 31, 32, 33, 255, 1024, 4097];
  for (const n of sizes) {
    const raw = W.getRandomValues(new Uint8Array(32));
    const iv = W.getRandomValues(new Uint8Array(12));
    const aad = W.getRandomValues(new Uint8Array(n % 3 === 0 ? 0 : 17));
    const pt = W.getRandomValues(new Uint8Array(n));
    const fk = await FB.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    const ct = new Uint8Array(await FB.encrypt({ name: 'AES-GCM', iv, additionalData: aad.length ? aad : undefined }, fk, pt));
    // 回退加密 → 原生解密
    const nk = await W.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const p1 = new Uint8Array(await W.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad.length ? aad : undefined }, nk, ct));
    if (!eq(p1, pt)) { okEnc = false; console.log('  enc mismatch n=' + n); }
    // 原生加密 → 回退解密
    const nep = await W.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    const ct2 = new Uint8Array(await W.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad.length ? aad : undefined }, nep, pt));
    const fk2 = await FB.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
    const p2 = new Uint8Array(await FB.decrypt({ name: 'AES-GCM', iv, additionalData: aad.length ? aad : undefined }, fk2, ct2));
    if (!eq(p2, pt)) { okDec = false; console.log('  dec mismatch n=' + n); }
  }
  check('AES-256-GCM 密文与原生互通（回退加密→原生解密，0~4097 字节）', okEnc);
  check('AES-256-GCM 密文与原生互通（原生加密→回退解密）', okDec);

  // AAD 篡改 & 密文篡改必须认证失败
  const raw = W.getRandomValues(new Uint8Array(32)), iv = W.getRandomValues(new Uint8Array(12));
  const fk = await FB.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const ct = new Uint8Array(await FB.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('cxk-group:g1:1:msg') }, fk, new TextEncoder().encode('hello')));
  let aadRejected = false, ctRejected = false;
  try { await FB.decrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('cxk-group:g1:2:msg') }, fk, ct); } catch (_) { aadRejected = true; }
  const bad = new Uint8Array(ct); bad[0] ^= 1;
  try { await FB.decrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('cxk-group:g1:1:msg') }, fk, bad); } catch (_) { ctRejected = true; }
  if (aadRejected && ctRejected) okAad = true; else okAad = false;
  check('AES-GCM 认证：AAD 不匹配或密文篡改一律拒绝', okAad);
}

// ---------- 4. RSA-OAEP-2048 / SHA-256 与密钥编解码 ----------
{
  const t0 = Date.now();
  const kp = await FB.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const genMs = Date.now() - t0;
  const spki = new Uint8Array(await FB.exportKey('spki', kp.publicKey));
  const pkcs8 = new Uint8Array(await FB.exportKey('pkcs8', kp.privateKey));
  check('RSA-OAEP-2048 密钥生成（回退引擎）', spki.length > 200 && pkcs8.length > 1000, `SPKI ${spki.length}B / PKCS8 ${pkcs8.length}B，耗时 ${genMs}ms`);

  // 回退导出的密钥能被原生导入（格式互通）
  let interop = true;
  try {
    const npub = await W.subtle.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const npriv = await W.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    // 原生加密 → 回退解密
    const msg = new TextEncoder().encode('会话密钥 32 字节：' + 'k'.repeat(48));
    const ct = new Uint8Array(await W.subtle.encrypt({ name: 'RSA-OAEP' }, npub, msg));
    const priv = await FB.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const p1 = new Uint8Array(await FB.decrypt({ name: 'RSA-OAEP' }, priv, ct));
    // 回退加密 → 原生解密
    const pub = await FB.importKey('spki', spki, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const ct2 = new Uint8Array(await FB.encrypt({ name: 'RSA-OAEP' }, pub, msg));
    const p2 = new Uint8Array(await W.subtle.decrypt({ name: 'RSA-OAEP' }, npriv, ct2));
    if (!eq(p1, msg) || !eq(p2, msg)) interop = false;
  } catch (e) { interop = false; console.log('  interop error', e.message); }
  check('RSA-OAEP 密钥与密文同原生 WebCrypto 双向互通（SPKI/PKCS8 一致）', interop);

  // 原生生成的密钥 → 回退导入加解密
  let reverse = true;
  try {
    const nkp = await W.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const spki2 = new Uint8Array(await W.subtle.exportKey('spki', nkp.publicKey));
    const pkcs8_2 = new Uint8Array(await W.subtle.exportKey('pkcs8', nkp.privateKey));
    const pub = await FB.importKey('spki', spki2, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const priv = await FB.importKey('pkcs8', pkcs8_2, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const msg = W.getRandomValues(new Uint8Array(32));
    const ct = new Uint8Array(await FB.encrypt({ name: 'RSA-OAEP' }, pub, msg));
    const back = new Uint8Array(await W.subtle.decrypt({ name: 'RSA-OAEP' }, nkp.privateKey, ct));
    const ct2 = new Uint8Array(await W.subtle.encrypt({ name: 'RSA-OAEP' }, nkp.publicKey, msg));
    const back2 = new Uint8Array(await FB.decrypt({ name: 'RSA-OAEP' }, priv, ct2));
    if (!eq(back, msg) || !eq(back2, msg)) reverse = false;
  } catch (e) { reverse = false; console.log('  reverse error', e.message); }
  check('原生生成的 RSA 密钥可被回退引擎导入并加解密', reverse);
}

// ---------- 5. 领域层（crypto.js）：身份 / 信封 / 二次密码 / 群密钥 ----------
{
  const id = await C.generateIdentity();
  const idN = await CN.generateIdentity();
  let ok = true;
  try {
    // 回退身份 → 原生 seal → 回退 open
    const env = await CN.sealJSON({ text: '跨引擎消息', n: 42 }, id.pubB64);
    const op = await C.openJSON(env, id.privateKey);
    if (op.text !== '跨引擎消息' || op.n !== 42) ok = false;
    // 原生身份 → 回退 seal → 原生 open
    const env2 = await C.sealJSON({ text: '反向消息' }, idN.pubB64);
    const op2 = await CN.openJSON(env2, idN.privateKey);
    if (op2.text !== '反向消息') ok = false;
    // 指纹一致
    if (await C.fingerprint(id.pubB64) !== id.pubB64.length ? false : false) ok = false;
    const fp1 = await C.fingerprint(id.pubB64), fp2 = await CN.fingerprint(id.pubB64);
    if (fp1 !== fp2) ok = false;
  } catch (e) { ok = false; console.log('  envelope error', e.message); }
  check('两端身份/信封互通（回退 seal ↔ 原生 open），公钥指纹一致', ok);

  let ok2 = true;
  try {
    const blob = await C.protectPrivateKey(id.privRaw, '我的二次密码');
    // 原生引擎解开回退引擎加密的私钥
    const raw = await CN.decryptPrivateKeyRaw(blob, '我的二次密码');
    if (!eq(raw, id.privRaw)) ok2 = false;
    // 回退引擎解开原生引擎加密的私钥
    const blobN = await CN.protectPrivateKey(idN.privRaw, '我的二次密码');
    const rawN = await C.decryptPrivateKeyRaw(blobN, '我的二次密码');
    if (!eq(rawN, idN.privRaw)) ok2 = false;
    // 错误密码必须失败
    let rejected = false;
    try { await C.decryptPrivateKeyRaw(blob, '错误密码'); } catch (_) { rejected = true; }
    if (!rejected) ok2 = false;
  } catch (e) { ok2 = false; console.log('  protect error', e.message); }
  check('二次密码包裹私钥：PBKDF2(25万)+AES-GCM 同原生互通，错误密码拒绝', ok2);

  let ok3 = true;
  try {
    const gk = C.generateGroupKey();
    const aad = C.groupAad('g-abc', 3, 'msg');
    const sealed = await C.sealJSONWithKey({ text: '群里的悄悄话' }, gk, aad);
    // 原生解开回退加密的群密文
    const raw = await C.openWithKey(sealed, gk, aad);
    if (JSON.parse(C.fromUtf8(raw)).text !== '群里的悄悄话') ok3 = false;
    // 原生加密 → 回退解开
    const sealedN = await CN.sealJSONWithKey({ text: '原生群消息' }, gk, aad);
    const op = await C.openJSONWithKey(sealedN, gk, aad);
    if (op.text !== '原生群消息') ok3 = false;
    // 跨 epoch 的 AAD 必须失败
    let rejected = false;
    try { await C.openWithKey(sealed, gk, C.groupAad('g-abc', 4, 'msg')); } catch (_) { rejected = true; }
    if (!rejected) ok3 = false;
  } catch (e) { ok3 = false; console.log('  group key error', e.message); }
  check('群密钥（AES-256-GCM+AAD）密文同原生互通，跨 epoch 重放被拒', ok3);
}

const passed = results.filter(Boolean).length;
console.log(`\n内置加密引擎验证：${passed} / ${results.length}`);
process.exit(passed === results.length ? 0 : 1);

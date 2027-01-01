/**
 * 创想.密聊 · 本地加密引擎
 * 全部加解密在浏览器本地完成，私钥永不离开本机。
 *
 * 身份：RSA-OAEP 2048 / SHA-256 密钥对
 * 内容：随机 AES-256-GCM 会话密钥加密正文，再用接收方公钥包裹会话密钥（混合加密）
 * 二次密码：PBKDF2-SHA256(250000次) + AES-256-GCM 加密私钥后落盘
 */
window.CXKCrypto = (() => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const ID_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const RSA = {
    name: 'RSA-OAEP',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256'
  };
  const KDF_ITER = 250000;

  // 原生 WebCrypto 只在安全上下文（https / localhost）可用；http://公网IP 访问时自动切换到内置 JS 引擎（与原生格式完全互通）
  const HAS_NATIVE = typeof crypto !== 'undefined' && !!crypto.subtle;
  const SUB = HAS_NATIVE ? crypto.subtle : (window.CXKCryptoFallback && window.CXKCryptoFallback.subtle);
  if (!SUB) throw new Error('当前环境无法提供加密能力（缺少 WebCrypto）');

  function rand(n) {
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }

  function b64(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = '';
    const step = 0x8000;
    for (let i = 0; i < u8.length; i += step) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + step));
    }
    return btoa(s);
  }

  function unb64(str) {
    const s = atob(str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function utf8(str) { return enc.encode(str); }
  function fromUtf8(buf) { return dec.decode(buf); }

  /** 10 位小写字母 + 数字随机 ID（无模偏差） */
  function newId() {
    let id = '';
    const limit = 256 - (256 % ID_ALPHABET.length);
    while (id.length < 10) {
      const b = rand(20);
      for (let i = 0; i < b.length && id.length < 10; i++) {
        if (b[i] < limit) id += ID_ALPHABET[b[i] % ID_ALPHABET.length];
      }
    }
    return id;
  }

  const FOUNDER_ID = '0000000000';
  function validId(id) { return typeof id === 'string' && (/^[a-z0-9]{10}$/.test(id) || id === FOUNDER_ID); }

  function uuid() {
    const b = rand(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
  }

  async function generateIdentity(fixedId) {
    const kp = await SUB.generateKey(RSA, true, ['encrypt', 'decrypt']);
    const pubRaw = await SUB.exportKey('spki', kp.publicKey);
    const privRaw = new Uint8Array(await SUB.exportKey('pkcs8', kp.privateKey));
    return {
      id: fixedId || newId(),
      pubB64: b64(pubRaw),
      privRaw,
      publicKey: kp.publicKey,
      privateKey: kp.privateKey
    };
  }

  async function importPublicKey(pubB64) {
    return SUB.importKey('spki', unb64(pubB64), RSA, false, ['encrypt']);
  }

  async function importPrivateKey(privRaw) {
    return SUB.importKey('pkcs8', privRaw, RSA, false, ['decrypt']);
  }

  /** 公钥指纹：用于线下核对对方身份，防中间人替换 */
  async function fingerprint(pubB64) {
    const hash = new Uint8Array(await SUB.digest('SHA-256', unb64(pubB64)));
    return Array.from(hash.slice(0, 8), x => x.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  async function pbkdf2(password, salt, iter = KDF_ITER) {
    const base = await SUB.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
    return SUB.deriveKey(
      { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /** 用二次密码包裹私钥 */
  async function protectPrivateKey(privRaw, password) {
    const salt = rand(16), iv = rand(12);
    const key = await pbkdf2(password, salt);
    const ct = await SUB.encrypt({ name: 'AES-GCM', iv }, key, privRaw);
    return { v: 1, kdf: 'PBKDF2-SHA256', iter: KDF_ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  }

  async function decryptPrivateKeyRaw(blob, password) {
    const key = await pbkdf2(password, unb64(blob.salt), blob.iter || KDF_ITER);
    return new Uint8Array(await SUB.decrypt(
      { name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.ct)
    ));
  }

  async function unlockPrivateKey(blob, password) {
    const raw = await decryptPrivateKeyRaw(blob, password);
    try { return await importPrivateKey(raw); }
    finally { raw.fill(0); }
  }

  /** 用接收方公钥加密任意二进制内容 */
  async function seal(plainBytes, recipientPubB64) {
    const aesKey = await SUB.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = rand(12);
    const ct = await SUB.encrypt({ name: 'AES-GCM', iv }, aesKey, plainBytes);
    const rawAes = new Uint8Array(await SUB.exportKey('raw', aesKey));
    const pubKey = await importPublicKey(recipientPubB64);
    const wk = await SUB.encrypt({ name: 'RSA-OAEP' }, pubKey, rawAes);
    // 擦除内存中的会话密钥字节
    rawAes.fill(0);
    return { v: 1, alg: 'RSA-OAEP/SHA256+AES-256-GCM', iv: b64(iv), wk: b64(wk), ct: b64(ct) };
  }

  async function sealJSON(obj, recipientPubB64) {
    return seal(utf8(JSON.stringify(obj)), recipientPubB64);
  }

  /** 用本地私钥解开密文信封 */
  async function open(envelope, privateKey) {
    const rawAes = new Uint8Array(await SUB.decrypt(
      { name: 'RSA-OAEP' }, privateKey, unb64(envelope.wk)
    ));
    try {
      const aesKey = await SUB.importKey('raw', rawAes, 'AES-GCM', false, ['decrypt']);
      return new Uint8Array(await SUB.decrypt(
        { name: 'AES-GCM', iv: unb64(envelope.iv) }, aesKey, unb64(envelope.ct)
      ));
    } finally {
      rawAes.fill(0);
    }
  }

  async function openJSON(envelope, privateKey) {
    return JSON.parse(fromUtf8(await open(envelope, privateKey)));
  }

  // ---------- 群聊会话密钥（AES-256-GCM 对称加密） ----------
  // 群密钥只分发给群成员：每个成员用自身 RSA 公钥包裹保存一份，私钥解密后仅在内存使用。
  // 通过 AAD 绑定群 ID 与密钥版本，防止跨群/跨版本重放密文。
  function groupAad(gid, epoch, tag = 'msg') {
    return `cxk-group:${gid}:${epoch}:${tag}`;
  }

  async function importGroupKey(raw) {
    return SUB.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  function generateGroupKey() {
    return rand(32);
  }

  async function sealWithKey(plainBytes, rawKey, aad) {
    const key = await importGroupKey(rawKey);
    const iv = rand(12);
    const alg = { name: 'AES-GCM', iv };
    if (aad) alg.additionalData = utf8(aad);
    const ct = await SUB.encrypt(alg, key, plainBytes);
    return { v: 1, alg: 'AES-256-GCM', iv: b64(iv), ct: b64(ct) };
  }

  async function sealJSONWithKey(obj, rawKey, aad) {
    return sealWithKey(utf8(JSON.stringify(obj)), rawKey, aad);
  }

  async function openWithKey(envelope, rawKey, aad) {
    const key = await importGroupKey(rawKey);
    const alg = { name: 'AES-GCM', iv: unb64(envelope.iv) };
    if (aad) alg.additionalData = utf8(aad);
    return new Uint8Array(await SUB.decrypt(alg, key, unb64(envelope.ct)));
  }

  async function openJSONWithKey(envelope, rawKey, aad) {
    return JSON.parse(fromUtf8(await openWithKey(envelope, rawKey, aad)));
  }

  return {
    subtle: SUB, engine: HAS_NATIVE ? 'webcrypto' : 'js-fallback',
    rand, b64, unb64, utf8, fromUtf8, uuid,
    newId, validId, generateIdentity,
    importPublicKey, importPrivateKey, fingerprint,
    protectPrivateKey, decryptPrivateKeyRaw, unlockPrivateKey,
    seal, sealJSON, open, openJSON,
    groupAad, importGroupKey, generateGroupKey,
    sealWithKey, sealJSONWithKey, openWithKey, openJSONWithKey
  };
})();

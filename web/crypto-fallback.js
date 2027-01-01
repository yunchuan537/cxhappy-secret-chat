/**
 * 创想happy · 内置加密引擎（JavaScript 回退实现）
 *
 * 什么时候用：浏览器只在「安全上下文」（https:// 或 localhost）里暴露 crypto.subtle。
 * 如果有人用 http://公网IP 访问网页版，crypto.subtle 会是 undefined —— 这时自动换成本文件。
 *
 * 做了什么：按标准原语重新实现 crypto.subtle 的同一套接口与同一套数据格式
 *   - SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256
 *   - AES-256-GCM（含 AAD、GHASH、GCTR，tag 128 位）
 *   - RSA-OAEP-2048 / SHA-256（MGF1-SHA256，SPKI / PKCS8 DER 编码与 WebCrypto 完全一致）
 * 因此回退引擎加密的密文能被原生 WebCrypto 解开，反之亦然：同一账号在 http 与 https / App 之间互通，
 * 不需要迁移任何数据。算法只用标准常量与公开的 FIPS/RFC 定义，不引入任何第三方库。
 */
window.CXKCryptoFallback = (() => {
  'use strict';
  const HAS_RAND = typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function';
  function rand(n) {
    if (!HAS_RAND) throw new Error('当前环境缺少安全随机数源（crypto.getRandomValues）');
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }
  function toU8(x) {
    if (x instanceof Uint8Array) return x;
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (Array.isArray(x)) return Uint8Array.from(x);
    throw new TypeError('不支持的二进制数据');
  }
  function cat(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  // ---------------- SHA-256 ----------------
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const H256 = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const W256 = new Uint32Array(64); // 压缩函数工作区（单线程同步调用，无并发）

  function compress(st, blk, off) {
    const w = W256;
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    st[0] = (st[0] + a) | 0; st[1] = (st[1] + b) | 0; st[2] = (st[2] + c) | 0; st[3] = (st[3] + d) | 0;
    st[4] = (st[4] + e) | 0; st[5] = (st[5] + f) | 0; st[6] = (st[6] + g) | 0; st[7] = (st[7] + h) | 0;
  }
  function writeLen64(b, off, byteLen) {
    const bits = byteLen * 8;
    const hi = Math.floor(bits / 4294967296), lo = bits % 4294967296;
    b[off] = (hi >>> 24) & 255; b[off + 1] = (hi >>> 16) & 255; b[off + 2] = (hi >>> 8) & 255; b[off + 3] = hi & 255;
    b[off + 4] = (lo >>> 24) & 255; b[off + 5] = (lo >>> 16) & 255; b[off + 6] = (lo >>> 8) & 255; b[off + 7] = lo & 255;
  }
  function sha256(msg) {
    msg = toU8(msg);
    const st = new Uint32Array(H256);
    const n = msg.length;
    let off = 0;
    for (; off + 64 <= n; off += 64) compress(st, msg, off);
    const rem = n - off;
    const tail = new Uint8Array(rem < 56 ? 64 : 128);
    tail.set(msg.subarray(off), 0);
    tail[rem] = 0x80;
    writeLen64(tail, tail.length - 8, n);
    compress(st, tail, 0);
    if (tail.length === 128) compress(st, tail, 64);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (st[i] >>> 24) & 255; out[i * 4 + 1] = (st[i] >>> 16) & 255;
      out[i * 4 + 2] = (st[i] >>> 8) & 255; out[i * 4 + 3] = st[i] & 255;
    }
    return out;
  }

  // ---------------- HMAC-SHA256 / PBKDF2 ----------------
  function hmacInit(keyBytes) {
    let key = keyBytes.length > 64 ? sha256(keyBytes) : keyBytes;
    const ipad = new Uint8Array(64), opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const k = i < key.length ? key[i] : 0;
      ipad[i] = k ^ 0x36; opad[i] = k ^ 0x5c;
    }
    const ist = new Uint32Array(H256), ost = new Uint32Array(H256);
    compress(ist, ipad, 0);
    compress(ost, opad, 0);
    return { ist, ost };
  }
  /** 通用 HMAC（任意长度消息，仅用于 PBKDF2 首块/少量调用） */
  function hmac(keyBytes, msg) {
    const { ist, ost } = hmacInit(keyBytes);
    const st = new Uint32Array(ist);
    let off = 0;
    for (; off + 64 <= msg.length; off += 64) compress(st, msg, off);
    const rem = msg.length - off;
    const tail = new Uint8Array(rem < 56 ? 64 : 128);
    tail.set(msg.subarray(off), 0);
    tail[rem] = 0x80;
    writeLen64(tail, tail.length - 8, 64 + msg.length);
    compress(st, tail, 0);
    if (tail.length === 128) compress(st, tail, 64);
    const blk = new Uint8Array(64);
    for (let i = 0; i < 8; i++) {
      blk[i * 4] = (st[i] >>> 24) & 255; blk[i * 4 + 1] = (st[i] >>> 16) & 255;
      blk[i * 4 + 2] = (st[i] >>> 8) & 255; blk[i * 4 + 3] = st[i] & 255;
    }
    blk[32] = 0x80; writeLen64(blk, 56, 96);
    const so = new Uint32Array(ost);
    compress(so, blk, 0);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (so[i] >>> 24) & 255; out[i * 4 + 1] = (so[i] >>> 16) & 255;
      out[i * 4 + 2] = (so[i] >>> 8) & 255; out[i * 4 + 3] = so[i] & 255;
    }
    return out;
  }
  function pbkdf2(password, salt, iterations, dkLen) {
    password = toU8(password); salt = toU8(salt);
    const base = hmacInit(password);
    const ist = base.ist, ost = base.ost;
    const out = new Uint8Array(dkLen);
    const blocks = Math.ceil(dkLen / 32);
    const inBlk = new Uint8Array(64);   // 32 字节消息的补位块（总长 96 字节 = 768 位）
    const outBlk = new Uint8Array(64);
    const st = new Uint32Array(8);
    const u = new Uint8Array(32), t = new Uint8Array(32);
    for (let bi = 1; bi <= blocks; bi++) {
      const msg = new Uint8Array(salt.length + 4);
      msg.set(salt, 0);
      msg[salt.length] = (bi >>> 24) & 255; msg[salt.length + 1] = (bi >>> 16) & 255;
      msg[salt.length + 2] = (bi >>> 8) & 255; msg[salt.length + 3] = bi & 255;
      u.set(hmac(password, msg));
      t.set(u);
      for (let i = 1; i < iterations; i++) {
        // 内层：ist + u（32 字节）
        inBlk.fill(0); inBlk.set(u, 0); inBlk[32] = 0x80; inBlk[62] = 0x03; inBlk[63] = 0;
        st.set(ist); compress(st, inBlk, 0);
        // 外层：ost + 摘要（32 字节）
        outBlk.fill(0);
        for (let k = 0; k < 8; k++) {
          const v = st[k], j = k * 4;
          outBlk[j] = (v >>> 24) & 255; outBlk[j + 1] = (v >>> 16) & 255;
          outBlk[j + 2] = (v >>> 8) & 255; outBlk[j + 3] = v & 255;
        }
        outBlk[32] = 0x80; outBlk[62] = 0x03; outBlk[63] = 0;
        st.set(ost); compress(st, outBlk, 0);
        for (let k = 0; k < 8; k++) {
          const v = st[k], j = k * 4;
          u[j] = (v >>> 24) & 255; u[j + 1] = (v >>> 16) & 255; u[j + 2] = (v >>> 8) & 255; u[j + 3] = v & 255;
          t[j] ^= u[j]; t[j + 1] ^= u[j + 1]; t[j + 2] ^= u[j + 2]; t[j + 3] ^= u[j + 3];
        }
      }
      const need = Math.min(32, dkLen - (bi - 1) * 32);
      out.set(t.subarray(0, need), (bi - 1) * 32);
    }
    return out;
  }

  // ---------------- AES-256（仅加密方向，GCM 的解密也用加密） ----------------
  // S 盒：GF(2^8) 乘法逆元（模多项式 0x11b）+ 仿射变换（FIPS-197 §5.1.1）
  const SBOX = new Uint8Array(256);
  (() => {
    const gfMul = (a, b) => {
      let p = 0;
      for (let i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        const hi = a & 0x80;
        a = (a << 1) & 0xff;
        if (hi) a ^= 0x1b;
        b >>= 1;
      }
      return p;
    };
    const rotl = (v, n) => ((v << n) | (v >> (8 - n))) & 0xff;
    SBOX[0] = 0x63;
    for (let x = 1; x < 256; x++) {
      let inv = 0;
      for (let y = 1; y < 256; y++) { if (gfMul(x, y) === 1) { inv = y; break; } }
      SBOX[x] = (inv ^ rotl(inv, 1) ^ rotl(inv, 2) ^ rotl(inv, 3) ^ rotl(inv, 4) ^ 0x63) & 0xff;
    }
  })();
  const XT = new Uint8Array(256);
  for (let i = 0; i < 256; i++) XT[i] = ((i << 1) ^ ((i & 0x80) ? 0x1b : 0)) & 0xff;

  function aesExpand(key) {
    const w = new Uint32Array(60);
    for (let i = 0; i < 8; i++) w[i] = (key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3];
    let rcon = 1;
    for (let i = 8; i < 60; i++) {
      let t = w[i - 1];
      if (i % 8 === 0) {
        t = ((SBOX[(t >>> 16) & 255] << 24) | (SBOX[(t >>> 8) & 255] << 16) | (SBOX[t & 255] << 8) | SBOX[(t >>> 24) & 255]) ^ (rcon << 24);
        rcon = ((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0)) & 0xff;
      } else if (i % 8 === 4) {
        t = (SBOX[(t >>> 24) & 255] << 24) | (SBOX[(t >>> 16) & 255] << 16) | (SBOX[(t >>> 8) & 255] << 8) | SBOX[t & 255];
      }
      w[i] = w[i - 8] ^ t;
    }
    return w;
  }
  const S16 = new Uint8Array(16);
  function aesBlock(w, inp, inOff, out, outOff) {
    const s = S16, t = new Uint8Array(16);
    for (let i = 0; i < 16; i++) s[i] = inp[inOff + i] ^ ((w[i >> 2] >>> (24 - (i & 3) * 8)) & 255);
    for (let r = 1; r <= 14; r++) {
      for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) t[4 * c + row] = SBOX[s[4 * ((c + row) & 3) + row]];
      if (r < 14) {
        for (let c = 0; c < 4; c++) {
          const a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
          const x = a0 ^ a1 ^ a2 ^ a3;
          s[4 * c] = a0 ^ x ^ XT[a0 ^ a1];
          s[4 * c + 1] = a1 ^ x ^ XT[a1 ^ a2];
          s[4 * c + 2] = a2 ^ x ^ XT[a2 ^ a3];
          s[4 * c + 3] = a3 ^ x ^ XT[a3 ^ a0];
        }
      } else {
        s.set(t);
      }
      for (let i = 0; i < 16; i++) s[i] ^= (w[4 * r + (i >> 2)] >>> (24 - (i & 3) * 8)) & 255;
    }
    for (let i = 0; i < 16; i++) out[outOff + i] = s[i];
  }

  // ---------------- GHASH（GF(2^128)，8 位查表 + 逐字节 xtime） ----------------
  const R128 = 0xE1000000000000000000000000000000n;
  const RED = new Array(256);
  for (let l = 0; l < 256; l++) {
    let v = BigInt(l);
    for (let s = 0; s < 8; s++) { const b = v & 1n; v >>= 1n; if (b) v ^= R128; }
    RED[l] = v;
  }
  function bytesToBigBE(bytes, off = 0, len = bytes.length - off) {
    let v = 0n;
    for (let i = 0; i < len; i++) v = (v << 8n) | BigInt(bytes[off + i]);
    return v;
  }
  function bigToBytesBE(v, len) {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
    return out;
  }
  function ghashTable(H) {
    const pow = new Array(8);
    let v = H;
    for (let j = 0; j < 8; j++) { pow[j] = v; v = (v >> 1n) ^ ((v & 1n) ? R128 : 0n); }
    const T = new Array(256);
    T[0] = 0n;
    for (let b = 1; b < 256; b++) {
      let x = 0n;
      for (let j = 0; j < 8; j++) if (b & (0x80 >> j)) x ^= pow[j];
      T[b] = x;
    }
    return T;
  }
  function gmul(x, T) {
    let acc = 0n;
    for (let k = 0; k < 16; k++) { // 从最低字节（加权 xtime^120）到最高字节（权重 0）逐字节 Horner
      acc = (acc >> 8n) ^ RED[Number(acc & 0xffn)];
      acc ^= T[Number((x >> BigInt(8 * k)) & 0xffn)];
    }
    return acc;
  }
  function ghashPadded(y, T, bytes) {
    const n = bytes.length, full = n & ~15;
    for (let p = 0; p < full; p += 16) y = gmul(y ^ bytesToBigBE(bytes, p, 16), T);
    if (n > full) {
      const blk = new Uint8Array(16);
      blk.set(bytes.subarray(full));
      y = gmul(y ^ bytesToBigBE(blk, 0, 16), T);
    }
    return y;
  }
  function inc32(cb) {
    let c = (((cb[12] << 24) | (cb[13] << 16) | (cb[14] << 8) | cb[15]) + 1) >>> 0;
    cb[12] = (c >>> 24) & 255; cb[13] = (c >>> 16) & 255; cb[14] = (c >>> 8) & 255; cb[15] = c & 255;
  }
  function gctr(w, icb, inp, out) {
    const cb = new Uint8Array(icb), ks = new Uint8Array(16);
    let p = 0;
    while (p < inp.length) {
      aesBlock(w, cb, 0, ks, 0);
      const n = Math.min(16, inp.length - p);
      for (let i = 0; i < n; i++) out[p + i] = inp[p + i] ^ ks[i];
      inc32(cb);
      p += 16;
    }
  }
  function gcmEncrypt(keyBytes, iv, aad, pt) {
    if (iv.length !== 12) throw new Error('AES-GCM 仅支持 12 字节 IV');
    const w = aesExpand(keyBytes);
    const zero = new Uint8Array(16);
    const hb = new Uint8Array(16); aesBlock(w, zero, 0, hb, 0);
    const T = ghashTable(bytesToBigBE(hb, 0, 16));
    const J0 = new Uint8Array(16); J0.set(iv, 0); J0[15] = 1;
    const J = new Uint8Array(J0); inc32(J);
    const ct = new Uint8Array(pt.length);
    gctr(w, J, pt, ct);
    let y = 0n;
    y = ghashPadded(y, T, aad);
    y = ghashPadded(y, T, ct);
    const lb = new Uint8Array(16);
    writeLen64(lb, 0, aad.length); writeLen64(lb, 8, pt.length);
    y = gmul(y ^ bytesToBigBE(lb, 0, 16), T);
    const s = bigToBytesBE(y, 16);
    const ej0 = new Uint8Array(16); aesBlock(w, J0, 0, ej0, 0);
    const out = new Uint8Array(pt.length + 16);
    out.set(ct, 0);
    for (let i = 0; i < 16; i++) out[pt.length + i] = ej0[i] ^ s[i];
    return out;
  }
  function gcmDecrypt(keyBytes, iv, aad, data) {
    if (iv.length !== 12) throw new Error('AES-GCM 仅支持 12 字节 IV');
    if (data.length < 16) throw new Error('AES-GCM 密文过短');
    const clen = data.length - 16;
    const ct = data.subarray(0, clen), tag = data.subarray(clen);
    const w = aesExpand(keyBytes);
    const zero = new Uint8Array(16);
    const hb = new Uint8Array(16); aesBlock(w, zero, 0, hb, 0);
    const T = ghashTable(bytesToBigBE(hb, 0, 16));
    const J0 = new Uint8Array(16); J0.set(iv, 0); J0[15] = 1;
    let y = 0n;
    y = ghashPadded(y, T, aad);
    y = ghashPadded(y, T, ct);
    const lb = new Uint8Array(16);
    writeLen64(lb, 0, aad.length); writeLen64(lb, 8, clen);
    y = gmul(y ^ bytesToBigBE(lb, 0, 16), T);
    const s = bigToBytesBE(y, 16);
    const ej0 = new Uint8Array(16); aesBlock(w, J0, 0, ej0, 0);
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= (ej0[i] ^ s[i]) ^ tag[i];
    if (diff !== 0) throw new Error('AES-GCM 认证失败：密文或附加数据被篡改');
    const J = new Uint8Array(J0); inc32(J);
    const pt = new Uint8Array(clen);
    gctr(w, J, ct, pt);
    return pt;
  }

  // ---------------- BigInt 数论（RSA 用） ----------------
  function modPow(b, e, m) {
    let r = 1n; b %= m;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return r;
  }
  function modInv(a, m) {
    let oldR = ((a % m) + m) % m, r = m;
    let oldS = 1n, s = 0n;
    while (r !== 0n) {
      const q = oldR / r;
      [oldR, r] = [r, oldR - q * r];
      [oldS, s] = [s, oldS - q * s];
    }
    if (oldR !== 1n) throw new Error('模逆不存在');
    return ((oldS % m) + m) % m;
  }
  const SMALL_PRIMES = (() => {
    const limit = 3000, sieve = new Uint8Array(limit + 1), out = [];
    for (let i = 2; i <= limit; i++) {
      if (!sieve[i]) { out.push(BigInt(i)); for (let j = i * i; j <= limit; j += i) sieve[j] = 1; }
    }
    return out;
  })();
  function isProbablePrime(n, rounds) {
    if (n < 2n) return false;
    for (const p of SMALL_PRIMES) { if (n === p) return true; if (n % p === 0n) return false; }
    let d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    for (let i = 0; i < rounds; i++) {
      let a;
      if (i < SMALL_PRIMES.length) a = SMALL_PRIMES[(i * 37) % SMALL_PRIMES.length];
      else { a = bytesToBigBE(rand(16)) % (n - 3n) + 2n; }
      let x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      let ok = false;
      for (let j = 1; j < s; j++) {
        x = (x * x) % n;
        if (x === n - 1n) { ok = true; break; }
      }
      if (!ok) return false;
    }
    return true;
  }
  const tick = () => new Promise(r => setTimeout(r, 0));
  async function randomPrime(bits) {
    const bytes = bits / 8;
    for (let attempt = 0; ; attempt++) {
      const b = rand(bytes);
      b[0] |= 0xc0;          // 最高两位置 1：保证 p*q 恰好是 2048 位
      b[bytes - 1] |= 1;     // 奇数
      const cand = bytesToBigBE(b, 0, bytes);
      let divisible = false;
      for (const p of SMALL_PRIMES) { if (cand % p === 0n) { divisible = true; break; } }
      if (!divisible && isProbablePrime(cand, 12)) return cand;
      if (attempt % 4 === 3) await tick(); // 让出主线程，避免长时间卡住界面
    }
  }

  // ---------------- DER（SPKI / PKCS8） ----------------
  const DER_OID_RSA = Uint8Array.of(0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01);
  const DER_NULL = Uint8Array.of(0x05, 0x00);
  function derLen(n) {
    if (n < 0x80) return Uint8Array.of(n);
    const bs = [];
    let x = n;
    while (x > 0) { bs.unshift(x & 255); x = Math.floor(x / 256); }
    return Uint8Array.of(0x80 | bs.length, ...bs);
  }
  function tlv(tag, content) {
    const len = derLen(content.length);
    const out = new Uint8Array(1 + len.length + content.length);
    out[0] = tag; out.set(len, 1); out.set(content, 1 + len.length);
    return out;
  }
  function bigToMinBytes(v) {
    if (v === 0n) return Uint8Array.of(0);
    const bs = [];
    while (v > 0n) { bs.unshift(Number(v & 0xffn)); v >>= 8n; }
    return Uint8Array.from(bs);
  }
  function derInt(v) {
    let b = bigToMinBytes(v);
    if (b[0] & 0x80) { const t = new Uint8Array(b.length + 1); t.set(b, 1); b = t; }
    return tlv(0x02, b);
  }
  function derParse(bytes, pos) {
    const tag = bytes[pos];
    let len = bytes[pos + 1], hdr = 2;
    if (len & 0x80) {
      const n = len & 0x7f; len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 2 + i];
      hdr += n;
    }
    return { tag, start: pos + hdr, len, end: pos + hdr + len };
  }
  function encodeSpki(n, e) {
    const alg = tlv(0x30, cat([DER_OID_RSA, DER_NULL]));
    const rsaPub = tlv(0x30, cat([derInt(n), derInt(e)]));
    const bitStr = tlv(0x03, cat([Uint8Array.of(0), rsaPub]));
    return tlv(0x30, cat([alg, bitStr]));
  }
  function encodePkcs8(k) {
    const alg = tlv(0x30, cat([DER_OID_RSA, DER_NULL]));
    const rsaPriv = tlv(0x30, cat([
      derInt(0n), derInt(k.n), derInt(k.e), derInt(k.d), derInt(k.p), derInt(k.q),
      derInt(k.dP), derInt(k.dQ), derInt(k.qInv)
    ]));
    return tlv(0x30, cat([derInt(0n), alg, tlv(0x04, rsaPriv)]));
  }
  function decodeSpki(bytes) {
    const outer = derParse(bytes, 0);
    const alg = derParse(bytes, outer.start);
    const bit = derParse(bytes, alg.end);
    // bit.start 是未使用位数那个字节
    const seq = derParse(bytes, bit.start + 1);
    const i1 = derParse(bytes, seq.start);
    const i2 = derParse(bytes, i1.end);
    return { n: bytesToBigBE(bytes, i1.start, i1.len), e: bytesToBigBE(bytes, i2.start, i2.len) };
  }
  function decodePkcs8(bytes) {
    const outer = derParse(bytes, 0);
    const ver = derParse(bytes, outer.start);
    const alg = derParse(bytes, ver.end);
    const oct = derParse(bytes, alg.end);
    const seq = derParse(bytes, oct.start);
    const vals = [];
    let p = seq.start;
    for (let i = 0; i < 9; i++) { const t = derParse(bytes, p); vals.push(bytesToBigBE(bytes, t.start, t.len)); p = t.end; }
    return { n: vals[1], e: vals[2], d: vals[3], p: vals[4], q: vals[5], dP: vals[6], dQ: vals[7], qInv: vals[8] };
  }

  // ---------------- RSA-OAEP（SHA-256 / MGF1-SHA256） ----------------
  function mgf1(seed, len) {
    const out = new Uint8Array(len);
    let off = 0, counter = 0;
    while (off < len) {
      const msg = new Uint8Array(seed.length + 4);
      msg.set(seed, 0);
      msg[seed.length] = (counter >>> 24) & 255; msg[seed.length + 1] = (counter >>> 16) & 255;
      msg[seed.length + 2] = (counter >>> 8) & 255; msg[seed.length + 3] = counter & 255;
      const h = sha256(msg);
      const n = Math.min(32, len - off);
      out.set(h.subarray(0, n), off);
      off += 32; counter++;
    }
    return out;
  }
  function rsaPrivOp(c, k) {
    const m1 = modPow(c % k.p, k.dP, k.p);
    const m2 = modPow(c % k.q, k.dQ, k.q);
    const h = (k.qInv * ((m1 - m2) % k.p + k.p)) % k.p;
    return m2 + h * k.q;
  }
  function oaepEncrypt(pub, msg) {
    const k = Math.ceil(bitLen(pub.n) / 8);
    const hLen = 32;
    if (msg.length > k - 2 * hLen - 2) throw new Error('RSA-OAEP 明文过长');
    const lHash = sha256(new Uint8Array(0));
    const db = new Uint8Array(k - hLen - 1);
    db.set(lHash, 0);
    db[db.length - msg.length - 1] = 0x01;
    db.set(msg, db.length - msg.length);
    const seed = rand(hLen);
    const dbMask = mgf1(seed, db.length);
    for (let i = 0; i < db.length; i++) db[i] ^= dbMask[i];
    const seedMask = mgf1(db, hLen);
    for (let i = 0; i < hLen; i++) seed[i] ^= seedMask[i];
    const em = cat([Uint8Array.of(0), seed, db]);
    const c = modPow(bytesToBigBE(em, 0, em.length), pub.e, pub.n);
    return bigToBytesBE(c, k);
  }
  function oaepDecrypt(priv, ct) {
    const k = Math.ceil(bitLen(priv.n) / 8);
    const hLen = 32;
    if (ct.length !== k) throw new Error('RSA 密文长度不正确');
    const c = bytesToBigBE(ct, 0, k);
    if (c >= priv.n) throw new Error('RSA 密文越界');
    const em = bigToBytesBE(rsaPrivOp(c, priv), k);
    if (em[0] !== 0) throw new Error('RSA 解密失败');
    const maskedSeed = em.subarray(1, 1 + hLen);
    const maskedDb = em.subarray(1 + hLen);
    const seedMask = mgf1(maskedDb, hLen);
    const seed = new Uint8Array(hLen);
    for (let i = 0; i < hLen; i++) seed[i] = maskedSeed[i] ^ seedMask[i];
    const dbMask = mgf1(seed, maskedDb.length);
    const db = new Uint8Array(maskedDb.length);
    for (let i = 0; i < db.length; i++) db[i] = maskedDb[i] ^ dbMask[i];
    const lHash = sha256(new Uint8Array(0));
    let bad = 0;
    for (let i = 0; i < hLen; i++) bad |= db[i] ^ lHash[i];
    let idx = -1;
    for (let i = hLen; i < db.length; i++) { if (db[i] === 0x01) { idx = i; break; } if (db[i] !== 0) { bad = 1; break; } }
    if (bad !== 0 || idx < 0) throw new Error('RSA 解密失败：填充校验不通过');
    return db.slice(idx + 1);
  }
  function bitLen(v) { let n = 0; while (v > 0n) { v >>= 1n; n++; } return n; }

  // ---------------- crypto.subtle 兼容层 ----------------
  const subtle = {
    async digest(alg, data) {
      const name = typeof alg === 'string' ? alg : alg.name;
      if (String(name).toUpperCase() !== 'SHA-256') throw new Error('仅支持 SHA-256');
      return sha256(toU8(data));
    },
    async generateKey(alg, extractable, usages) {
      const name = typeof alg === 'string' ? alg : alg.name;
      const up = String(name).toUpperCase();
      if (up === 'AES-GCM') {
        const len = Math.round((alg.length || 256) / 8);
        return { __t: 'aes', raw: rand(len), algorithm: { name: 'AES-GCM', length: len * 8 }, type: 'secret', extractable: !!extractable, usages: usages || [] };
      }
      if (up === 'RSA-OAEP') {
        const bits = alg.modulusLength || 2048;
        const e = alg.publicExponent ? bytesToBigBE(toU8(alg.publicExponent)) : 65537n;
        for (;;) {
          const p = await randomPrime(bits / 2);
          const q = await randomPrime(bits / 2);
          if (p === q) continue;
          if ((p - 1n) % e === 0n || (q - 1n) % e === 0n) continue;
          const n = p * q;
          if (bitLen(n) !== bits) continue;
          const phi = (p - 1n) * (q - 1n);
          const d = modInv(e, phi);
          const priv = {
            __t: 'rsa-priv', n, e, d, p, q,
            dP: d % (p - 1n), dQ: d % (q - 1n), qInv: modInv(q, p),
            type: 'private', algorithm: { name: 'RSA-OAEP', modulusLength: bits, publicExponent: alg.publicExponent || Uint8Array.of(1, 0, 1), hash: { name: 'SHA-256' } }, usages: usages || []
          };
          const pub = {
            __t: 'rsa-pub', n, e,
            type: 'public', algorithm: { name: 'RSA-OAEP', modulusLength: bits, publicExponent: alg.publicExponent || Uint8Array.of(1, 0, 1), hash: { name: 'SHA-256' } }, usages: usages || []
          };
          return { publicKey: pub, privateKey: priv };
        }
      }
      throw new Error('回退引擎不支持的算法：' + name);
    },
    async importKey(format, keyData, alg, extractable, usages) {
      const name = typeof alg === 'string' ? alg : (alg && alg.name) || '';
      const up = String(name).toUpperCase();
      if (up === 'PBKDF2') {
        return { __t: 'pbkdf2', raw: new Uint8Array(toU8(keyData)), algorithm: { name: 'PBKDF2' }, type: 'secret', usages: usages || [] };
      }
      if (up === 'AES-GCM' || up === 'AES-CBC') {
        const raw = new Uint8Array(toU8(keyData));
        return { __t: 'aes', raw, algorithm: { name: 'AES-GCM', length: raw.length * 8 }, type: 'secret', extractable: !!extractable, usages: usages || [] };
      }
      if (up === 'RSA-OAEP') {
        const bytes = toU8(keyData);
        if (format === 'spki') {
          const { n, e } = decodeSpki(bytes);
          return { __t: 'rsa-pub', n, e, type: 'public', algorithm: { name: 'RSA-OAEP', hash: { name: 'SHA-256' } }, usages: usages || [] };
        }
        if (format === 'pkcs8') {
          const k = decodePkcs8(bytes);
          return { __t: 'rsa-priv', ...k, type: 'private', algorithm: { name: 'RSA-OAEP', hash: { name: 'SHA-256' } }, usages: usages || [] };
        }
      }
      throw new Error('回退引擎不支持的导入：' + format + ' / ' + name);
    },
    async exportKey(format, key) {
      if (!key || !key.__t) throw new Error('无效密钥');
      if (format === 'raw') {
        if (key.__t === 'aes' || key.__t === 'pbkdf2') return new Uint8Array(key.raw);
      }
      if (format === 'spki' && key.__t === 'rsa-pub') return encodeSpki(key.n, key.e);
      if (format === 'pkcs8' && key.__t === 'rsa-priv') return encodePkcs8(key);
      throw new Error('回退引擎不支持的导出：' + format);
    },
    async deriveBits(alg, key, length) {
      const up = String(alg.name).toUpperCase();
      if (up !== 'PBKDF2') throw new Error('仅支持 PBKDF2 派生');
      const bits = length || 256;
      return pbkdf2(key.raw, toU8(alg.salt), alg.iterations || 100000, bits / 8);
    },
    async deriveKey(alg, key, derivedAlg, extractable, usages) {
      const up = String(alg.name).toUpperCase();
      if (up !== 'PBKDF2') throw new Error('仅支持 PBKDF2 派生');
      const name = typeof derivedAlg === 'string' ? derivedAlg : derivedAlg.name;
      if (String(name).toUpperCase() !== 'AES-GCM') throw new Error('仅支持派生 AES-GCM 密钥');
      const len = Math.round((derivedAlg.length || 256) / 8);
      const raw = pbkdf2(key.raw, toU8(alg.salt), alg.iterations || 100000, len);
      return { __t: 'aes', raw, algorithm: { name: 'AES-GCM', length: len * 8 }, type: 'secret', extractable: !!extractable, usages: usages || [] };
    },
    async encrypt(alg, key, data) {
      const name = typeof alg === 'string' ? alg : alg.name;
      const up = String(name).toUpperCase();
      const input = toU8(data);
      if (up === 'AES-GCM') {
        if (!key || key.__t !== 'aes') throw new Error('需要 AES-GCM 密钥');
        const aad = alg.additionalData ? toU8(alg.additionalData) : new Uint8Array(0);
        return gcmEncrypt(key.raw, toU8(alg.iv), aad, input);
      }
      if (up === 'RSA-OAEP') {
        if (!key || key.__t !== 'rsa-pub') throw new Error('需要 RSA 公钥');
        return oaepEncrypt(key, input);
      }
      throw new Error('回退引擎不支持的加密：' + name);
    },
    async decrypt(alg, key, data) {
      const name = typeof alg === 'string' ? alg : alg.name;
      const up = String(name).toUpperCase();
      const input = toU8(data);
      if (up === 'AES-GCM') {
        if (!key || key.__t !== 'aes') throw new Error('需要 AES-GCM 密钥');
        const aad = alg.additionalData ? toU8(alg.additionalData) : new Uint8Array(0);
        return gcmDecrypt(key.raw, toU8(alg.iv), aad, input);
      }
      if (up === 'RSA-OAEP') {
        if (!key || key.__t !== 'rsa-priv') throw new Error('需要 RSA 私钥');
        return oaepDecrypt(key, input);
      }
      throw new Error('回退引擎不支持的解密：' + name);
    }
  };

  return { subtle, available: true };
})();

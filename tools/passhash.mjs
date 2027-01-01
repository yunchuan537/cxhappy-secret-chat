#!/usr/bin/env node
/**
 * 创想.密聊 · 生成创世口令哈希
 *
 * 用法：
 *   node tools/passhash.mjs "新的创世口令"
 *
 * 把输出的 pbkdf2$sha256$... 字符串分别替换到：
 *   - web/app.js   的 FOUNDER_PASS_HASH
 *   - gateway/main.go 的 defaultAdminPassHash
 * 或者不改代码，直接以环境变量启动网关：ADMIN_PASS_HASH='pbkdf2$...' ./cxhappy-gateway
 * （/cxhappy 页面会优先让网关校验口令，因此只改网关环境变量也能生效；
 *   全部网关不可达时页面才会用内置哈希做本地回退。）
 *
 * 说明：任何前端可见的口令都只能防“明文直接可读”，无法阻止离线暴力猜测，
 * 请使用足够长的随机口令，并在公网部署时尽可能走 HTTPS。
 */
import crypto from 'node:crypto';

const pass = process.argv[2];
if (!pass) {
  console.error('用法: node tools/passhash.mjs "新的创世口令"');
  process.exit(1);
}
const ITER = 210000;
const salt = crypto.randomBytes(16);
const hash = crypto.pbkdf2Sync(pass, salt, ITER, 32, 'sha256');
console.log(`pbkdf2$sha256$${ITER}$${salt.toString('base64')}$${hash.toString('base64')}`);

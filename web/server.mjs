#!/usr/bin/env node
/**
 * 创想happy · 网页版静态服务器（仅分发程序文件，不存储任何用户数据）
 *
 * 用法：PORT=38601 HOST=0.0.0.0 node server.mjs
 * 默认：http://0.0.0.0:38601/   → 线上地址 http://183.129.231.254:38601/
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url)); // web 目录即站点根目录
const PORT = Number(process.env.PORT || 38601);
const HOST = process.env.HOST || '0.0.0.0';
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8', '.mjs': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json',
  '.webmanifest': 'application/manifest+json', '.ico': 'image/x-icon'
};

http.createServer((req, res) => {
  let rel = decodeURIComponent(req.url.split('?')[0]);
  // 创始者后台不提供页面入口，仅可通过隐藏地址 /cxhappy 打开（仍由页面内的创世口令校验把关）
  if (/^\/cxhappy\/?$/i.test(rel)) rel = '/index.html';
  if (rel === '/') rel = '/index.html';
  const file = path.resolve(ROOT, '.' + rel);
  if (!file.startsWith(ROOT) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }
  res.writeHead(200, {
    'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
    'Cache-Control': 'no-store'
  });
  fs.createReadStream(file).pipe(res);
}).listen(PORT, HOST, () => {
  console.log(`创想.密聊 网页版已启动: http://${HOST === '0.0.0.0' ? '127.0.0.1' : HOST}:${PORT}/`);
});

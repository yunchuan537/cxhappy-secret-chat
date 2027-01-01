#!/usr/bin/env node
/**
 * 将网页版（../web）原样打包为 Capacitor 可直接使用的 app/www 目录。
 * 同一份前端源码，App 与网页版零分叉：仅排除网页版的静态服务脚本 server.mjs。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const APP = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(APP, '..', 'web');
const DIST = path.join(APP, 'www');

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });
fs.cpSync(SRC, DIST, {
  recursive: true,
  filter: p => !p.endsWith('.miora') && path.basename(p) !== 'server.mjs'
});
console.log('已生成 Capacitor Web 目录：' + DIST);

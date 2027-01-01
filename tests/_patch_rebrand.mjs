import fs from 'node:fs';

const edit = (f, pairs) => {
  let s = fs.readFileSync(f, 'utf8');
  for (const [a, b] of pairs) {
    if (a instanceof RegExp) {
      if (!s.match(a)) throw new Error(`${f}: regex miss ${a}`);
      s = s.replace(a, b);
    } else {
      if (!s.includes(a)) throw new Error(`${f}: miss ${a.slice(0, 60)}`);
      s = s.split(a).join(b);
    }
  }
  fs.writeFileSync(f, s);
  console.log('ok', f);
};

// 1) 创始人 → 创始者
for (const f of ['README.md', 'tests/e2e_test.mjs', 'web/app.js', 'web/index.html', 'web/server.mjs']) {
  edit(f, [['创始人', '创始者']]);
}

// 2) 去掉「无广告」，突出共建共享去中心化
edit('README.md', [['> 创想happy 出品 · 免费使用 · 无广告 · 无内购 · 开源共建。', '> 创想happy 出品 · 免费使用 · 无内购 · 开源共建 · 共建共享 · 去中心化。']]);
edit('web/index.html', [['（第 <span id="help-app-no">001</span> 款）· 永久免费 · 无广告 · 无内购', '（第 <span id="help-app-no">001</span> 款）· 永久免费 · 无内购 · 共建共享 · 去中心化']]);

// 3) cxk-gateway → cxhappy-gateway
for (const f of ['.gitignore', 'gateway/build.bat', 'gateway/build.sh', 'gateway/main.go', 'README.md', 'start.bat', 'start.sh', 'tests/e2e_test.mjs', 'tests/smoke_gateway.mjs', 'tools/passhash.mjs']) {
  edit(f, [['cxk-gateway', 'cxhappy-gateway']]);
}

// 4) 剪贴板兜底：http 非安全上下文没有 navigator.clipboard，退回 execCommand
let app = fs.readFileSync('web/app.js', 'utf8');
if (!app.includes('async function copyText(')) {
  const anchor = app.indexOf('  function toast(msg) {');
  if (anchor < 0) throw new Error('toast anchor');
  // 找到 toast 函数结束（下一个 "\n  }\n"）
  const end = app.indexOf('\n  }\n', anchor) + '\n  }\n'.length;
  const helper = `
  // 复制文本：优先 navigator.clipboard；http 非安全上下文（公网 IP 访问）没有该 API，
  // 自动退回隐藏 textarea + execCommand('copy')，不再出现「复制失败，请手动」。
  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.focus(); ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) throw new Error('copy failed');
  }
`;
  app = app.slice(0, end) + helper + app.slice(end);
}
const reps = [
  [`      if (navigator.clipboard && navigator.clipboard.writeText) {\n        await navigator.clipboard.writeText(plain.text);\n      } else {\n        const ta = el('textarea'); ta.value = plain.text;\n        ta.style.position = 'fixed'; ta.style.opacity = '0';\n        document.body.append(ta); ta.select();\n        document.execCommand('copy'); ta.remove();\n      }`, `      await copyText(plain.text);`],
  [`try { await navigator.clipboard.writeText(S.ident.id); toast('我的 ID 已复制：' + S.ident.id); }`, `try { await copyText(S.ident.id); toast('我的 ID 已复制：' + S.ident.id); }`],
  [`try { await navigator.clipboard.writeText(mail); toast('已复制：' + mail); }`, `try { await copyText(mail); toast('已复制：' + mail); }`],
  [`await navigator.clipboard.writeText($('qr-code-text').value);`, `await copyText($('qr-code-text').value);`],
  [`await navigator.clipboard.writeText(inviteCode()); toast('邀请码已复制');`, `await copyText(inviteCode()); toast('邀请码已复制');`],
];
for (const [a, b] of reps) {
  if (!app.includes(a)) throw new Error('app miss: ' + a.slice(0, 70));
  app = app.split(a).join(b);
}
fs.writeFileSync('web/app.js', app);
console.log('ok web/app.js');

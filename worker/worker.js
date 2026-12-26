/* 緩緩門店 — 新主機（Cloudflare Worker）v6
   檔案以 GitHub 為準，上傳新版後兩邊一起更新。網頁和開通名單會在 KV 留一份副本，GitHub 連不上時改用副本。
   不經手登入資料：LINE／Telegram 登入和所有資料都由網頁直接跟 GAS 連線，不經過這裡。
   v12：members 移 SHADB members 表（memme/memlist/memwrite，whoami/sha 改查 D1、空/失敗退公開 JSON）；新 secret MEM_WRITE_KEY（GAS 寫入用，未設拒寫）。
   v11：/d1/api 計數 d1_stat、LINE idToken 身分一般化、applist/proflist 走 D1。
   v10：/d1/rev 主櫃打開時查這天雲端最後更新時間。
   v9：/d1/api 加請假清單 leavelist。
   v8：/d1/api 老闆頁開頁下載從 D1 回應（d1read.js）。
   v7：LINE、Telegram 的 Webhook 入口（/hook/line、/hook/tg，程式在 hook.js）：驗證後轉給 GAS。密鑰 LINE_CHANNEL_SECRET（LINE 後台的 Channel secret）。
   綁定 COPY（KV）：副本。變數 LIFF_ID（選填）：新主機專用的 LIFF ID，送出網頁時換掉原本的（兩個一樣長，直接改位元組）。
   v4：頂部「緩緩 SLOWVE」後面加（CF），好辨認是新主機；應徵頁（mode=join）不顯示。
   v5：股東協議正式版 PDF 暫存（/sha/f）。檔案在手機上加密（AES-256）後才上傳，這裡只存加密後的檔案；開啟密碼只存在 GAS，兩邊分開。
       綁定 SHA（KV）：檔案，120 天自動刪除。
   v6：股東協議整個搬到這裡（/sha/api，程式在 sha.js）：資料在 D1（SHADB），推播用密鑰 TG_BOT_TOKEN、LINE_MSG_TOKEN；Telegram 綁定從備份 D1（BKDB）讀。變數 GAS_URL：GAS 網址（不是密鑰）。每次上傳、下載都要帶 GAS 發的一次性通行碼，這裡回頭問 GAS 對不對；GAS 作廢的檔案順便刪掉。 */
import { Buffer } from 'node:buffer';
import { shaApi, shaFileTk } from './sha.js';
import { hookLine, hookTg, hookInfo } from './hook.js';
import { d1Read, d1Rev } from './d1read.js';
const SRC = 'https://john7t.github.io/slowve', OLD = '2011703958-OP1Os8vL', WAIT = 4000;

const good = { '/': b => b.length > 400000 && b.includes('緩緩門店') && b.includes('</html>'), '/members.json': b => { try { return JSON.parse(b.toString()).members.length > 0; } catch (e) { return false; } } };

async function keep(env, key, etag, buf) {   // 有新版才存；檢查內容完整才存，避免存到壞的
  try { if (!etag || (await env.COPY.get('etag:' + key)) === etag || !good[key](buf)) return;
    await env.COPY.put('file:' + key, buf); await env.COPY.put('etag:' + key, etag); } catch (e) { console.log('copy ' + e.message); }
}

// 店名後面的（CF）標記。改這段內容時 MARK_V 要跟著改，手機才會重新下載
const MARK_V = 'm1', MARK = Buffer.from(`<style>html.cf .text-brown[class*="tracking-[0.2em]"]:not(.num)::after,html.cf .text-brown[class*="tracking-[0.3em]"]:not(.num)::after{content:"（CF）";letter-spacing:0;font-weight:600;color:#56624b}</style><script>if(!/mode(=|%3D)join/i.test(location.search))document.documentElement.classList.add('cf')</script>`);

// 新主機自己也拿不出網頁時：問要不要改用備份主機
const ASK = `<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>緩緩門店</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f4efe7;color:#3b3a36;font-family:-apple-system,"PingFang TC","Noto Sans TC",sans-serif}main{max-width:320px;padding:24px;text-align:center}h1{font-size:20px;margin:0 0 8px}p{color:#8b8478;line-height:1.7;margin:0 0 20px}a{display:block;padding:14px;border-radius:12px;margin-top:12px;text-decoration:none;font-size:17px}.p{background:#6f7d62;color:#fff}.s{border:1px solid #e4dccf;color:#3b3a36;background:#fbf8f3}</style></head>
<body><main><h1>主機暫時沒有回應</h1><p>要改用備份主機嗎？<br>資料是同一份，可以照常使用。</p><a class="p" id="b" href="https://liff.line.me/${OLD}">改用備份主機</a><a class="s" href="">再試一次</a></main>
<script>if(/[?&]tg=1(&|$)/.test(location.search)||/tgWebAppData=/.test(location.hash))document.getElementById('b').href='${SRC}/?tg=1'+location.hash;document.querySelector('.s').onclick=function(e){e.preventDefault();location.reload()}</script></body></html>`;

async function shaFile(req, env, ctx, u) {
  const J = (o, s) => new Response(JSON.stringify(o), { status: s || 200, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
  const t = u.searchParams.get('t') || ''; if (!/^[0-9a-f]{40}$/.test(t)) return J({ ok: false, error: '通行碼不正確' }, 400);
  if (!env.SHA) return J({ ok: false, error: '新主機還沒設定檔案空間' }, 503);
  let v = null; try { v = await shaFileTk(env, t); } catch (e) {}
  if (!v || !v.ok) return J({ ok: false, error: '通行碼已過期，請重新整理再試' }, 403);
  if (v.del && v.del.length) ctx.waitUntil(Promise.all(v.del.map(id => env.SHA.delete('f:' + id).catch(() => {}))));   // GAS 作廢的檔案
  if (req.method === 'PUT' && v.m === 'put') { const b = await req.arrayBuffer(); if (!b.byteLength || b.byteLength > 20e6) return J({ ok: false, error: '檔案大小不對' }, 413);
    if (String.fromCharCode(...new Uint8Array(b.slice(0, 5))) !== '%PDF-') return J({ ok: false, error: '不是 PDF' }, 415);
    await env.SHA.put('f:' + v.fid, b, { expirationTtl: 120 * 86400 }); return J({ ok: true }); }
  if ((req.method === 'GET' || req.method === 'HEAD') && v.m === 'get') { const b = await env.SHA.get('f:' + v.fid, 'arrayBuffer'); if (!b) return J({ ok: false, error: '檔案已經不在了' }, 404);
    return new Response(req.method === 'HEAD' ? null : b, { headers: { 'content-type': 'application/pdf', 'content-disposition': 'attachment; filename="contract.pdf"', 'cache-control': 'no-store', 'x-robots-tag': 'noindex' } }); }
  return J({ ok: false, error: '不支援' }, 405);
}

export default {
  async fetch(req, env, ctx) {
    if (new URL(req.url).pathname === '/sha/f') return shaFile(req, env, ctx, new URL(req.url));   // v5
    if (new URL(req.url).pathname === '/sha/api' && req.method === 'POST') return shaApi(req, env, ctx);   // v6
    if (new URL(req.url).pathname === '/d1/rev' && req.method === 'GET') return d1Rev(req, env, ctx);   // v10 主櫃：這天雲端最後更新時間
    if (new URL(req.url).pathname === '/d1/api' && (req.method === 'POST' || req.method === 'OPTIONS')) return d1Read(req, env, ctx);   // v8 第 2 階段：老闆頁開頁下載
    if (new URL(req.url).pathname === '/hook/line' && req.method === 'POST') return hookLine(req, env, ctx);   // v7
    if (new URL(req.url).pathname === '/hook/tg' && req.method === 'POST') return hookTg(req, env);   // v7
    if (req.method !== 'GET' && req.method !== 'HEAD') return new Response('Method Not Allowed', { status: 405, headers: { allow: 'GET, HEAD' } });
    const u = new URL(req.url), key = u.pathname === '/index.html' ? '/' : u.pathname, doc = /(\/|\.html)$/.test(u.pathname);
    if (u.pathname === '/__ping') {   // 給 GAS 檢查用
      let copy = false; try { copy = !!(await env.COPY.get('etag:/')); } catch (e) {}
      const o = { ok: true, copy };
      if (u.searchParams.get('chk') === '1') {   // v5.1 檢查 TG_BOT_TOKEN、LINE_MSG_TOKEN 能不能用（只回傳機器人名稱，不回傳 token）
        try { const r = await fetch('https://api.telegram.org/bot' + env.TG_BOT_TOKEN + '/getMe'), j = await r.json(); o.tg = j.ok ? '@' + j.result.username : '失敗 ' + r.status; } catch (e) { o.tg = env.TG_BOT_TOKEN ? '失敗' : '沒有設定'; }
        try { const r = await fetch('https://api.line.me/v2/bot/info', { headers: { Authorization: 'Bearer ' + env.LINE_MSG_TOKEN } }), j = await r.json(); o.line = r.ok ? (j.basicId || '') + ' ' + (j.displayName || '') : '失敗 ' + r.status; } catch (e) { o.line = env.LINE_MSG_TOKEN ? '失敗' : '沒有設定'; }
        Object.assign(o, await hookInfo(env));   // v7
      }
      return new Response(JSON.stringify(o), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
    const nid = String(env.LIFF_ID || ''), page = key === '/', swap = page && nid.length === OLD.length && nid !== OLD, tag = '-' + MARK_V + (swap ? '-' + nid.slice(-8) : '') + '"';
    let want = req.headers.get('if-none-match') || '';   // 手機裡的版本；網頁送出前改過，要先去掉標記才能跟 GitHub 比
    if (page) want = want.includes(tag) ? want.replaceAll(tag, '"') : '';
    const h = new Headers(); if (want) h.set('if-none-match', want);
    for (const k of doc ? ['accept'] : ['if-modified-since', 'range', 'accept']) { const v = req.headers.get(k); if (v) h.set(k, v); }

    let r = null; const ac = new AbortController(), t = setTimeout(() => ac.abort(), WAIT);
    try { r = await fetch(SRC + u.pathname + u.search, { method: req.method, headers: h, redirect: 'manual', signal: ac.signal }); if (r.status >= 500 || r.status === 429) r = null; } catch (e) { r = null; }
    clearTimeout(t);

    const out = new Headers({ 'x-robots-tag': 'noindex', 'x-content-type-options': 'nosniff' });
    let body = null, etag = '', status = 200;
    if (r) {
      status = r.status; etag = r.headers.get('etag') || '';
      for (const k of ['content-type', 'last-modified', 'cache-control', 'content-range', 'accept-ranges']) { const v = r.headers.get(k); if (v) out.set(k, v); }
      const loc = r.headers.get('location'); if (loc) out.set('location', loc.replace(/^https?:\/\/john7t\.github\.io\/slowve/, '') || '/');
      if (status === 200 && req.method === 'GET' && good[key]) {
        try { body = Buffer.from(await r.arrayBuffer()); ctx.waitUntil(keep(env, key, etag, Buffer.from(body))); } catch (e) { r = null; }   // 傳到一半斷線：改用副本
      } else body = r.body;
    }
    if (!r) {
      let b = null; if (good[key]) try { b = await env.COPY.get('file:' + key, 'arrayBuffer'); etag = b ? (await env.COPY.get('etag:' + key)) || '' : ''; } catch (e) {}
      if (!b) return doc ? new Response(ASK, { status: 503, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } }) : new Response('暫時連不上', { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
      out.set('content-type', key === '/' ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8'); out.set('x-copy', '1');
      if (etag && want.includes(etag)) status = 304; else { status = 200; body = Buffer.from(b); }
    }
    if (doc || key === '/members.json') out.set('cache-control', 'no-cache');   // 每次先問有沒有新版，沒變就用手機裡的
    if (page) {
      out.delete('last-modified');
      if (status === 200 && Buffer.isBuffer(body)) {
        if (swap) for (let i = body.indexOf(OLD); i >= 0; i = body.indexOf(OLD, i + OLD.length)) body.write(nid, i, 'latin1');
        const at = body.indexOf('</head>'); if (at > 0) body = Buffer.concat([body.subarray(0, at), MARK, body.subarray(at)]);
      }
    }
    if (etag) out.set('etag', page ? etag.replace(/"$/, tag) : etag);
    return new Response(status === 304 || req.method === 'HEAD' ? null : body, { status, headers: out });
  },
};


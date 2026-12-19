/* v7 第一階段：LINE、Telegram 的 Webhook 入口
   LINE（POST /hook/line）：用 LINE_CHANNEL_SECRET 驗證 x-line-signature，簽章不對直接擋掉；對的話馬上回 200 給 LINE，再原封轉給 GAS 照舊處理（回覆、留言、好友紀錄都還在 GAS）。
   Telegram（POST /hook/tg）：檢查 Telegram 帶來的 secret_token，對了才轉給 GAS；等 GAS 處理完才回 200，Telegram 一次只送一則（max_connections 1），不會兩則同時處理。
   轉給 GAS 時在網址加 cf＝HMAC(轉送鑰, 來源|驗證結果|內容)，GAS 用同一把鑰算一次，對了才當作真的。
   轉送鑰和 Telegram 的 secret_token 都由 TG_BOT_TOKEN 算出來（兩邊本來就都有），不用另外貼密鑰。
   每天的筆數、失敗數記在 SHADB 的 hook_stat（不存訊息內容）。 */
const enc = new TextEncoder();
async function hmac(key, msg, b64) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const s = new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
  return b64 ? btoa(String.fromCharCode(...s)) : [...s].map(b => b.toString(16).padStart(2, '0')).join('');
}
const same = (a, b) => { a = String(a || ''); b = String(b || ''); if (!a || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
export const hookKey = env => env.TG_BOT_TOKEN ? hmac(env.TG_BOT_TOKEN, 'slowve-cf-hook') : Promise.resolve('');
export const tgSecret = async env => env.TG_BOT_TOKEN ? (await hmac(env.TG_BOT_TOKEN, 'slowve-tg-secret')).slice(0, 48) : '';
const day = () => new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 10);
let ready = false;
async function stat(env, src, ok, ms, err) {
  if (!env.SHADB) return;
  try {
    if (!ready) { await env.SHADB.exec('CREATE TABLE IF NOT EXISTS hook_stat (d TEXT, src TEXT, n INTEGER, fail INTEGER, ms INTEGER, maxms INTEGER, err TEXT, at INTEGER, PRIMARY KEY (d, src))'); ready = true; }
    await env.SHADB.prepare('INSERT INTO hook_stat (d,src,n,fail,ms,maxms,err,at) VALUES (?1,?2,1,?3,?4,?4,?5,?6) ON CONFLICT (d,src) DO UPDATE SET n=n+1, fail=fail+?3, ms=ms+?4, maxms=max(maxms,?4), err=CASE WHEN ?5<>\'\' THEN ?5 ELSE err END, at=?6')
      .bind(day(), src, ok ? 0 : 1, ms, err ? String(err).slice(0, 200) : '', Date.now()).run();
  } catch (e) { console.log('hook_stat ' + e.message); }
}
async function toGas(env, src, v, body) {   // 轉給 GAS；連不上或 5xx 再試一次
  const t0 = Date.now(), key = await hookKey(env);
  if (!key || !env.GAS_URL) { await stat(env, src, false, 0, '沒有 TG_BOT_TOKEN 或 GAS_URL'); return false; }
  const cf = await hmac(key, src + '|' + v + '|' + body), url = env.GAS_URL + '?cf=' + cf + '&src=' + src + '&v=' + v;
  let err = '';
  for (let i = 0; i < 2; i++) {
    try { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
      const t = (await r.text()).slice(0, 200);
      if (r.ok && !/^NO/.test(t)) { await stat(env, src, true, Date.now() - t0, ''); return true; }
      err = 'GAS ' + r.status + ' ' + t.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').slice(0, 120);
      if (r.status < 500) break;
    } catch (e) { err = e.message; }
    await new Promise(r => setTimeout(r, 1500));
  }
  await stat(env, src, false, Date.now() - t0, err); return false;
}
export async function hookLine(req, env, ctx) {
  const body = await req.text(), sig = req.headers.get('x-line-signature') || '';
  let v = 0;
  if (env.LINE_CHANNEL_SECRET) { if (!same(await hmac(env.LINE_CHANNEL_SECRET, body, true), sig)) { ctx.waitUntil(stat(env, 'line-bad', false, 0, '簽章不對')); return new Response('bad signature', { status: 401 }); } v = 1; }
  let j = null; try { j = JSON.parse(body); } catch (e) {}
  if (!j || !Array.isArray(j.events)) return new Response('bad request', { status: 400 });
  if (!j.events.length) return new Response('OK');   // LINE 後台按「Verify」
  ctx.waitUntil(toGas(env, 'line', v, body));
  return new Response('OK');
}
export async function hookTg(req, env) {
  const sec = await tgSecret(env);
  if (!sec || !same(req.headers.get('x-telegram-bot-api-secret-token'), sec)) return new Response('forbidden', { status: 403 });
  const body = await req.text(); let j = null; try { j = JSON.parse(body); } catch (e) {}
  if (!j || j.update_id == null) return new Response('OK');
  await toGas(env, 'tg', 1, body);
  return new Response('OK');   // 失敗也回 200，避免 Telegram 一直重送同一則卡住後面的
}
export async function hookInfo(env) {   // __ping?chk=1 用：設定好了沒、今天和昨天的筆數
  const o = { lineSecret: !!env.LINE_CHANNEL_SECRET };
  try { if (env.SHADB) { const y = new Date(Date.now() - 16 * 3600e3).toISOString().slice(0, 10);
    o.hook = (await env.SHADB.prepare('SELECT d,src,n,fail,maxms,err FROM hook_stat WHERE d>=?1 ORDER BY d DESC, src').bind(y).all()).results; } } catch (e) { o.hook = []; }
  return o;
}

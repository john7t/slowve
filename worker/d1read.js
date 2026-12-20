/* v8 第 2 階段：老闆頁「開頁下載」（pull）改由新主機從 D1 回應
   GAS（gas-1.014）每次寫入後即時把那一列送到 D1；老闆頁的通行證只送雜湊。
   新主機：確認通行證（雜湊＋到期）→ 開通名單上是老闆或主管 → 心跳 15 分鐘內、沒有同步落後 → 組出跟 GAS pull_ 一樣的回應。
   任何一項不符合就回 { fallback: 1 }，網頁改問 GAS。內容（JSON 字串）由 D1 取出後直接拼接，不在新主機解析（免費方案 CPU 只有 10 毫秒）。 */
const ORIGINS = ['https://john7t.github.io', 'https://app.slowve.workers.dev'];
const ADMIN = { owner: 1, manager: 1 };
const HB_MAX = 15 * 60000;
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
let MEM = null, MEM_AT = 0;
async function members() {
  if (MEM && Date.now() - MEM_AT < 60000) return MEM;
  const r = await fetch('https://john7t.github.io/slowve/members.json?_=' + Math.floor(Date.now() / 60000), { cf: { cacheTtl: 30 } });
  if (!r.ok) throw new Error('members ' + r.status);
  const j = await r.json(), list = Array.isArray(j) ? j : Array.isArray(j.members) ? j.members : Object.values(j.members || j);
  const map = {}; list.forEach(m => { if (m && m.uid && !m.stage) map[m.uid] = m; });
  MEM = map; MEM_AT = Date.now(); return map;
}
const adminOf = m => m && (m.admin || (m.role === 'owner' ? 'owner' : '')) || '';
const SQL = `SELECT k, json_extract(j,'$[2]') AS rev, json_extract(j,'$[3]') AS dev,
  COALESCE(json_extract(j,'$[4]'),'')||COALESCE(json_extract(j,'$[5]'),'')||COALESCE(json_extract(j,'$[6]'),'') AS js
  FROM rows WHERE s=?1 AND del IS NULL AND k NOT LIKE '\\_\\_%' ESCAPE '\\' AND CAST(json_extract(j,'$[2]') AS INTEGER) > ?2`;
const devName = d => { const a = String(d || '').split('|'); return a[1] || a[0] || ''; };
const S = JSON.stringify;
const ACT = { pull: 1, leavelist: 1 };
/* v9 請假清單（同 GAS leaveList_）：_leave、_avail 的 JSON 直接拼接；劃假名單、群組、是否審核從 _sync 的 lvx */
const LV_SQL = `SELECT js FROM (SELECT COALESCE(json_extract(j,'$[4]'),'')||COALESCE(json_extract(j,'$[5]'),'')||COALESCE(json_extract(j,'$[6]'),'') AS js
  FROM rows WHERE s=?1 AND del IS NULL AND k NOT LIKE '\\_\\_%' ESCAPE '\\') WHERE json_valid(js) AND (?2='' OR json_extract(js,'$.status') IS NOT 'cancelled')
  AND (CASE WHEN ?3<>'' THEN json_extract(js,'$.from')<=?3||'-31' AND json_extract(js,'$.to')>=?3||'-01' ELSE json_extract(js,'$.to')>=?4 END)
  ORDER BY json_extract(js,'$.from'), CAST(json_extract(js,'$.at') AS INTEGER)`;
const tpDay = ms => new Date(ms + 8 * 3600000).toISOString().slice(0, 10);
export async function d1Read(req, env) {
  const o = req.headers.get('origin') || '', H = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
  if (ORIGINS.includes(o)) { H['access-control-allow-origin'] = o; H.vary = 'origin'; }
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: Object.assign(H, { 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400' }) });
  const send = t => new Response(t, { headers: H }), fb = why => send(S({ ok: true, fallback: 1, why }));
  let b; try { b = JSON.parse(await req.text()); } catch (e) { return fb('bad'); }
  const db = env.BKDB; if (!db) return fb('nodb');
  if (!ACT[b.action] || !b.tok || b.alt || b.key || b.idToken) return fb('act');
  try {
    const now = Date.now(), since = Number(b.since) || 0, th = hex(await crypto.subtle.digest('SHA-256', enc.encode(String(b.tok))));
    const r = await db.batch([
      db.prepare("SELECT j FROM rows WHERE s='_sess' AND k=?1 AND del IS NULL").bind(th),
      db.prepare("SELECT k, j FROM rows WHERE s='_sync' AND del IS NULL"),
    ]);
    const se = r[0].results[0]; if (!se) return fb('sess');
    const [uid, exp] = JSON.parse(se.j); if (!(exp > now)) return fb('exp');
    const sy = {}; r[1].results.forEach(x => { try { sy[x.k] = JSON.parse(x.j); } catch (e) { } });
    if (!sy.hb || now - sy.hb[0] > HB_MAX || (sy.hb[1] && sy.hb[1].lag)) return fb('hb');
    if (!sy.badge || !sy.revs) return fb('sync');
    const m = (await members())[uid]; if (!m || !ADMIN[adminOf(m)]) return fb('role');
    if (b.action === 'leavelist') {
      if (!sy.lvx) return fb('lvx');
      const ym = /^\d{4}-\d{2}$/.test(String(b.ym || '')) ? String(b.ym) : '', cut = tpDay(now - 30 * 864e5);
      const q = await db.batch([db.prepare(LV_SQL).bind('_leave', '', ym, cut), db.prepare(LV_SQL).bind('_avail', 'x', ym, cut)]);
      const x = sy.lvx[1] || {};
      return send('{"list":[' + q[0].results.map(r => r.js).join(',') + '],"avail":[' + q[1].results.map(r => r.js).join(',') + '],"review":' + !!x.review + ',"today":' + S(tpDay(now)) +
        ',"roster":' + S(x.roster || { tea: [], cnt: [] }) + ',"lvGroup":' + S(x.lvGroup || null) + ',"revs":' + S(sy.revs[1] || {}) + ',"src":"cf","syncAt":' + Math.max(sy.hb[0], sy.revs[0]) + ',"ok":true}');
    }
    const q = await db.batch(['_days', '_pay', '_meta'].map(s => db.prepare(SQL).bind(s, since)));
    const days = q[0].results.filter(x => x.js).map(x => '{"date":' + S(x.k) + ',"rev":' + Number(x.rev) + ',"by":' + S(devName(x.dev)) + ',"data":' + x.js + '}');
    const pay = q[1].results.filter(x => x.js).map(x => '{"ym":' + S(x.k) + ',"rev":' + Number(x.rev) + ',"by":' + S(devName(x.dev)) + ',"data":' + x.js + '}');
    const st = q[2].results.find(x => x.k === 'settings' && x.js);
    const bd = sy.badge[1] || {};
    return send('{"days":[' + days.join(',') + '],"pay":[' + pay.join(',') + '],"settings":' + (st ? '{"rev":' + Number(st.rev) + ',"data":' + st.js + '}' : 'null') +
      ',"at":' + now + ',"joinN":' + (bd.joinN | 0) + ',"leaveN":' + (bd.leaveN | 0) + ',"advN":' + (bd.advN | 0) + ',"wbN":' + (bd.wbN | 0) + ',"lateN":' + (bd.lateN | 0) + ',"profN":' + (bd.profN | 0) + ',"fixN":' + (bd.fixN | 0) +
      ',"revs":' + S(sy.revs[1] || {}) + ',"src":"cf","syncAt":' + Math.max(sy.hb[0], sy.revs[0]) + ',"ok":true}');
  } catch (e) { console.log('d1Read ' + e.message); return fb('err'); }
}
/* v10 主櫃打開時先問這天雲端最後更新時間（只回時間，不含內容、不用登入）；心跳超過 15 分鐘或同步落後就回 fb，主櫃改等 GAS */
export async function d1Rev(req, env) {
  const o = req.headers.get('origin') || '', H = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
  if (ORIGINS.includes(o)) { H['access-control-allow-origin'] = o; H.vary = 'origin'; }
  const send = x => new Response(S(x), { headers: H });
  const date = new URL(req.url).searchParams.get('date') || '';
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !env.BKDB) return send({ ok: true, fb: 1 });
  try {
    const db = env.BKDB, r = await db.batch([
      db.prepare("SELECT json_extract(j,'$[2]') AS rev FROM rows WHERE s='_days' AND k=?1 AND del IS NULL").bind(date),
      db.prepare("SELECT j FROM rows WHERE s='_sync' AND k='hb' AND del IS NULL"),
    ]);
    const hb = r[1].results[0] ? JSON.parse(r[1].results[0].j) : null;
    if (!hb || Date.now() - hb[0] > HB_MAX || (hb[1] && hb[1].lag)) return send({ ok: true, fb: 1 });
    const x = r[0].results[0]; return send({ ok: true, rev: x ? Number(x.rev) || 0 : 0 });
  } catch (e) { return send({ ok: true, fb: 1 }); }
}
